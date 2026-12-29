/*
 * The preview's service worker. Every file of the site is stored encrypted (AES-GCM, 256-bit) in
 * e/, named by the SHA-256 of its path, with the path as additional data so no file can stand in
 * for another. Once the password page (unlock.html) has derived the key and handed it over, this
 * worker keeps it (IndexedDB, as a non-extractable key) and answers the page's requests by fetching
 * and decrypting those files. Without the key it does nothing, and the host serves the password page.
 *
 * It answers requests outside its own folder too (the site asks for /assets/… from the root), as a
 * worker sees every request its pages make. ?lock on any address forgets the key.
 */
const SCOPE = new URL(self.registration.scope).pathname; // e.g. /repo-name/
const PUBLIC = new Set(['sw.js', 'lock.json', 'robots.txt', '404.html']);
const TYPES = {
  html: 'text/html; charset=utf-8',
  js: 'text/javascript; charset=utf-8',
  mjs: 'text/javascript; charset=utf-8',
  css: 'text/css; charset=utf-8',
  json: 'application/json',
  txt: 'text/plain; charset=utf-8',
  svg: 'image/svg+xml',
  png: 'image/png',
  jpg: 'image/jpeg',
  webp: 'image/webp',
  avif: 'image/avif',
  ico: 'image/x-icon',
  woff2: 'font/woff2',
  woff: 'font/woff',
  webmanifest: 'application/manifest+json',
};
const encoder = new TextEncoder();

/* ---- the key, kept in IndexedDB so the client unlocks once per browser */
const store = (mode, act) =>
  new Promise((resolve, reject) => {
    const open = indexedDB.open('preview', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('keys');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction('keys', mode);
      const request = act(tx.objectStore('keys'));
      tx.oncomplete = () => resolve(request.result);
      tx.onerror = () => reject(tx.error);
    };
  });
let key = null; // a promise of the key, or of undefined
const getKey = () => (key ??= store('readonly', (s) => s.get('key')).catch(() => undefined));
const setKey = (value) => {
  key = Promise.resolve(value ?? undefined);
  return store('readwrite', (s) => (value ? s.put(value, 'key') : s.delete('key')));
};

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));
self.addEventListener('message', (event) => {
  if (event.data?.type !== 'key') return;
  event.waitUntil(setKey(event.data.key).then(() => event.ports[0]?.postMessage('ok')));
});

const hex = (buffer) =>
  [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, '0')).join('');

/** The file at `path` (relative to the site, e.g. assets/x.webp), decrypted; null if there is none. */
async function open(cryptoKey, path, cache) {
  const name = hex(await crypto.subtle.digest('SHA-256', encoder.encode(path)));
  const response = await fetch(`${SCOPE}e/${name}`, { cache });
  if (!response.ok) return null;
  const data = new Uint8Array(await response.arrayBuffer());
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: data.subarray(0, 12), additionalData: encoder.encode(path) },
    cryptoKey,
    data.subarray(12),
  );
  const type = TYPES[path.slice(path.lastIndexOf('.') + 1)] ?? 'application/octet-stream';
  return new Response(plain, { headers: { 'content-type': type } });
}

self.addEventListener('fetch', (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || request.method !== 'GET') return;
  let path = url.pathname.startsWith(SCOPE)
    ? url.pathname.slice(SCOPE.length)
    : url.pathname.slice(1);
  if (PUBLIC.has(path) || path.startsWith('e/')) return;
  const navigate = request.mode === 'navigate';

  event.respondWith(
    (async () => {
      if (navigate && url.searchParams.has('lock')) {
        await setKey(null);
        return fetch(SCOPE);
      }
      const cryptoKey = await getKey();
      if (!cryptoKey) return fetch(request);
      if (path === '' || path.endsWith('/')) path += 'index.html';
      try {
        // pages always ask the host for the latest; the rest have hashed names or rarely change
        const found = await open(cryptoKey, path, navigate ? 'no-cache' : 'default');
        if (found) return found;
        if (navigate) return (await open(cryptoKey, 'index.html', 'no-cache')) ?? fetch(request);
        return new Response('Not found', { status: 404 });
      } catch {
        // the key no longer fits (a new password, or a new build): forget it and ask again
        await setKey(null);
        return fetch(navigate ? SCOPE : request);
      }
    })(),
  );
});
