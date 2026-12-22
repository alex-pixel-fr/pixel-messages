// Service worker : garde l'appli ouvrable hors ligne (coquille).
// Les messages passent toujours par le réseau (kvdb), jamais en cache.
var CACHE = 'pixel-messages-v1';
var SHELL = [
  '.', 'index.html', 'style.css', 'app.js', 'crypto.js',
  'manifest.webmanifest', 'icon-192.png', 'icon-512.png',
  'apple-touch-icon.png'
];
self.addEventListener('install', function (e) {
  e.waitUntil(caches.open(CACHE).then(function (c) { return c.addAll(SHELL); })
    .then(function () { return self.skipWaiting(); }));
});
self.addEventListener('activate', function (e) {
  e.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.map(function (k) {
      return k === CACHE ? null : caches.delete(k);
    }));
  }).then(function () { return self.clients.claim(); }));
});
self.addEventListener('fetch', function (e) {
  var url = new URL(e.request.url);
  if (url.origin !== self.location.origin) return; // kvdb : réseau direct
  e.respondWith(
    fetch(e.request).then(function (resp) {
      var copy = resp.clone();
      caches.open(CACHE).then(function (c) { c.put(e.request, copy); });
      return resp;
    }).catch(function () {
      return caches.match(e.request, { ignoreSearch: true });
    })
  );
});
