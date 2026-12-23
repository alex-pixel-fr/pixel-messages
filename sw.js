// Service worker : garde l'appli ouvrable hors ligne (coquille) et
// affiche les notifications locales (showNotification, appelé par
// app.js quand un message arrive appli ouverte / récemment en
// arrière-plan). Les messages passent toujours par le réseau,
// jamais en cache.
var CACHE = 'pixel-messages-v19';
var SHELL = [
  '.', 'index.html', 'style.css', 'app.js', 'crypto.js',
  'manifest.webmanifest', 'icon-192.png', 'icon-512.png',
  'apple-touch-icon.png',
  'amr/decode-amr.js', 'amr/src/amr.wasm.js'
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
  if (url.origin !== self.location.origin) return; // serveur : réseau direct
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

// Clic sur une notification : rouvrir / ramener l'appli au premier
// plan et ouvrir la discussion de l'expéditeur.
self.addEventListener('notificationclick', function (e) {
  e.notification.close();
  var pseudo = e.notification.data && e.notification.data.pseudo;
  e.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true })
      .then(function (list) {
        for (var i = 0; i < list.length; i++) {
          if ('focus' in list[i]) {
            if (pseudo) {
              list[i].postMessage({ type: 'pm-open-chat', pseudo: pseudo });
            }
            return list[i].focus();
          }
        }
        if (clients.openWindow) {
          return clients.openWindow(pseudo
            ? './?chat=' + encodeURIComponent(pseudo) : './');
        }
        return null;
      })
  );
});

// Web Push : prêt côté appli, mais INACTIF sans serveur push.
// Appli fermée, iOS (16.4+, PWA installée sur l'écran d'accueil)
// n'affiche une notification que si un serveur envoie un Web Push
// signé avec des clés VAPID. Aucune clé privée ne doit être mise
// dans ce code public, et aucun abonnement push n'est créé ici :
// tant qu'un tel serveur n'existe pas, cet écouteur ne reçoit rien.
self.addEventListener('push', function (e) {
  var data = {};
  try { data = e.data ? e.data.json() : {}; }
  catch (err) { data = { body: e.data ? e.data.text() : '' }; }
  var title = data.title || 'Pixel Messages';
  var options = {
    body: data.body || 'Nouveau message Wi-Fi',
    icon: 'icon-192.png',
    badge: 'icon-192.png',
    tag: data.pseudo ? 'pm-' + data.pseudo : 'pm-push',
    data: { pseudo: data.pseudo || null }
  };
  e.waitUntil(self.registration.showNotification(title, options));
});
