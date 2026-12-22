// Interface Pixel Messages iPhone (PWA) — messagerie Wi-Fi/4G uniquement.
(function () {
  'use strict';
  var PM = window.PixelMessagesWifi;
  var storage = {
    get: function (k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  };
  var client = PM.createClient(storage);
  var currentView = 'onboarding';
  var openPseudo = null;
  var pollTimer = null;
  var mediaProgress = {}; // id -> "Envoi… 2/5" (transitoire, pas stocké)
  // Notifications : recherche rapide appli ouverte (1,5 s). En
  // arrière-plan récent on continue d'essayer au même rythme tant
  // qu'iOS laisse le JavaScript tourner ; après 2 minutes cachée on
  // ralentit à 15 s (iOS suspend de toute façon l'appli fermée :
  // sans serveur Web Push VAPID, pas de notification instantanée
  // appli fermée, voir la carte Notifications dans Informations).
  var POLL_MS = 1500;
  var receiveInFlight = false;
  var firstReceiveDone = false;
  var lastRetryPendingAt = 0;
  var lastPollAt = 0;
  var hiddenSince = 0;
  var swRegistration = null;
  var lastBadgeTotal = -1;
  var isIOS = /iPhone|iPad|iPod/.test(navigator.userAgent);
  var isStandalone = window.navigator.standalone === true
    || window.matchMedia('(display-mode: standalone)').matches;

  function newId() {
    return crypto.randomUUID ? crypto.randomUUID()
      : 'm-' + Date.now() + '-' + Math.random().toString(36).slice(2);
  }
  function fmtDur(sec) {
    sec = Math.max(0, Math.round(sec || 0));
    return Math.floor(sec / 60) + ':' + ('0' + (sec % 60)).slice(-2);
  }

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  var toastTimer = null;
  function toast(message, durationMs) {
    var t = $('toast');
    t.textContent = message;
    t.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.add('hidden'); },
      durationMs || 6000);
  }
  function busy(on) { $('busy').classList.toggle('hidden', !on); }

  function show(view) {
    currentView = view;
    ['Onboarding', 'List', 'New', 'Chat', 'Info'].forEach(function (v) {
      $('view' + v).classList.toggle('hidden', v.toLowerCase() !== view);
    });
    var back = view === 'new' || view === 'chat' || view === 'info';
    $('backBtn').classList.toggle('hidden', !back);
    if (view === 'chat' && openPseudo) {
      $('title').textContent = '@' + openPseudo;
      $('subtitle').textContent = 'Messagerie Wi-Fi / 4G';
    } else if (view === 'new') {
      $('title').textContent = 'Nouvelle discussion';
      $('subtitle').textContent = '';
    } else if (view === 'info') {
      $('title').textContent = 'Informations';
      $('subtitle').textContent = '';
    } else {
      $('title').textContent = 'Pixel Messages';
      $('subtitle').textContent = client.myPseudo()
        ? 'Ton pseudo : @' + client.myPseudo() : '';
    }
    window.scrollTo(0, 0);
  }

  function fmtDate(ts) {
    if (!ts) return '';
    var d = new Date(ts), now = new Date();
    if (d.toDateString() === now.toDateString()) {
      return d.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
    }
    return d.toLocaleDateString('fr-FR', { day: 'numeric', month: 'short' });
  }
  function fmtTime(ts) {
    return new Date(ts).toLocaleTimeString('fr-FR',
      { hour: '2-digit', minute: '2-digit' });
  }

  function renderList() {
    var convs = client.loadConvs().slice()
      .sort(function (a, b) { return b.lastDate - a.lastDate; });
    $('emptyList').classList.toggle('hidden', convs.length > 0);
    $('convList').innerHTML = convs.map(function (c) {
      return '<li data-pseudo="' + esc(c.pseudo) + '">'
        + '<div class="avatar">' + esc(c.pseudo.charAt(0)) + '</div>'
        + '<div class="conv-main"><div class="conv-name">@' + esc(c.pseudo) + '</div>'
        + '<div class="conv-last">' + esc(c.lastBody || '') + '</div></div>'
        + '<div class="conv-side"><div class="conv-date">' + fmtDate(c.lastDate) + '</div>'
        + (c.unread > 0
          ? '<span class="unread">' + c.unread + '</span>'
          : '<span class="badge-wifi">Wi-Fi</span>')
        + '</div></li>';
    }).join('');
    Array.prototype.forEach.call($('convList').children, function (li) {
      li.addEventListener('click', function () {
        openChat(li.getAttribute('data-pseudo'));
      });
    });
    updateBadge();
  }

  function bubbleHtml(m) {
    var cls = m.mine ? 'mine' : 'theirs';
    var progress = mediaProgress[m.id]
      ? '<div class="media-progress">' + esc(mediaProgress[m.id]) + '</div>' : '';
    var inner;
    if (m.kind === 'photo' && m.media) {
      inner = '<img class="chat-photo" src="' + esc(m.media)
        + '" alt="Photo" loading="lazy">' + progress;
      return '<div class="bubble media ' + cls
        + (m.pending ? ' pending' : '') + '">' + inner + '</div>';
    }
    if (m.kind === 'voice' && m.media) {
      var isAmr = m.media.indexOf('data:audio/amr') === 0;
      inner = '<div class="voice-label">&#127908; Message vocal'
        + (m.dur ? ' · ' + fmtDur(m.dur) : '') + '</div>'
        + '<audio controls preload="metadata" src="' + esc(m.media)
        + '"></audio>'
        + (isAmr
          ? '<div class="voice-label">Format AMR (Android) : Safari '
            + 'iPhone ne sait pas le lire.</div>' : '')
        + progress;
      return '<div class="bubble media ' + cls
        + (m.pending ? ' pending' : '') + '">' + inner + '</div>';
    }
    return '<div class="bubble ' + cls + (m.pending ? ' pending' : '') + '">'
      + esc(m.body) + '</div>';
  }

  function renderChat() {
    if (!openPseudo) return;
    var msgs = client.loadThread(openPseudo);
    $('messages').innerHTML = msgs.map(function (m) {
      var cls = m.mine ? 'mine' : 'theirs';
      return bubbleHtml(m)
        + '<div class="msg-meta ' + cls + '">' + fmtTime(m.date)
        + (m.pending && !mediaProgress[m.id]
          ? ' · en attente d\'envoi' : '') + '</div>';
    }).join('');
    Array.prototype.forEach.call(
      document.querySelectorAll('.chat-photo'), function (img) {
        img.addEventListener('click', function () {
          $('photoOverlayImg').src = img.src;
          $('photoOverlay').classList.remove('hidden');
        });
      });
    window.scrollTo(0, document.body.scrollHeight);
  }

  // ---------- Notifications locales + badge ----------
  // Maximum réel sans serveur push : permission Notification,
  // notification locale (service worker showNotification si
  // possible, sinon Notification API) dès qu'un message arrive
  // appli ouverte ou récemment en arrière-plan, badge compteur via
  // navigator.setAppBadge si iOS le permet. Appli fermée, iOS
  // exige PWA installée (16.4+) + Web Push serveur VAPID : sans
  // serveur, pas de notification instantanée (documenté dans
  // Informations et README-INSTALLATION.md).
  function totalUnread() {
    var total = 0;
    client.loadConvs().forEach(function (c) { total += c.unread || 0; });
    return total;
  }
  function updateBadge() {
    var total = totalUnread();
    if (total === lastBadgeTotal) return;
    lastBadgeTotal = total;
    document.title = total > 0
      ? '(' + total + ') Pixel Messages' : 'Pixel Messages';
    try {
      if (navigator.setAppBadge) {
        var r = total > 0 ? navigator.setAppBadge(total)
          : (navigator.clearAppBadge ? navigator.clearAppBadge()
            : navigator.setAppBadge(0));
        if (r && r.catch) r.catch(function () {});
      }
    } catch (e) { /* badge non permis par iOS : on ignore */ }
  }
  function notifPermission() {
    return ('Notification' in window) ? Notification.permission
      : 'unsupported';
  }
  function updateNotifUi() {
    var status = $('notifStatus');
    var btn = $('notifBtn');
    var bell = $('notifBellBtn');
    if (!status || !btn) return;
    var perm = notifPermission();
    if (bell) {
      bell.classList.toggle('needs-attention', perm === 'default');
    }
    if (perm === 'granted') {
      status.textContent = 'Notifications activées : tu seras prévenu '
        + 'dès qu\'un message Wi-Fi arrive pendant que l\'appli est '
        + 'ouverte ou récemment passée en arrière-plan. Appli '
        + 'fermée, pas de notification instantanée sans serveur '
        + 'Web Push (voir ci-dessous).';
      btn.textContent = 'Tester une notification';
    } else if (perm === 'denied') {
      status.textContent = 'Notifications refusées. Pour les '
        + 'réautoriser : Réglages iPhone > Notifications > Messages '
        + '> Autoriser les notifications, puis rouvre l\'appli.';
      btn.textContent = 'Notifications refusées — voir Réglages';
    } else if (perm === 'default') {
      status.textContent = 'Notifications pas encore autorisées. '
        + 'Touche le bouton puis Autoriser : tu seras prévenu dès '
        + 'qu\'un message arrive appli ouverte ou récemment en '
        + 'arrière-plan.';
      btn.textContent = 'Activer les notifications';
    } else if (isIOS && !isStandalone) {
      status.textContent = 'Sur iPhone, les notifications ne sont '
        + 'possibles que depuis l\'appli installée sur l\'écran '
        + 'd\'accueil (iOS 16.4+), pas depuis un onglet Safari. '
        + 'Partager > Sur l\'écran d\'accueil, puis ouvre l\'icône '
        + 'Messages et reviens ici.';
      btn.textContent = 'Installe d\'abord sur l\'écran d\'accueil';
    } else {
      status.textContent = 'Notifications non disponibles dans ce '
        + 'navigateur. Sur iPhone, il faut iOS 16.4+ et l\'appli '
        + 'installée sur l\'écran d\'accueil.';
      btn.textContent = 'Notifications non disponibles ici';
    }
  }
  async function showLocalNotification(title, body, pseudo) {
    if (notifPermission() !== 'granted') return false;
    var options = {
      body: body,
      icon: 'icon-192.png',
      badge: 'icon-192.png',
      tag: pseudo ? 'pm-' + pseudo : 'pm-info',
      renotify: true,
      data: { pseudo: pseudo || null }
    };
    try {
      var reg = swRegistration;
      if (!reg && 'serviceWorker' in navigator
          && navigator.serviceWorker.getRegistration) {
        reg = await navigator.serviceWorker.getRegistration();
        if (reg) swRegistration = reg;
      }
      if (reg && reg.showNotification) {
        try {
          await reg.showNotification(title, options);
        } catch (e1) {
          // Options refusées par ce navigateur : forme minimale.
          await reg.showNotification(title, {
            body: body, tag: options.tag, data: options.data
          });
        }
        return true;
      }
    } catch (e) { /* on retombe sur la Notification API */ }
    try {
      var n;
      try {
        n = new Notification(title, options);
      } catch (e2) {
        n = new Notification(title, { body: body, tag: options.tag });
      }
      n.onclick = function () {
        try { window.focus(); } catch (e) {}
        if (pseudo && client.hasIdentity()) openChat(pseudo);
        n.close();
      };
      return true;
    } catch (e) { return false; }
  }
  // Appelée directement par le clic (geste utilisateur exigé par
  // iOS) : requestPermission est invoqué sans await préalable.
  async function requestNotifications() {
    var perm = notifPermission();
    if (perm === 'unsupported') {
      if (isIOS && !isStandalone) {
        $('installHint').classList.remove('hidden');
        toast('Installe d\'abord l\'appli sur l\'écran d\'accueil '
          + '(Partager > Sur l\'écran d\'accueil), ouvre l\'icône '
          + 'Messages, puis touche la cloche. iOS 16.4+ requis.');
      } else {
        toast('Notifications non disponibles ici. Sur iPhone : '
          + 'iOS 16.4+ et appli installée sur l\'écran d\'accueil.');
      }
      updateNotifUi();
      return;
    }
    if (perm === 'denied') {
      toast('Notifications refusées. Réglages iPhone > '
        + 'Notifications > Messages > Autoriser les notifications, '
        + 'puis rouvre l\'appli.');
      updateNotifUi();
      return;
    }
    if (perm === 'granted') {
      var ok = await showLocalNotification('Pixel Messages',
        'Les notifications sont activées. Tu seras prévenu dès '
        + 'qu\'un message Wi-Fi arrive appli ouverte ou récemment '
        + 'en arrière-plan.', null);
      toast(ok ? 'Notification de test envoyée.'
        : 'Notifications autorisées, mais l\'envoi du test a échoué.');
      updateBadge();
      updateNotifUi();
      return;
    }
    var result;
    try {
      result = Notification.requestPermission();
      if (result && result.then) result = await result;
    } catch (e) {
      // Ancienne forme avec callback.
      result = await new Promise(function (resolve) {
        try { Notification.requestPermission(resolve); }
        catch (e2) { resolve('denied'); }
      });
    }
    updateNotifUi();
    updateBadge();
    if (result === 'granted' || notifPermission() === 'granted') {
      toast('Notifications activées.');
      showLocalNotification('Pixel Messages',
        'Notifications activées : tu seras prévenu dès qu\'un '
        + 'message Wi-Fi arrive appli ouverte ou récemment en '
        + 'arrière-plan.', null);
    } else {
      toast('Notifications non autorisées. Tu peux réessayer avec '
        + 'la cloche en haut à droite.');
    }
  }
  // changed = pseudos ayant reçu au moins un message ; before =
  // non-lus avant réception (pour compter les nouveaux).
  function notifyNewMessages(changed, before, isFirstReceive) {
    updateBadge();
    // Premier relevé après ouverture : les messages arrivés appli
    // fermée sont déjà visibles dans la liste + badge, pas de
    // rafale de notifications pour du vieux courrier.
    if (isFirstReceive || !changed.length) return;
    var convs = {};
    client.loadConvs().forEach(function (c) { convs[c.pseudo] = c; });
    changed.forEach(function (pseudo) {
      var viewing = !document.hidden && currentView === 'chat'
        && openPseudo === pseudo;
      if (viewing) return; // déjà sous les yeux
      var conv = convs[pseudo] || {};
      var prevUnread = (before[pseudo] && before[pseudo].unread) || 0;
      var delta = Math.max(1, (conv.unread || 0) - prevUnread);
      var preview = conv.lastBody || 'Nouveau message Wi-Fi';
      if (preview.length > 120) preview = preview.slice(0, 117) + '…';
      var title = '@' + pseudo
        + (delta > 1 ? ' · ' + delta + ' nouveaux messages' : '');
      showLocalNotification(title, preview, pseudo);
      if (!document.hidden) {
        // Au premier plan, iOS peut ne pas montrer la bannière :
        // ce bandeau dans l'appli garantit l'alerte visible.
        toast('Nouveau message de @' + pseudo + ' : ' + preview, 4000);
      }
    });
  }

  // Un seul relevé à la fois : à 1,5 s, un média lent ne doit pas
  // faire se chevaucher deux réceptions (doublons / double notif).
  async function receive(showErrors) {
    if (receiveInFlight) return false;
    receiveInFlight = true;
    try {
      return await receiveInner(showErrors);
    } finally {
      receiveInFlight = false;
    }
  }
  async function receiveInner(showErrors) {
    var before = {};
    client.loadConvs().forEach(function (c) {
      before[c.pseudo] = { unread: c.unread || 0 };
    });
    var isFirstReceive = !firstReceiveDone;
    try {
      // Discussion ouverte mais appli en arrière-plan : le message
      // compte comme non lu (badge + notification), il n'est pas
      // sous les yeux.
      var changed = await client.receiveMessages(
        (!document.hidden && currentView === 'chat') ? openPseudo : null);
      firstReceiveDone = true;
      if (changed.length) {
        if (currentView === 'list') renderList();
        if (currentView === 'chat') renderChat();
      }
      notifyNewMessages(changed, before, isFirstReceive);
      return true;
    } catch (e) {
      if (e.keyChanged) {
        if (confirm(e.message + '\n\nAccepter la nouvelle clé ?')) {
          try {
            await client.lookupPublicKey(e.keyChanged, true);
            return receiveInner(showErrors);
          } catch (e2) { if (showErrors) toast(e2.message); }
        }
        return false;
      }
      if (showErrors) toast(e.message);
      return false;
    }
  }

  async function retryPending() {
    lastRetryPendingAt = Date.now();
    var pending = client.pendingMessages();
    for (var i = 0; i < pending.length; i++) {
      try {
        await client.sendMessage(pending[i].pseudo, pending[i].msg.id,
          pending[i].msg.body, pending[i].msg.date);
        client.markSent(pending[i].pseudo, pending[i].msg.id);
      } catch (e) { /* on réessaiera au prochain passage */ }
    }
    // Médias en attente : renvoyer morceaux + manifeste (même id et
    // même date, les morceaux déjà déposés sont simplement écrasés).
    var pendingMedia = client.pendingMediaMessages();
    for (var j = 0; j < pendingMedia.length; j++) {
      var p = pendingMedia[j];
      if (mediaProgress[p.msg.id]) continue; // envoi déjà en cours
      try {
        await client.sendMedia(p.pseudo, p.msg.id, p.msg.kind,
          PM.dataUrlBytes(p.msg.media), p.msg.dur, p.msg.date,
          progressFn(p.msg.id));
        client.markSent(p.pseudo, p.msg.id);
      } catch (e) { /* on réessaiera au prochain passage */ }
      delete mediaProgress[p.msg.id];
    }
    if ((pending.length || pendingMedia.length)
        && currentView === 'chat') renderChat();
  }

  function progressFn(id) {
    return function (done, total) {
      mediaProgress[id] = 'Envoi… ' + done + '/' + total;
      if (currentView === 'chat') renderChat();
    };
  }

  function retryPendingThrottled() {
    if (Date.now() - lastRetryPendingAt < 10000) return;
    retryPending();
  }
  function startPolling() {
    stopPolling();
    pollTimer = setInterval(function () {
      if (!client.hasIdentity()) return;
      var now = Date.now();
      // Arrière-plan récent (< 2 min) : même rythme rapide, tant
      // qu'iOS laisse le JavaScript tourner, pour notifier dès
      // l'arrivée. Ensuite on espace à 15 s (iOS suspend de toute
      // façon l'appli fermée : pas de notification instantanée
      // sans serveur Web Push VAPID).
      if (document.hidden && hiddenSince
          && now - hiddenSince > 120000 && now - lastPollAt < 15000) {
        return;
      }
      lastPollAt = now;
      receive(false);
      retryPendingThrottled();
    }, POLL_MS);
  }
  function stopPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
  }

  function openChat(pseudo) {
    openPseudo = pseudo;
    client.touchConv(pseudo, null, 0, 0, true);
    updateBadge();
    show('chat');
    renderChat();
    receive(true);
    retryPending();
    startPolling();
  }

  // ---------- Actions ----------
  async function doCreate() {
    var pseudo = PM.normalizePseudo($('createPseudo').value);
    var code = $('createCode').value;
    var code2 = $('createCode2').value;
    var err = PM.validatePseudo(pseudo) || PM.validateCode(code);
    if (err) return toast(err);
    if (code !== code2) return toast('Les deux codes secrets ne sont pas identiques.');
    busy(true);
    try {
      await client.register(pseudo, code);
      toast('Pseudo @' + pseudo + ' créé. Bienvenue !');
      show('new'); // demande immédiate du @ à contacter, comme Android
      startPolling();
    } catch (e) { toast(e.message); }
    busy(false);
  }

  async function doLogin() {
    var pseudo = PM.normalizePseudo($('loginPseudo').value);
    var code = $('loginCode').value;
    var err = PM.validatePseudo(pseudo) || PM.validateCode(code);
    if (err) return toast(err);
    busy(true);
    try {
      await client.login(pseudo, code);
      toast('Connecté comme @' + pseudo + '.');
      show('list');
      renderList();
      receive(true);
      startPolling();
    } catch (e) { toast(e.message); }
    busy(false);
  }

  async function doStartChat() {
    var pseudo = PM.normalizePseudo($('contactPseudo').value);
    var err = PM.validatePseudo(pseudo);
    if (err) return toast(err);
    if (pseudo === client.myPseudo()) {
      return toast('C\'est ton propre pseudo. Rentre celui de l\'autre personne.');
    }
    busy(true);
    try {
      var pub = await client.lookupPublicKey(pseudo, false);
      if (pub == null) {
        toast('Le pseudo @' + pseudo + ' n\'existe pas encore. Demande-lui d\'ouvrir Pixel Messages et de créer son pseudo.');
        busy(false);
        return;
      }
      client.touchConv(pseudo, null, 0, 0, false);
      busy(false);
      openChat(pseudo);
    } catch (e) {
      busy(false);
      if (e.keyChanged && confirm(e.message + '\n\nAccepter la nouvelle clé ?')) {
        try {
          await client.lookupPublicKey(pseudo, true);
          client.touchConv(pseudo, null, 0, 0, false);
          openChat(pseudo);
          return;
        } catch (e2) { toast(e2.message); return; }
      }
      toast(e.message);
    }
  }

  async function doSend() {
    var text = $('composerText').value.trim();
    if (!text || !openPseudo) return;
    if (text.length > PM.MAX_TEXT_LENGTH) {
      return toast('Message trop long (1 000 caractères maximum).');
    }
    var id = newId();
    var date = Date.now();
    client.addLocalMessage(openPseudo, id, text, date, true, true);
    client.touchConv(openPseudo, text, date, 0, true);
    $('composerText').value = '';
    autoGrow();
    renderChat();
    try {
      await client.sendMessage(openPseudo, id, text, date);
      client.markSent(openPseudo, id);
      renderChat();
    } catch (e) {
      if (e.keyChanged && confirm(e.message + '\n\nAccepter la nouvelle clé et renvoyer ?')) {
        try {
          await client.lookupPublicKey(openPseudo, true);
          // La clé épinglée a changé : l'ancien cache ne sert plus,
          // on renvoie avec la nouvelle clé.
          storage.set('pm_pub_' + openPseudo,
            storage.get('pm_pub_' + openPseudo));
          await client.sendMessage(openPseudo, id, text, date);
          client.markSent(openPseudo, id);
          renderChat();
          return;
        } catch (e2) { toast(e2.message); return; }
      }
      toast(e.message + ' Le message reste en attente et repartira tout seul.');
    }
  }

  // ---------- Envoi média (photo / vocal) ----------
  async function doSendMedia(kind, bytes, dur) {
    if (!openPseudo) return;
    if (bytes.length > PM.MEDIA_MAX_BYTES) {
      return toast('Fichier trop gros pour la messagerie Wi-Fi (240 Ko max après compression).');
    }
    var id = newId();
    var date = Date.now();
    var pseudo = openPseudo;
    client.addLocalMedia(pseudo, id, kind,
      PM.mediaDataUrl(kind, bytes), dur, date, true, true);
    client.touchConv(pseudo, PM.mediaPreview(kind), date, 0, true);
    mediaProgress[id] = 'Envoi…';
    renderChat();
    try {
      await client.sendMedia(pseudo, id, kind, bytes, dur, date,
        progressFn(id));
      client.markSent(pseudo, id);
    } catch (e) {
      if (e.keyChanged && confirm(e.message
          + '\n\nAccepter la nouvelle clé et renvoyer ?')) {
        try {
          await client.lookupPublicKey(pseudo, true);
          await client.sendMedia(pseudo, id, kind, bytes, dur, date,
            progressFn(id));
          client.markSent(pseudo, id);
        } catch (e2) { toast(e2.message); }
      } else {
        toast(e.message
          + ' Le média reste en attente et repartira tout seul.');
      }
    }
    delete mediaProgress[id];
    if (currentView === 'chat') renderChat();
  }

  // Photo : réduction canvas 1024 px max, JPEG, cible <= 200 Ko
  // (qualité puis taille baissées jusqu'à tenir, comme Android).
  function loadImageFile(file) {
    if (window.createImageBitmap) {
      return createImageBitmap(file, { imageOrientation: 'from-image' })
        .catch(function () { return createImageBitmap(file); })
        .catch(function () { return loadImageFileFallback(file); });
    }
    return loadImageFileFallback(file);
  }
  function loadImageFileFallback(file) {
    return new Promise(function (resolve, reject) {
      var url = URL.createObjectURL(file);
      var img = new Image();
      img.onload = function () { URL.revokeObjectURL(url); resolve(img); };
      img.onerror = function () {
        URL.revokeObjectURL(url);
        reject(new Error('image illisible'));
      };
      img.src = url;
    });
  }
  function canvasJpegBytes(canvas, quality) {
    return new Promise(function (resolve) {
      if (canvas.toBlob) {
        canvas.toBlob(function (blob) {
          if (!blob) return resolve(null);
          blob.arrayBuffer().then(function (buf) {
            resolve(new Uint8Array(buf));
          }, function () { resolve(null); });
        }, 'image/jpeg', quality);
      } else {
        try {
          resolve(PM.dataUrlBytes(canvas.toDataURL('image/jpeg', quality)));
        } catch (e) { resolve(null); }
      }
    });
  }
  async function compressPhoto(file) {
    var img = await loadImageFile(file);
    var w0 = img.width, h0 = img.height;
    if (!w0 || !h0) throw new Error('image illisible');
    var maxSide = 1024;
    var qualities = [0.82, 0.72, 0.6, 0.48, 0.36];
    var best = null;
    while (maxSide >= 320) {
      var scale = Math.min(1, maxSide / Math.max(w0, h0));
      var canvas = document.createElement('canvas');
      canvas.width = Math.max(1, Math.round(w0 * scale));
      canvas.height = Math.max(1, Math.round(h0 * scale));
      canvas.getContext('2d').drawImage(img, 0, 0,
        canvas.width, canvas.height);
      for (var q = 0; q < qualities.length; q++) {
        var bytes = await canvasJpegBytes(canvas, qualities[q]);
        if (!bytes) continue;
        best = bytes;
        if (bytes.length <= 200 * 1024) return bytes;
      }
      maxSide = Math.round(maxSide * 0.75);
    }
    if (best && best.length <= PM.MEDIA_MAX_BYTES) return best;
    throw new Error('photo trop lourde même après compression');
  }
  async function doPhotoChosen(file) {
    if (!file || !openPseudo) return;
    busy(true);
    var bytes;
    try {
      bytes = await compressPhoto(file);
    } catch (e) {
      busy(false);
      return toast('Impossible de préparer cette photo (' + e.message + ').');
    }
    busy(false);
    doSendMedia('photo', bytes, 0);
  }

  // Vocal : MediaRecorder si le navigateur le permet (Safari iPhone
  // récent : MP4/AAC). 60 s max, envoi au format du navigateur.
  var recorder = null;
  var recordChunks = [];
  var recordStart = 0;
  var recordTimer = null;
  var recordStream = null;
  var recordCancelled = false;

  function stopRecordUi() {
    clearInterval(recordTimer);
    recordTimer = null;
    $('recordBar').classList.add('hidden');
    $('micBtn').disabled = false;
    if (recordStream) {
      recordStream.getTracks().forEach(function (t) { t.stop(); });
      recordStream = null;
    }
  }
  async function startRecording() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia
        || typeof MediaRecorder === 'undefined') {
      return toast('L\'enregistrement vocal n\'est pas disponible dans '
        + 'ce navigateur. Tu peux quand même recevoir des vocaux.');
    }
    var stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (e) {
      return toast('Micro refusé ou indisponible. Autorise le micro '
        + 'pour enregistrer un vocal.');
    }
    var mimes = ['audio/mp4', 'audio/aac', 'audio/webm;codecs=opus',
      'audio/webm', 'audio/ogg;codecs=opus', ''];
    var mime = '';
    for (var i = 0; i < mimes.length; i++) {
      if (!mimes[i] || MediaRecorder.isTypeSupported(mimes[i])) {
        mime = mimes[i];
        break;
      }
    }
    recordChunks = [];
    recordCancelled = false;
    recordStream = stream;
    try {
      recorder = new MediaRecorder(stream, mime
        ? { mimeType: mime, audioBitsPerSecond: 32000 } : undefined);
    } catch (e) {
      stopRecordUi();
      return toast('Enregistrement vocal impossible dans ce navigateur.');
    }
    recorder.ondataavailable = function (ev) {
      if (ev.data && ev.data.size) recordChunks.push(ev.data);
    };
    recorder.onstop = async function () {
      var dur = Math.max(1, Math.round((Date.now() - recordStart) / 1000));
      var blob = new Blob(recordChunks,
        { type: recorder.mimeType || mime || 'audio/mp4' });
      var cancelled = recordCancelled;
      recorder = null;
      stopRecordUi();
      if (cancelled) return;
      if (blob.size < 100) return toast('Vocal trop court.');
      if (blob.size > PM.MEDIA_MAX_BYTES) {
        return toast('Vocal trop long (240 Ko max, environ 60 secondes).');
      }
      var bytes = new Uint8Array(await blob.arrayBuffer());
      doSendMedia('voice', bytes, dur);
    };
    recordStart = Date.now();
    recorder.start();
    $('recordBar').classList.remove('hidden');
    $('micBtn').disabled = true;
    $('recordTime').textContent = '0:00';
    recordTimer = setInterval(function () {
      var sec = Math.floor((Date.now() - recordStart) / 1000);
      $('recordTime').textContent = fmtDur(sec);
      if (sec >= 60 && recorder && recorder.state !== 'inactive') {
        recorder.stop(); // 60 s max, envoi automatique
      }
    }, 250);
  }
  function finishRecording(cancelled) {
    if (!recorder || recorder.state === 'inactive') {
      stopRecordUi();
      return;
    }
    recordCancelled = cancelled;
    recorder.stop();
  }

  // ---------- Emojis (insertion dans le texte, rendu natif iPhone) ----------
  var EMOJIS = ('😀 😂 🤣 😊 😍 😘 😎 🤔 😴 😭 😡 🥳 👍 👎 👏 🙏 💪 '
    + '🔥 ❤️ 💙 💚 💛 🧡 💜 🖤 🤍 💔 ✨ ⭐ 🎉 🎂 🎁 ⚽ 🏀 🎮 🎵 '
    + '📷 🐶 🐱 🌞 🌙 ☔ ❄️ 🍕 🍔 🍟 🍎 🍓 ☕ 🚗 ✈️ 🏠 📱 💻 '
    + '✅ ❌ ❓ ❗ 💯 👀 🙌 🤝 👋 🤙 👌 ✌️ 🤞 🫶 😅 😉 😋 🤩 😇 '
    + '🥰 😜 🤪 😏 🙄 😬 🤯 🥶 🥵').split(' ');
  function buildEmojiPanel() {
    $('emojiPanel').innerHTML = EMOJIS.map(function (e) {
      return '<button type="button" data-emoji="' + e + '">' + e
        + '</button>';
    }).join('');
    Array.prototype.forEach.call($('emojiPanel').children, function (btn) {
      btn.addEventListener('click', function () {
        insertAtCursor(btn.getAttribute('data-emoji'));
      });
    });
  }
  function insertAtCursor(text) {
    var ta = $('composerText');
    var start = ta.selectionStart == null ? ta.value.length
      : ta.selectionStart;
    var end = ta.selectionEnd == null ? ta.value.length : ta.selectionEnd;
    ta.value = (ta.value.substring(0, start) + text
      + ta.value.substring(end)).substring(0, 1000);
    var pos = Math.min(start + text.length, ta.value.length);
    ta.focus();
    try { ta.setSelectionRange(pos, pos); } catch (e) {}
    autoGrow();
  }

  function autoGrow() {
    var ta = $('composerText');
    ta.style.height = 'auto';
    ta.style.height = Math.min(ta.scrollHeight, 120) + 'px';
  }

  // ---------- Branchements ----------
  $('createBtn').addEventListener('click', doCreate);
  $('loginBtn').addEventListener('click', doLogin);
  $('showLoginBtn').addEventListener('click', function () {
    $('createBox').classList.add('hidden');
    $('loginBox').classList.remove('hidden');
  });
  $('showCreateBtn').addEventListener('click', function () {
    $('loginBox').classList.add('hidden');
    $('createBox').classList.remove('hidden');
  });
  $('newBtn').addEventListener('click', function () {
    $('contactPseudo').value = '';
    show('new');
  });
  $('startChatBtn').addEventListener('click', doStartChat);
  $('sendBtn').addEventListener('click', doSend);
  buildEmojiPanel();
  $('emojiBtn').addEventListener('click', function () {
    $('emojiPanel').classList.toggle('hidden');
  });
  $('photoBtn').addEventListener('click', function () {
    $('emojiPanel').classList.add('hidden');
    $('photoInput').click();
  });
  $('photoInput').addEventListener('change', function () {
    var file = this.files && this.files[0];
    this.value = '';
    doPhotoChosen(file);
  });
  $('micBtn').addEventListener('click', function () {
    $('emojiPanel').classList.add('hidden');
    startRecording();
  });
  $('recordSendBtn').addEventListener('click', function () {
    finishRecording(false);
  });
  $('recordCancelBtn').addEventListener('click', function () {
    finishRecording(true);
  });
  $('photoOverlay').addEventListener('click', function () {
    $('photoOverlay').classList.add('hidden');
    $('photoOverlayImg').removeAttribute('src');
  });
  $('composerText').addEventListener('input', autoGrow);
  $('composerText').addEventListener('keydown', function (e) {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); doSend(); }
  });
  $('backBtn').addEventListener('click', function () {
    if (recorder) finishRecording(true);
    $('emojiPanel').classList.add('hidden');
    openPseudo = null;
    show('list');
    renderList();
    updateBadge();
    receive(false);
  });
  $('infoBtn').addEventListener('click', function () {
    $('myPseudoInfo').textContent = client.myPseudo()
      ? 'Ton pseudo : @' + client.myPseudo() : '';
    updateNotifUi();
    show('info');
  });
  $('notifBtn').addEventListener('click', requestNotifications);
  $('notifBellBtn').addEventListener('click', requestNotifications);
  $('installHintClose').addEventListener('click', function () {
    $('installHint').classList.add('hidden');
    storage.set('pm_install_hint_closed', '1');
  });
  document.addEventListener('visibilitychange', function () {
    if (document.hidden) {
      hiddenSince = Date.now();
      return;
    }
    hiddenSince = 0;
    updateNotifUi();
    if (client.hasIdentity()) {
      // De retour sur une discussion ouverte : ses messages
      // arrivés en arrière-plan sont maintenant lus.
      if (currentView === 'chat' && openPseudo) {
        client.touchConv(openPseudo, null, 0, 0, true);
        updateBadge();
      }
      receive(false);
      retryPendingThrottled();
    }
  });
  window.addEventListener('pagehide', function () {
    hiddenSince = Date.now();
  });

  // Aide installation iPhone (Safari, pas encore sur l'écran d'accueil)
  if (isIOS && !isStandalone && !storage.get('pm_install_hint_closed')) {
    $('installHint').classList.remove('hidden');
  }

  if (!window.crypto || !crypto.subtle) {
    toast('Ce navigateur ne permet pas le chiffrement ici. Ouvre l\'appli depuis son adresse https dans Safari.');
  }

  // ---------- Démarrage ----------
  updateNotifUi();
  updateBadge();
  if (client.hasIdentity()) {
    show('list');
    renderList();
    client.refreshDirectoryIfNeeded();
    receive(true);
    retryPending();
    startPolling();
    // Arrivée depuis le clic d'une notification (appli fermée) :
    // ouvrir directement la discussion de l'expéditeur.
    try {
      var chatParam = new URLSearchParams(window.location.search)
        .get('chat');
      if (chatParam) {
        var chatPseudo = PM.normalizePseudo(chatParam);
        if (!PM.validatePseudo(chatPseudo)
            && chatPseudo !== client.myPseudo()) {
          openChat(chatPseudo);
        }
        if (window.history && history.replaceState) {
          history.replaceState(null, '', window.location.pathname);
        }
      }
    } catch (e) { /* paramètre illisible : liste normale */ }
  } else {
    show('onboarding');
  }

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js')
      .then(function (reg) { swRegistration = reg; })
      .catch(function () {});
    // Clic sur une notification locale : ouvrir la discussion.
    navigator.serviceWorker.addEventListener('message', function (ev) {
      if (ev.data && ev.data.type === 'pm-open-chat' && ev.data.pseudo
          && client.hasIdentity()) {
        openChat(ev.data.pseudo);
      }
    });
  }
})();
