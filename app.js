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
  var lastAckCheckAt = 0; // vérification ack/<contact> ~toutes les 4 s
  var seenRetryAt = {}; // pseudo -> pas de nouvel essai SEEN1 avant
  var listProfileRefreshInFlight = false;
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

  // ---------- Profils 2.0 (nom d'affichage + photo) ----------
  function contactName(pseudo) {
    return client.contactProfile(pseudo).name;
  }
  function titleFor(pseudo) {
    return contactName(pseudo) || ('@' + pseudo);
  }
  // Avatar rond : photo si le contact en a une, sinon lettre.
  function avatarHtml(pseudo, extraClass) {
    var profile = client.contactProfile(pseudo);
    var inner = profile.avatar
      ? '<img src="data:image/jpeg;base64,' + esc(profile.avatar)
        + '" alt="">'
      : esc((profile.name || pseudo).charAt(0));
    return '<div class="avatar ' + (extraClass || '') + '">'
      + inner + '</div>';
  }
  function fillAvatarEl(el, name, pseudo, avatarB64) {
    if (avatarB64) {
      el.innerHTML = '<img src="data:image/jpeg;base64,'
        + esc(avatarB64) + '" alt="">';
    } else {
      el.textContent = (name || pseudo || '?').charAt(0);
    }
  }
  function renderChatHeader() {
    if (!openPseudo) return;
    var profile = client.contactProfile(openPseudo);
    $('title').textContent = profile.name || ('@' + openPseudo);
    $('subtitle').textContent = profile.name
      ? '@' + openPseudo + ' · Messagerie Wi-Fi / 4G'
      : 'Messagerie Wi-Fi / 4G';
    fillAvatarEl($('chatAvatar'), profile.name, openPseudo,
      profile.avatar);
  }
  function renderMyProfile() {
    var profile = client.myProfile();
    var pseudo = client.myPseudo() || '';
    fillAvatarEl($('myAvatar'), profile.name, pseudo, profile.avatar);
    $('myProfileName').textContent = profile.name || ('@' + pseudo);
    $('myProfilePseudo').textContent = pseudo ? '@' + pseudo : '';
    $('profileName').value = profile.name;
    $('removeAvatarBtn').classList.toggle('hidden', !profile.avatar);
    $('avatarBtn').textContent = profile.avatar
      ? 'Changer la photo de profil' : 'Choisir une photo de profil';
  }

  function show(view) {
    currentView = view;
    ['Onboarding', 'List', 'New', 'Chat', 'Info'].forEach(function (v) {
      $('view' + v).classList.toggle('hidden', v.toLowerCase() !== view);
    });
    var back = view === 'new' || view === 'chat' || view === 'info';
    $('backBtn').classList.toggle('hidden', !back);
    $('chatAvatar').classList.toggle('hidden',
      !(view === 'chat' && openPseudo));
    if (view === 'chat' && openPseudo) {
      renderChatHeader();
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
      var name = contactName(c.pseudo);
      return '<li data-pseudo="' + esc(c.pseudo) + '">'
        + avatarHtml(c.pseudo)
        + '<div class="conv-main"><div class="conv-name">'
        + (name
          ? esc(name) + ' <span class="conv-pseudo">@'
            + esc(c.pseudo) + '</span>'
          : '@' + esc(c.pseudo))
        + '</div>'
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
    refreshListProfiles(convs);
  }

  // Nom/photo/feat des contacts de la liste, en arrière-plan
  // (GET dir throttlé côté client) ; réaffiche si ça a changé.
  function refreshListProfiles(convs) {
    if (listProfileRefreshInFlight || !convs.length) return;
    listProfileRefreshInFlight = true;
    var before = {};
    convs.forEach(function (c) {
      var p = client.contactProfile(c.pseudo);
      before[c.pseudo] = p.name + '|' + p.avatar + '|' + p.feat;
    });
    Promise.all(convs.map(function (c) {
      return client.refreshContactProfile(c.pseudo, false)
        .catch(function () { return null; });
    })).then(function () {
      listProfileRefreshInFlight = false;
      var changed = convs.some(function (c) {
        var p = client.contactProfile(c.pseudo);
        return before[c.pseudo] !== p.name + '|' + p.avatar + '|' + p.feat;
      });
      if (changed && currentView === 'list') renderList();
      if (changed && currentView === 'chat') renderChatHeader();
    });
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

  // Statut sous mon dernier message envoyé : Envoi… / Envoyé /
  // Reçu / Vu (delivered/seen persistés dans l'historique local).
  function statusText(m) {
    if (m.pending) return 'Envoi…';
    if (m.seen) return 'Vu';
    if (m.delivered) return 'Reçu';
    return 'Envoyé';
  }
  function renderChat() {
    if (!openPseudo) return;
    var msgs = client.loadThread(openPseudo);
    var lastMineId = null;
    msgs.forEach(function (m) { if (m.mine) lastMineId = m.id; });
    $('messages').innerHTML = msgs.map(function (m) {
      var cls = m.mine ? 'mine' : 'theirs';
      var meta = fmtTime(m.date);
      if (m.mine && m.id === lastMineId) {
        meta += ' · ' + statusText(m);
      } else if (m.pending && !mediaProgress[m.id]) {
        meta += ' · en attente d\'envoi';
      }
      return bubbleHtml(m)
        + '<div class="msg-meta ' + cls + '">' + meta + '</div>';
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
      var title = titleFor(pseudo)
        + (delta > 1 ? ' · ' + delta + ' nouveaux messages' : '');
      showLocalNotification(title, preview, pseudo);
      if (!document.hidden) {
        // Au premier plan, iOS peut ne pas montrer la bannière :
        // ce bandeau dans l'appli garantit l'alerte visible.
        toast('Nouveau message de ' + titleFor(pseudo) + ' : '
          + preview, 4000);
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
      // Accusés Vu reçus : réafficher sans notification.
      var receipts = client.drainReceiptUpdates();
      if (changed.length || receipts.length) {
        if (currentView === 'list' && changed.length) renderList();
        if (currentView === 'chat') renderChat();
      }
      notifyNewMessages(changed, before, isFirstReceive);
      // Message arrivé discussion ouverte : accusé Vu tout de suite.
      if (changed.length) maybeSendSeen();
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

  // ---------- Accusés Vu (SEEN1) et Reçu (ack) ----------
  var seenSendInFlight = false;
  // Discussion ouverte et visible : signaler le dernier message
  // reçu, seulement si son id a changé depuis le dernier signal
  // (persisté). Contact sans feat>=2 : sendSeen n'envoie rien
  // (ancienne version), on réessaiera plus tard au cas où il
  // met à jour son appli.
  async function maybeSendSeen() {
    if (seenSendInFlight || !openPseudo || document.hidden
        || currentView !== 'chat' || !client.hasIdentity()) return;
    var pseudo = openPseudo;
    var msgs = client.loadThread(pseudo);
    var lastTheirs = null;
    msgs.forEach(function (m) { if (!m.mine) lastTheirs = m; });
    if (!lastTheirs) return;
    if (storage.get('pm_seen_sent_' + pseudo) === lastTheirs.id) return;
    if (Date.now() < (seenRetryAt[pseudo] || 0)) return;
    seenSendInFlight = true;
    try {
      var sent = await client.sendSeen(pseudo, lastTheirs.id,
        lastTheirs.date);
      if (sent) {
        storage.set('pm_seen_sent_' + pseudo, lastTheirs.id);
        delete seenRetryAt[pseudo];
      } else {
        seenRetryAt[pseudo] = Date.now() + 60000;
      }
    } catch (e) {
      // Boîte pleine / réseau : réessai espacé, jamais en boucle.
      seenRetryAt[pseudo] = Date.now() + 15000;
    } finally {
      seenSendInFlight = false;
    }
  }
  // Vérifie ack/<contact> pendant le polling discussion ouverte,
  // toutes les ~4 s et seulement tant que mon dernier message
  // n'est pas encore reçu/vu.
  async function checkAcksThrottled(force) {
    if (!openPseudo || document.hidden || currentView !== 'chat'
        || !client.hasIdentity()) return;
    var now = Date.now();
    if (!force && now - lastAckCheckAt < 4000) return;
    var msgs = client.loadThread(openPseudo);
    var lastMine = null;
    msgs.forEach(function (m) { if (m.mine) lastMine = m; });
    if (!lastMine || lastMine.pending || lastMine.delivered
        || lastMine.seen) return;
    lastAckCheckAt = now;
    var pseudo = openPseudo;
    try {
      var changed = await client.checkAcks(pseudo);
      if (changed && currentView === 'chat' && openPseudo === pseudo) {
        renderChat();
      }
    } catch (e) { /* réseau : prochain tour dans ~4 s */ }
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
      checkAcksThrottled(false);
      maybeSendSeen();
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
    // Profil du contact (nom/photo/feat) en arrière-plan, throttlé.
    client.refreshContactProfile(pseudo, false).then(function () {
      if (currentView === 'chat' && openPseudo === pseudo) {
        renderChatHeader();
      }
      maybeSendSeen();
    }).catch(function () { /* clé changée/réseau : géré à l'envoi */ });
    maybeSendSeen();
    checkAcksThrottled(true);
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
      await client.register(pseudo, code, $('createName').value);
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

  // ---------- Mon profil : nom + photo ----------
  async function doSaveName() {
    if (!client.hasIdentity()) {
      return toast('Crée d\'abord ton pseudo, puis reviens ici.');
    }
    busy(true);
    try {
      await client.setDisplayName($('profileName').value);
      renderMyProfile();
      toast(client.myProfile().name
        ? 'Nom d\'affichage enregistré : ' + client.myProfile().name
        : 'Nom d\'affichage retiré.');
    } catch (e) { toast(e.message); }
    busy(false);
  }
  // Photo de profil : recadrage carré centré, 96x96, JPEG ~0,7,
  // qualité (puis taille) baissée jusqu'à tenir en 20000 car. base64.
  async function makeAvatarBase64(file) {
    var img = await loadImageFile(file);
    var w0 = img.width, h0 = img.height;
    if (!w0 || !h0) throw new Error('image illisible');
    var side = Math.min(w0, h0);
    var sx = Math.round((w0 - side) / 2);
    var sy = Math.round((h0 - side) / 2);
    var attempts = [
      [96, 0.7], [96, 0.55], [96, 0.42], [96, 0.3],
      [72, 0.5], [64, 0.42], [48, 0.4]
    ];
    for (var i = 0; i < attempts.length; i++) {
      var size = attempts[i][0];
      var canvas = document.createElement('canvas');
      canvas.width = size;
      canvas.height = size;
      var ctx = canvas.getContext('2d');
      ctx.fillStyle = '#ffffff'; // JPEG : pas de transparence
      ctx.fillRect(0, 0, size, size);
      ctx.drawImage(img, sx, sy, side, side, 0, 0, size, size);
      var dataUrl = canvas.toDataURL('image/jpeg', attempts[i][1]);
      var b64 = dataUrl.substring(dataUrl.indexOf(',') + 1);
      if (b64.length <= PM.AVATAR_MAX_B64) return b64;
    }
    throw new Error('photo trop lourde même en vignette');
  }
  async function doAvatarChosen(file) {
    if (!file) return;
    if (!client.hasIdentity()) {
      return toast('Crée d\'abord ton pseudo, puis reviens ici.');
    }
    busy(true);
    try {
      var b64 = await makeAvatarBase64(file);
      await client.setAvatar(b64);
      renderMyProfile();
      toast('Photo de profil enregistrée.');
    } catch (e) {
      toast('Impossible d\'enregistrer cette photo (' + e.message + ').');
    }
    busy(false);
  }
  async function doRemoveAvatar() {
    busy(true);
    try {
      await client.removeAvatar();
      renderMyProfile();
      toast('Photo de profil supprimée.');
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
  // Geste demandé : appui long sur le micro = enregistrement avec
  // compteur, relâcher = envoi, glisser vers le haut pendant
  // l'appui = annulation (retour visuel + indice). Repli tap :
  // appui court (ou geste interrompu par iOS, ou relâché pendant
  // la demande de permission micro) = l'enregistrement continue
  // avec les boutons Annuler / Envoyer, comme avant.
  var recorder = null;
  var recordChunks = [];
  var recordStart = 0;
  var recordTimer = null;
  var recordStream = null;
  var recordCancelled = false;
  var recordMode = 'tap'; // 'hold' (appui long) ou 'tap' (repli)
  var recordStarting = false;
  var hold = null; // geste en cours sur le micro
  var suppressMicClickUntil = 0;
  var HOLD_MIN_MS = 350; // en dessous : appui court = repli tap
  var CANCEL_SLIDE_PX = 60; // glisser vers le haut de 60 px = annuler

  function setRecordHint() {
    var hint = $('recordHint');
    if (recordMode === 'hold' && hold && hold.cancelArmed) {
      hint.textContent = 'Relâche pour annuler';
    } else if (recordMode === 'hold') {
      hint.textContent = 'Glisse vers le haut pour annuler';
    } else {
      hint.textContent = 'Enregistrement…';
    }
  }
  function setCancelArmed(on) {
    if (!hold) return;
    hold.cancelArmed = on;
    $('recordBar').classList.toggle('cancel-armed', on);
    $('micBtn').classList.toggle('cancel-armed', on);
    setRecordHint();
  }
  // Passe l'enregistrement en mode tap (boutons visibles) : repli
  // quand le geste d'appui long ne peut pas aller au bout.
  function switchToTapMode() {
    recordMode = 'tap';
    hold = null;
    $('recordBar').classList.remove('hold-mode', 'cancel-armed');
    $('micBtn').classList.remove('recording', 'cancel-armed');
    $('micBtn').disabled = true;
    setRecordHint();
  }
  function stopRecordUi() {
    clearInterval(recordTimer);
    recordTimer = null;
    $('recordBar').classList.add('hidden');
    $('recordBar').classList.remove('hold-mode', 'cancel-armed');
    $('micBtn').disabled = false;
    $('micBtn').classList.remove('recording', 'cancel-armed');
    hold = null;
    if (recordStream) {
      recordStream.getTracks().forEach(function (t) { t.stop(); });
      recordStream = null;
    }
  }
  async function startRecording(mode) {
    if (recorder || recordStarting) return;
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia
        || typeof MediaRecorder === 'undefined') {
      stopRecordUi();
      return toast('L\'enregistrement vocal n\'est pas disponible dans '
        + 'ce navigateur. Tu peux quand même recevoir des vocaux.');
    }
    recordStarting = true;
    recordMode = mode;
    var stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (e) {
      recordStarting = false;
      stopRecordUi();
      return toast('Micro refusé ou indisponible. Autorise le micro '
        + 'pour enregistrer un vocal.');
    }
    recordStarting = false;
    // Glissé vers le haut puis relâché avant le démarrage (ex.
    // pendant la demande de permission) : on n'enregistre pas.
    if (hold && hold.cancelledBeforeStart) {
      stream.getTracks().forEach(function (t) { t.stop(); });
      stopRecordUi();
      toast('Vocal annulé.');
      return;
    }
    // Relâché avant le démarrage (permission micro, appui court) :
    // repli tap, l'enregistrement continue avec les boutons.
    var releasedBeforeStart = !!(hold && hold.released);
    if (releasedBeforeStart) recordMode = 'tap';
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
    $('recordBar').classList.toggle('hold-mode', recordMode === 'hold');
    // En appui long, le micro ne doit pas être désactivé : iOS
    // couperait les événements du doigt (relâcher/glisser).
    $('micBtn').disabled = recordMode !== 'hold';
    if (releasedBeforeStart) switchToTapMode(); else setRecordHint();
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

  // ---------- Geste micro : appui long / glisser / relâcher ----------
  function onMicPointerDown(e) {
    if (e.button && e.button > 0) return;
    if (recorder || recordStarting || hold) return;
    e.preventDefault(); // pas de callout/scroll iOS pendant l'appui
    $('emojiPanel').classList.add('hidden');
    hold = {
      pointerId: e.pointerId, startAt: Date.now(), startY: e.clientY,
      cancelArmed: false, released: false, cancelledBeforeStart: false
    };
    try { $('micBtn').setPointerCapture(e.pointerId); } catch (err) {}
    $('micBtn').classList.add('recording');
    startRecording('hold');
  }
  function onMicPointerMove(e) {
    if (!hold || e.pointerId !== hold.pointerId) return;
    var dy = e.clientY - hold.startY;
    if (dy < -CANCEL_SLIDE_PX && !hold.cancelArmed) setCancelArmed(true);
    else if (dy > -30 && hold.cancelArmed) setCancelArmed(false);
  }
  function onMicPointerEnd(e, interrupted) {
    suppressMicClickUntil = Date.now() + 700;
    if (!hold || (e.pointerId != null
        && e.pointerId !== hold.pointerId)) return;
    var h = hold;
    var dur = Date.now() - h.startAt;
    if (!recorder) {
      // Pas encore démarré (permission micro en cours…) :
      // startRecording décidera (annulation ou repli tap).
      if (h.cancelArmed && !interrupted) {
        h.cancelledBeforeStart = true;
        $('micBtn').classList.remove('recording', 'cancel-armed');
        $('recordBar').classList.remove('cancel-armed');
      } else {
        h.released = true;
      }
      return;
    }
    if (interrupted) {
      // iOS a interrompu le geste (appel, scroll…) : on garde le
      // vocal, boutons Annuler / Envoyer en repli.
      switchToTapMode();
      toast('Enregistrement en cours : touche Envoyer ou Annuler.');
      return;
    }
    if (h.cancelArmed) {
      hold = null;
      finishRecording(true);
      toast('Vocal annulé.');
      return;
    }
    if (dur < HOLD_MIN_MS) {
      // Appui court = repli tap, comme avant le geste.
      switchToTapMode();
      return;
    }
    hold = null;
    finishRecording(false); // relâché : envoi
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
  // Micro : appui long = enregistrer, relâcher = envoyer, glisser
  // vers le haut = annuler. Le click ne sert qu'en repli (clavier,
  // navigateur sans Pointer Events) : après un geste tactile, le
  // click émulé est ignoré.
  $('micBtn').addEventListener('click', function () {
    if (Date.now() < suppressMicClickUntil) return;
    $('emojiPanel').classList.add('hidden');
    startRecording('tap');
  });
  if (window.PointerEvent) {
    $('micBtn').addEventListener('pointerdown', onMicPointerDown);
    $('micBtn').addEventListener('pointermove', onMicPointerMove);
    $('micBtn').addEventListener('pointerup', function (e) {
      onMicPointerEnd(e, false);
    });
    $('micBtn').addEventListener('pointercancel', function (e) {
      onMicPointerEnd(e, true);
    });
    // Filet de sécurité si la capture du pointeur échoue et que le
    // doigt se lève hors du bouton.
    window.addEventListener('pointerup', function (e) {
      if (hold) onMicPointerEnd(e, false);
    });
    window.addEventListener('pointercancel', function (e) {
      if (hold) onMicPointerEnd(e, true);
    });
  }
  $('micBtn').addEventListener('contextmenu', function (e) {
    e.preventDefault();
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
    renderMyProfile();
    updateNotifUi();
    show('info');
  });
  $('saveNameBtn').addEventListener('click', doSaveName);
  $('avatarBtn').addEventListener('click', function () {
    $('avatarInput').click();
  });
  $('avatarInput').addEventListener('change', function () {
    var file = this.files && this.files[0];
    this.value = '';
    doAvatarChosen(file);
  });
  $('removeAvatarBtn').addEventListener('click', doRemoveAvatar);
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
      maybeSendSeen();
      checkAcksThrottled(false);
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
    // Identité déjà présente : feat:2 dans dir/<moi> si besoin et
    // nom/photo locaux synchronisés depuis le serveur.
    client.syncMyProfileOnLaunch().then(function () {
      if (currentView === 'info') renderMyProfile();
    });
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
