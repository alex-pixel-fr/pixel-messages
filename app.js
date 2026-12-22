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

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  var toastTimer = null;
  function toast(message) {
    var t = $('toast');
    t.textContent = message;
    t.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.add('hidden'); }, 6000);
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
  }

  function renderChat() {
    if (!openPseudo) return;
    var msgs = client.loadThread(openPseudo);
    $('messages').innerHTML = msgs.map(function (m) {
      var cls = m.mine ? 'mine' : 'theirs';
      return '<div class="bubble ' + cls + (m.pending ? ' pending' : '') + '">'
        + esc(m.body) + '</div>'
        + '<div class="msg-meta ' + cls + '">' + fmtTime(m.date)
        + (m.pending ? ' · en attente d\'envoi' : '') + '</div>';
    }).join('');
    window.scrollTo(0, document.body.scrollHeight);
  }

  async function receive(showErrors) {
    try {
      var changed = await client.receiveMessages(
        currentView === 'chat' ? openPseudo : null);
      if (changed.length) {
        if (currentView === 'list') renderList();
        if (currentView === 'chat') renderChat();
      }
      return true;
    } catch (e) {
      if (e.keyChanged) {
        if (confirm(e.message + '\n\nAccepter la nouvelle clé ?')) {
          try {
            await client.lookupPublicKey(e.keyChanged, true);
            return receive(showErrors);
          } catch (e2) { if (showErrors) toast(e2.message); }
        }
        return false;
      }
      if (showErrors) toast(e.message);
      return false;
    }
  }

  async function retryPending() {
    var pending = client.pendingMessages();
    for (var i = 0; i < pending.length; i++) {
      try {
        await client.sendMessage(pending[i].pseudo, pending[i].msg.id,
          pending[i].msg.body, pending[i].msg.date);
        client.markSent(pending[i].pseudo, pending[i].msg.id);
      } catch (e) { /* on réessaiera au prochain passage */ }
    }
    if (pending.length && currentView === 'chat') renderChat();
  }

  function startPolling() {
    stopPolling();
    pollTimer = setInterval(function () {
      if (document.hidden) return;
      if (currentView === 'chat') { receive(false); retryPending(); }
      else if (currentView === 'list') { receive(false); }
    }, 5000);
  }
  function stopPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
  }

  function openChat(pseudo) {
    openPseudo = pseudo;
    client.touchConv(pseudo, null, 0, 0, true);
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
    var id = (crypto.randomUUID ? crypto.randomUUID()
      : 'm-' + Date.now() + '-' + Math.random().toString(36).slice(2));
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
  $('composerText').addEventListener('input', autoGrow);
  $('composerText').addEventListener('keydown', function (e) {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); doSend(); }
  });
  $('backBtn').addEventListener('click', function () {
    openPseudo = null;
    show('list');
    renderList();
    receive(false);
  });
  $('infoBtn').addEventListener('click', function () {
    $('myPseudoInfo').textContent = client.myPseudo()
      ? 'Ton pseudo : @' + client.myPseudo() : '';
    show('info');
  });
  $('installHintClose').addEventListener('click', function () {
    $('installHint').classList.add('hidden');
    storage.set('pm_install_hint_closed', '1');
  });
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden && client.hasIdentity()) {
      receive(false);
      retryPending();
    }
  });

  // Aide installation iPhone (Safari, pas encore sur l'écran d'accueil)
  var isIOS = /iPhone|iPad|iPod/.test(navigator.userAgent);
  var standalone = window.navigator.standalone === true
    || window.matchMedia('(display-mode: standalone)').matches;
  if (isIOS && !standalone && !storage.get('pm_install_hint_closed')) {
    $('installHint').classList.remove('hidden');
  }

  if (!window.crypto || !crypto.subtle) {
    toast('Ce navigateur ne permet pas le chiffrement ici. Ouvre l\'appli depuis son adresse https dans Safari.');
  }

  // ---------- Démarrage ----------
  if (client.hasIdentity()) {
    show('list');
    renderList();
    client.refreshDirectoryIfNeeded();
    receive(true);
    retryPending();
    startPolling();
  } else {
    show('onboarding');
  }

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').catch(function () {});
  }
})();
