// Interface Pixel Messages iPhone (PWA) — messagerie Wi-Fi/4G uniquement.
(function () {
  'use strict';
  var PM = window.PixelMessagesWifi;
  var storage = {
    get: function (k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) {} },
    remove: function (k) { try { localStorage.removeItem(k); } catch (e) {} }
  };
  var client = PM.createClient(storage);
  var currentView = 'onboarding';
  var openPseudo = null;
  var pollTimer = null;
  var mediaProgress = {}; // id -> "Envoi… 2/5" (transitoire, pas stocké)
  // Relevé des messages et signaux d'appel : appel en cours
  // (tout état) 700 ms, discussion ouverte 2 s, liste 4 s,
  // onglet caché 30 s (les navigateurs throttlent de toute
  // façon les minuteurs cachés). Appli fermée sur iPhone :
  // aucun relevé et pas de notification instantanée sans
  // serveur Web Push (voir la carte Notifications).
  var POLL_MS = 350; // tick local, requêtes throttlées ci-dessous
  var receiveInFlight = false;
  var firstReceiveDone = false;
  var lastRetryPendingAt = 0;
  var lastPollAt = 0;
  var hiddenSince = 0;
  var swRegistration = null;
  var lastBadgeTotal = -1;
  var lastAckCheckAt = 0; // vérification ack ~toutes les 15 s
  var lastReceiveAt = 0;
  var priorityRetryNotBefore = 0;
  var priorityRetryTimer = null;
  function schedulePriorityRetry(delayMs) {
    var delay = Math.max(1000, delayMs || 5000);
    priorityRetryNotBefore = Math.max(priorityRetryNotBefore,
      Date.now() + delay);
    if (priorityRetryTimer) clearTimeout(priorityRetryTimer);
    priorityRetryTimer = setTimeout(function () {
      priorityRetryTimer = null;
      retryPending();
    }, delay + 500);
  }
  var seenRetryAt = {}; // pseudo -> pas de nouvel essai SEEN1 avant
  var listProfileRefreshInFlight = false;
  var isIOS = /iPhone|iPad|iPod/.test(navigator.userAgent);
  var isStandalone = window.navigator.standalone === true
    || window.__PIXEL_NATIVE__ === true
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

  // ---------- Telecharger une image dans Telechargements ----------
  // Photo recue ou envoyee : bouton sous la photo dans la bulle
  // et bouton en plein ecran. Blob + a[download] : le fichier
  // arrive dans le dossier Telechargements du navigateur
  // (Fichiers > Telechargements sur iPhone). Nom date du
  // message, extension du format reel de la data URL.
  function photoDownloadName(dataUrl, date) {
    var m = /^data:image\/([a-z0-9.+-]+)/i.exec(dataUrl || '');
    var ext = m ? m[1].toLowerCase() : 'jpeg';
    if (ext === 'jpeg') ext = 'jpg';
    if (['jpg', 'png', 'gif', 'webp'].indexOf(ext) < 0) ext = 'jpg';
    var ms = Number(date);
    if (!ms || ms <= 0) return 'pixel-messages.' + ext;
    var d = new Date(ms);
    if (isNaN(d.getTime())) return 'pixel-messages.' + ext;
    function pad(n) { return ('0' + n).slice(-2); }
    return 'pixel-messages-' + d.getFullYear()
      + pad(d.getMonth() + 1) + pad(d.getDate()) + '-'
      + pad(d.getHours()) + pad(d.getMinutes()) + pad(d.getSeconds())
      + '.' + ext;
  }
  function downloadPhoto(dataUrl, date) {
    if (!dataUrl) { toast('Photo introuvable.'); return; }
    var name = photoDownloadName(dataUrl, date);
    try {
      var mimeMatch = /^data:([^;,]+)/.exec(dataUrl);
      var blob = new Blob([PM.dataUrlBytes(dataUrl)], {
        type: mimeMatch ? mimeMatch[1] : 'image/jpeg'
      });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = name;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      setTimeout(function () {
        if (a.parentNode) a.parentNode.removeChild(a);
        URL.revokeObjectURL(url);
      }, 4000);
      toast('Photo téléchargée : ' + name
        + ' (dossier Téléchargements)');
    } catch (e) {
      var opened = window.open(dataUrl, '_blank');
      toast(opened
        ? 'Photo ouverte : utilise le menu du navigateur '
          + 'pour l\'enregistrer.'
        : 'Téléchargement impossible sur ce navigateur.');
    }
  }
  var photoOverlayDate = 0;
  function openPhotoOverlay(dataUrl, date) {
    photoOverlayDate = Number(date) || 0;
    $('photoOverlayImg').src = dataUrl;
    $('photoOverlay').classList.remove('hidden');
  }

  // ---------- Profils 2.0 (nom d'affichage + photo) ----------
  function contactName(pseudo) {
    return client.customNameFor(pseudo)
      || client.contactProfile(pseudo).name;
  }
  function displayId(pseudo) {
    return PM.displayId ? PM.displayId(pseudo) : ('@' + pseudo);
  }
  function titleFor(pseudo) {
    return contactName(pseudo) || displayId(pseudo);
  }
  // Avatar rond : photo si le contact en a une, sinon lettre.
  function avatarHtml(pseudo, extraClass) {
    var profile = pseudo === client.myPseudo()
      ? client.myProfile() : client.contactProfile(pseudo);
    var inner = profile.avatar
      ? '<img src="data:image/jpeg;base64,' + esc(profile.avatar)
        + '" alt="">'
      : esc((contactName(pseudo) || pseudo).charAt(0));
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
    $('title').textContent = contactName(openPseudo) || displayId(openPseudo);
    var alias = client.localAlias(openPseudo);
    var pseudoLabel = alias !== openPseudo
      ? displayId(openPseudo) + ' → ' + displayId(alias)
      : displayId(openPseudo);
    var shownPhone = client.shownPhoneFor
      ? client.shownPhoneFor(openPseudo) : '';
    if (shownPhone && !PM.isPhoneId(openPseudo)) {
      pseudoLabel += ' · ' + PM.formatPhone(shownPhone);
    }
    $('subtitle').textContent = profile.name
      ? pseudoLabel + ' · Messagerie Wi-Fi / 4G'
      : (alias !== openPseudo
        ? pseudoLabel + ' · Messagerie Wi-Fi / 4G'
        : 'Messagerie Wi-Fi / 4G');
    fillAvatarEl($('chatAvatar'), contactName(openPseudo), openPseudo,
      profile.avatar);
  }
  function renderMyProfile() {
    var profile = client.myProfile();
    var pseudo = client.myPseudo() || '';
    fillAvatarEl($('myAvatar'), profile.name, pseudo, profile.avatar);
    $('myProfileName').textContent = profile.name
      || (pseudo ? displayId(pseudo) : '');
    $('myProfilePseudo').textContent = pseudo ? displayId(pseudo) : '';
    renderPhoneSettings();
    $('profileName').value = profile.name;
    $('removeAvatarBtn').classList.toggle('hidden', !profile.avatar);
    $('avatarBtn').textContent = profile.avatar
      ? 'Changer la photo de profil' : 'Choisir une photo de profil';
  }

  function renderPhoneSettings() {
    var status = $('phoneStatus');
    if (!status) return;
    var me = client.myPseudo() || '';
    var phone = client.myPhone ? client.myPhone() : '';
    var shown = client.myPhoneShown ? client.myPhoneShown() : false;
    var isPhoneAccount = PM.isPhoneId(me);
    if (!me) {
      status.textContent = 'Crée d\'abord ton compte, puis reviens ici.';
    } else if (isPhoneAccount) {
      status.textContent = 'Ton identifiant est ton numéro '
        + PM.formatPhone(me) + '. '
        + (shown ? 'Il est affiché sur ton profil.'
          : 'Il n\'est pas affiché sur ton profil.');
    } else if (phone) {
      status.textContent = 'Numéro lié à ' + displayId(me) + ' : '
        + PM.formatPhone(phone) + '. '
        + (shown ? 'Il est affiché sur ton profil.'
          : 'Il n\'est pas affiché sur ton profil.');
    } else {
      status.textContent = 'Aucun numéro lié à ' + displayId(me)
        + ' pour le moment.';
    }
    if (document.activeElement !== $('phoneInput')) {
      $('phoneInput').value = phone ? PM.formatPhone(phone) : '';
    }
    $('phoneShow').checked = shown;
    $('linkPhoneBtn').textContent = isPhoneAccount
      ? 'Enregistrer l\'affichage du numéro'
      : (phone ? 'Mettre à jour mon numéro' : 'Lier mon numéro');
    $('unlinkPhoneBtn').classList.toggle('hidden',
      !phone || isPhoneAccount || !me);
    var shareable = isPhoneAccount ? me : phone;
    $('sharePhoneBtn').classList.toggle('hidden', !shareable);
    $('copyPhoneBtn').classList.toggle('hidden', !shareable);
    $('phoneCard').classList.toggle('hidden', !me);
  }
  function show(view) {
    if (view !== 'chat' && document.activeElement
        && document.activeElement.blur) document.activeElement.blur();
    currentView = view;
    ['Onboarding', 'List', 'Friends', 'New', 'Chat', 'Info'].forEach(function (v) {
      $('view' + v).classList.toggle('hidden', v.toLowerCase() !== view);
    });
    var back = view === 'new' || view === 'chat' || view === 'info' || view === 'friends';
    $('backBtn').classList.toggle('hidden', !back);
    // Engrenage Paramètres à l'accueil (liste des discussions).
    $('settingsBtn').classList.toggle('hidden', view !== 'list' && view !== 'friends');
    $('callBtn').classList.toggle('hidden', view !== 'chat');
    $('videoCallBtn').classList.toggle('hidden',
      view !== 'chat');
    $('infoBtn').classList.toggle('hidden', view !== 'chat');
    $('notifBellBtn').classList.toggle('hidden', view === 'chat');
    if (view === 'info') {
      var hasId = client.hasIdentity();
      ['changePseudoCard', 'changeCodeCard', 'logoutCard', 'phoneCard']
        .forEach(function (id) {
          $(id).classList.toggle('hidden', !hasId);
        });
    }
    $('chatAvatar').classList.toggle('hidden',
      !(view === 'chat' && openPseudo));
    $('chatIdentity').disabled = !(view === 'chat' && openPseudo);
    if (view === 'chat' && openPseudo) {
      renderChatHeader();
    } else if (view === 'friends') {
      $('title').textContent = 'Amis';
      $('subtitle').textContent = client.myPseudo()
        ? 'Ton compte : ' + displayId(client.myPseudo()) : '';
    } else if (view === 'new') {
      $('title').textContent = 'Nouvelle discussion';
      $('subtitle').textContent = '';
    } else if (view === 'info') {
      $('title').textContent = 'Paramètres';
      $('subtitle').textContent = '';
    } else {
      $('title').textContent = 'Pixel Messages';
      $('subtitle').textContent = client.myPseudo()
        ? 'Ton compte : ' + displayId(client.myPseudo()) : '';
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
      var alias = client.localAlias(c.pseudo);
      var pseudoLabel = alias !== c.pseudo
        ? displayId(c.pseudo) + ' → ' + displayId(alias)
        : displayId(c.pseudo);
      return '<li data-pseudo="' + esc(c.pseudo) + '">'
        + (hasActiveStory(c.pseudo)
          ? '<span class="conv-story-ring" data-story-owner="'
            + esc(c.pseudo) + '" title="Voir la story">'
            + avatarHtml(c.pseudo) + '</span>'
          : avatarHtml(c.pseudo))
        + '<div class="conv-main"><div class="conv-name">'
        + (name
          ? esc(name) + ' <span class="conv-pseudo">'
            + esc(pseudoLabel) + '</span>'
          : esc(pseudoLabel))
        + '</div>'
        + '<div class="conv-last">' + esc(c.lastBody || '') + '</div></div>'
        + '<div class="conv-side"><div class="conv-date">' + fmtDate(c.lastDate) + '</div>'
        + (c.unread > 0
          ? '<span class="unread">' + c.unread + '</span>'
          : '<span class="badge-wifi">Wi-Fi</span>')
        + '<button class="conv-delete" type="button" aria-label="Supprimer la discussion" title="Supprimer la discussion">\u00d7</button>'
        + '</div></li>';
    }).join('');
    Array.prototype.forEach.call($('convList').children, function (li) {
      li.addEventListener('click', function () {
        openChat(li.getAttribute('data-pseudo'));
      });
      var ring = li.querySelector('.conv-story-ring');
      if (ring) ring.addEventListener('click', function (ev) {
        ev.stopPropagation();
        openStoryViewer(ring.getAttribute('data-story-owner'));
      });
      var del = li.querySelector('.conv-delete');
      if (del) del.addEventListener('click', function (ev) {
        ev.stopPropagation();
        var pseudo = li.getAttribute('data-pseudo');
        if (window.confirm('Supprimer la discussion avec '
            + displayId(pseudo) + ' ? Elle disparaîtra de la liste '
            + 'et son historique local sera supprimé sur cet appareil. '
            + 'Un nouveau message la fera réapparaître. Les envois en attente de cette discussion seront annulés.')) {
          client.deleteConversation(pseudo);
          renderList();
          toast('Discussion supprimée.');
        }
      });
    });
    updateBadge();
    renderFriends();
    refreshListProfiles(convs);
    renderStories();
    refreshStories(false);
  }

  // Nom/photo/feat des contacts de la liste, en arrière-plan
  // (GET dir throttlé côté client) ; réaffiche si ça a changé.
  async function refreshListProfiles(convs) {
    if (listProfileRefreshInFlight || !convs.length
        || client.nonEssentialPaused()) return;
    listProfileRefreshInFlight = true;
    var before = {};
    convs.forEach(function (c) {
      var p = client.contactProfile(c.pseudo);
      before[c.pseudo] = p.name + '|' + p.avatar + '|' + p.feat
        + '|' + client.localAlias(c.pseudo);
    });
    try {
      // Séquentiel : jamais une rafale de GET dir en parallèle.
      for (var i = 0; i < convs.length; i++) {
        if (client.nonEssentialPaused()) break;
        try {
          await client.refreshContactProfile(convs[i].pseudo, false);
        } catch (e) {}
      }
    } finally {
      listProfileRefreshInFlight = false;
    }
    var changed = convs.some(function (c) {
      var p = client.contactProfile(c.pseudo);
      return before[c.pseudo] !== p.name + '|' + p.avatar + '|' + p.feat
        + '|' + client.localAlias(c.pseudo);
    });
    if (changed && currentView === 'list') renderList();
    if (changed && currentView === 'chat') renderChatHeader();
  }

  // ---------- Stories 24 h ----------
  var storyGroups = [];
  var storiesLoading = false;
  var storiesError = '';
  var storiesLoaded = false;
  var lastStoriesFetchAt = 0;
  var storyPublishing = false;
  var storyViewer = null; // {group, index, url, views}
  var lastStoriesSignature = '';
  function storyAuthorLabel(owner) {
    if (owner === client.myPseudo()) {
      return client.myProfile().name || displayId(owner);
    }
    return contactName(owner) || displayId(owner);
  }
  function storyGroupFor(owner) {
    var found = null;
    storyGroups.forEach(function (g) {
      if (g.owner === owner) found = g;
    });
    return found;
  }
  function hasActiveStory(owner) { return !!storyGroupFor(owner); }
  function renderStories() {
    var row = $('storiesRow');
    if (!row) return;
    var me = client.myPseudo() || '';
    var myProfile = client.myProfile();
    var myInner = myProfile.avatar
      ? '<img src="data:image/jpeg;base64,' + esc(myProfile.avatar) + '" alt="">'
      : esc((myProfile.name || me || '?').charAt(0));
    var myGroup = me ? storyGroupFor(me) : null;
    var html = '<button class="story-tile" type="button" id="storyAddBtn"'
      + (storyPublishing ? ' disabled' : '') + '>'
      + '<span class="story-add-wrap">'
      + (myGroup
        ? '<span class="story-ring mine-ring"><span class="avatar">'
          + myInner + '</span></span>'
        : '<span class="story-ring story-add-ring">'
          + '<span class="avatar">' + myInner + '</span></span>')
      + '<span class="story-add-plus" id="storyAddPlus">+</span></span>'
      + '<span class="story-tile-label">'
      + (myGroup ? 'Ma story' : 'Ajouter') + '</span></button>';
    storyGroups.forEach(function (g) {
      if (g.mine) return; // deja la cellule Ajouter/Ma story
      var inner;
      if (g.mine) {
        inner = myInner;
      } else {
        var profile = client.contactProfile(g.owner);
        inner = profile.avatar
          ? '<img src="data:image/jpeg;base64,' + esc(profile.avatar) + '" alt="">'
          : esc(storyAuthorLabel(g.owner).charAt(0));
      }
      html += '<button class="story-tile" type="button" data-story-owner="'
        + esc(g.owner) + '"><span class="story-ring">'
        + '<span class="avatar">' + inner + '</span></span>'
        + '<span class="story-tile-label">'
        + esc(storyAuthorLabel(g.owner)) + '</span></button>';
    });
    row.innerHTML = html;
    var status = $('storiesStatus');
    if (storyPublishing) {
      // Le texte de progression est posé par la publication.
    } else if (storiesLoading && !storiesLoaded) {
      status.textContent = 'Chargement des stories…';
    } else if (storiesError) {
      status.innerHTML = 'Stories indisponibles : ' + esc(storiesError)
        + ' <button class="friend-btn secondary" type="button"'
        + ' id="storiesRetryBtn">Réessayer</button>';
      var retry = $('storiesRetryBtn');
      if (retry) retry.addEventListener('click', function () {
        refreshStories(true);
      });
    } else if (!storyGroups.length) {
      status.textContent = 'Aucune story pour le moment. '
        + 'Ajouter : photo ou vidéo MP4/MOV, 720 Ko et 30 s max, visible 24 h.';
    } else {
      status.textContent = 'Stories visibles 24 h par tes amis et contacts.';
    }
    var addBtn = $('storyAddBtn');
    if (addBtn) addBtn.addEventListener('click', function () {
      if (!client.hasIdentity()) return toast('Crée d\'abord ton compte.');
      var mine = storyGroupFor(client.myPseudo());
      if (mine) openStoryViewer(mine.owner);
      else $('storyInput').click();
    });
    var addPlus = $('storyAddPlus');
    if (addPlus) addPlus.addEventListener('click', function (ev) {
      ev.stopPropagation();
      if (!client.hasIdentity()) return toast('Crée d\'abord ton compte.');
      $('storyInput').click();
    });
    Array.prototype.forEach.call(
      row.querySelectorAll('[data-story-owner]'), function (btn) {
        btn.addEventListener('click', function () {
          openStoryViewer(btn.getAttribute('data-story-owner'));
        });
      });
  }
  async function refreshStories(force) {
    if (!client.hasIdentity() || storiesLoading
        || client.nonEssentialPaused()) return;
    var now = Date.now();
    if (!force && storiesLoaded && now - lastStoriesFetchAt < 300000) return;
    storiesLoading = true;
    lastStoriesFetchAt = now;
    renderStories();
    try {
      storyGroups = await client.listStories();
      storiesLoaded = true;
      storiesError = '';
    } catch (e) {
      storiesError = e.message;
    } finally {
      storiesLoading = false;
      var sig = storyGroups.map(function (g) {
        return g.owner + ':' + g.items.map(function (i) {
          return i.id;
        }).join(',');
      }).join(';');
      var changed = sig !== lastStoriesSignature;
      lastStoriesSignature = sig;
      renderStories();
      if (changed && currentView === 'list') renderList();
    }
  }
  function fmtStoryExpiry(exp) {
    var ms = exp - Date.now();
    if (ms <= 0) return 'Expirée';
    var min = Math.ceil(ms / 60000);
    if (min < 60) return 'Expire dans ' + min + ' min';
    var h = Math.floor(min / 60), m = min % 60;
    return 'Expire dans ' + h + ' h' + (m ? ' ' + ('0' + m).slice(-2) : '');
  }
  function closeStoryViewer() {
    if (storyViewer && storyViewer.url) {
      URL.revokeObjectURL(storyViewer.url);
    }
    storyViewer = null;
    $('storyMedia').innerHTML = '';
    $('storyViewersOverlay').classList.add('hidden');
    $('storyOverlay').classList.add('hidden');
  }
  async function showStoryItem() {
    if (!storyViewer) return;
    var group = storyViewer.group;
    var item = group.items[storyViewer.index];
    if (!item) return closeStoryViewer();
    if (storyViewer.url) URL.revokeObjectURL(storyViewer.url);
    storyViewer.url = null;
    $('storyMedia').innerHTML = '';
    fillAvatarEl($('storyAvatar'), storyAuthorLabel(group.owner),
      group.owner,
      group.mine ? client.myProfile().avatar
        : client.contactProfile(group.owner).avatar);
    $('storyAuthor').textContent = storyAuthorLabel(group.owner);
    $('storyActions').classList.toggle('hidden', !group.mine);
    $('storyPrev').disabled = storyViewer.index <= 0;
    $('storyNext').disabled = storyViewer.index >= group.items.length - 1;
    storyViewer.views = null;
    if (group.mine) {
      $('storyViewers').textContent = 'Spectateurs…';
      var viewsRef = storyViewer;
      client.fetchStoryViews(item).then(function (views) {
        if (storyViewer !== viewsRef) return;
        storyViewer.views = views;
        $('storyViewers').textContent = views.length
          + (views.length > 1 ? ' spectateurs' : ' spectateur');
      }).catch(function () {
        if (storyViewer === viewsRef) {
          storyViewer.views = [];
          $('storyViewers').textContent = '0 spectateur';
        }
      });
    }
    $('storyStatus').textContent = 'Chargement…';
    var viewerRef = storyViewer;
    try {
      var fetched = await client.fetchStory(item, function (done, total) {
        if (storyViewer === viewerRef) {
          $('storyStatus').textContent =
            'Chargement… ' + done + '/' + total;
        }
      });
      if (storyViewer !== viewerRef) return;
      var blob = new Blob([fetched.data], { type: fetched.mime });
      storyViewer.url = URL.createObjectURL(blob);
      $('storyMedia').innerHTML = fetched.kind === 'video'
        ? '<video autoplay loop playsinline src="'
          + storyViewer.url + '"></video>'
        : '<img alt="Story" src="' + storyViewer.url + '">';
      $('storyStatus').textContent = '';
    } catch (e) {
      if (storyViewer === viewerRef) {
        $('storyStatus').textContent = e.message;
      }
    }
  }
  function openStoryViewer(owner) {
    var group = null;
    storyGroups.forEach(function (g) {
      if (g.owner === owner) group = g;
    });
    if (!group) return;
    storyViewer = { group: group, index: 0, url: null };
    $('storyOverlay').classList.remove('hidden');
    showStoryItem();
  }
  function videoFileInfo(file) {
    return new Promise(function (resolve, reject) {
      var url = URL.createObjectURL(file);
      var video = document.createElement('video');
      video.preload = 'metadata';
      video.onloadedmetadata = function () {
        var dur = video.duration;
        URL.revokeObjectURL(url);
        resolve(dur);
      };
      video.onerror = function () {
        URL.revokeObjectURL(url);
        reject(new Error('vidéo illisible par Safari (MP4/MOV attendu)'));
      };
      video.src = url;
    });
  }
  function storyAudienceChoice() {
    return new Promise(function (resolve) {
      var overlay = $('storyAudienceOverlay');
      function done(value) {
        overlay.classList.add('hidden');
        Array.prototype.forEach.call(
          overlay.querySelectorAll('[data-story-audience]'),
          function (btn) { btn.onclick = null; });
        $('storyAudienceCancel').onclick = null;
        resolve(value);
      }
      Array.prototype.forEach.call(
        overlay.querySelectorAll('[data-story-audience]'),
        function (btn) {
          btn.onclick = function () {
            done(btn.getAttribute('data-story-audience'));
          };
        });
      $('storyAudienceCancel').onclick = function () { done(null); };
      overlay.classList.remove('hidden');
    });
  }
  async function doStoryChosen(file) {
    if (!file || storyPublishing) return;
    var visibility = await storyAudienceChoice();
    if (!visibility) return;
    var isVideo = (file.type && file.type.indexOf('video/') === 0)
      || /\.(mp4|mov)$/i.test(file.name || '');
    storyPublishing = true;
    renderStories();
    try {
      var kind, mime, bytes, dur = 0;
      if (isVideo) {
        kind = 'video';
        mime = file.type || (/\.mov$/i.test(file.name || '')
          ? 'video/quicktime' : 'video/mp4');
        if (mime !== 'video/mp4' && mime !== 'video/quicktime') {
          throw new Error('vidéo MP4 ou MOV uniquement, sans transcodage');
        }
        if (file.size > 720000) {
          throw new Error('vidéo trop lourde : 720 Ko maximum, '
            + 'sans transcodage (une vidéo normale est presque '
            + 'toujours trop lourde)');
        }
        $('storiesStatus').textContent = 'Vérification de la vidéo…';
        var duration = await videoFileInfo(file);
        if (!isFinite(duration) || duration <= 0) {
          throw new Error('durée de vidéo illisible');
        }
        if (duration > PM.STORY_VIDEO_MAX_SEC) {
          throw new Error('vidéo trop longue : 30 secondes maximum');
        }
        dur = Math.round(duration);
        bytes = new Uint8Array(await file.arrayBuffer());
      } else {
        kind = 'photo';
        mime = 'image/jpeg';
        $('storiesStatus').textContent = 'Préparation de la photo…';
        bytes = await compressPhoto(file, 1080, 720000);
      }
      $('storiesStatus').textContent = 'Publication de la story…';
      await client.publishStory(kind, mime, bytes, dur,
        function (done, total) {
          $('storiesStatus').textContent =
            'Publication… ' + done + '/' + total + ' morceaux';
        }, visibility);
      toast('Story publiée pour 24 h.'
        + (mime === 'video/quicktime'
          ? ' MOV : elle peut ne pas se lire sur Android.' : ''));
      storyPublishing = false;
      await refreshStories(true);
    } catch (e) {
      storyPublishing = false;
      renderStories();
      toast(e.message);
    }
  }


  // ---------- Amis ----------
  var friendResults = [];
  var friendQuery = '';
  var lastFriendsFetchAt = 0;
  function friendRowHtml(f, subtitle) {
    var label = contactName(f.pseudo) || f.name || displayId(f.pseudo);
    var actions = '';
    if (f.state === 'incoming') {
      actions = '<button class="friend-btn" data-friend-action="accept"'
        + ' data-pseudo="' + esc(f.pseudo) + '">Accepter</button>'
        + '<button class="friend-btn secondary" data-friend-action="refuse"'
        + ' data-pseudo="' + esc(f.pseudo) + '">Refuser</button>';
    } else if (f.state === 'friend') {
      actions = '<button class="friend-btn" data-friend-action="chat"'
        + ' data-pseudo="' + esc(f.pseudo) + '">Discuter</button>'
        + '<button class="friend-btn secondary" data-friend-action="remove"'
        + ' data-pseudo="' + esc(f.pseudo) + '">Supprimer</button>';
    } else if (f.state === 'outgoing') {
      actions = '<span class="hint">En attente</span>'
        + '<button class="friend-btn secondary" '
        + 'data-friend-action="cancel" data-pseudo="'
        + esc(f.pseudo) + '">Annuler</button>';
    } else if (client.isBlocked && client.isBlocked(f.pseudo)) {
      actions = '<span class="hint">Bloqué</span>';
    } else {
      actions = '<button class="friend-btn" data-friend-action="add"'
        + ' data-pseudo="' + esc(f.pseudo) + '">Ajouter</button>';
    }
    return '<div class="friend-row">' + avatarHtml(f.pseudo)
      + '<div class="conv-main"><div class="conv-name">' + esc(label)
      + '</div><div class="conv-last">' + esc(subtitle) + '</div></div>'
      + '<div class="friend-actions">' + actions + '</div></div>';
  }
  function bindFriendActions(root) {
    Array.prototype.forEach.call(
      root.querySelectorAll('[data-friend-action]'), function (btn) {
        btn.addEventListener('click', async function () {
          var pseudo = btn.getAttribute('data-pseudo');
          var action = btn.getAttribute('data-friend-action');
          if (action === 'chat') { openChat(pseudo); return; }
          busy(true);
          try {
            if (action === 'add') {
              await client.sendFriendRequest(pseudo);
              toast('Demande envoyée à ' + displayId(pseudo) + '.');
            } else if (action === 'accept') {
              await client.respondFriendRequest(pseudo, true);
              toast(displayId(pseudo) + ' est maintenant ton ami.');
            } else if (action === 'refuse') {
              await client.respondFriendRequest(pseudo, false);
              toast('Demande de ' + displayId(pseudo) + ' refusée.');
            } else if (action === 'remove') {
              if (!window.confirm('Supprimer ' + displayId(pseudo)
                  + ' de tes amis ? Vous pourrez vous rajouter plus tard.')) return;
              await client.removeFriend(pseudo);
              toast(displayId(pseudo) + ' supprimé de tes amis.');
            } else if (action === 'cancel') {
              await client.cancelFriendRequest(pseudo);
              toast('Demande à ' + displayId(pseudo) + ' annulée.');
            }
            renderFriends();
          } catch (e) {
            toast(e.message);
          } finally {
            busy(false);
          }
        });
      });
  }
  // ---------- Demandes de message (inconnus) ----------
  var messageRequestsOpen = false;
  function setCountCircle(id, n) {
    var el = $(id);
    if (!el) return;
    el.textContent = String(n);
    el.classList.toggle('hidden', !(n > 0));
  }
  function msgRequestHtml(req) {
    var label = contactName(req.pseudo) || req.name
      || displayId(req.pseudo);
    var bubbles = req.msgs.map(function (m) {
      if (m.kind === 'photo' && m.media) {
        return '<div class="msg-request-bubble">'
          + '<img class="req-photo" data-date="' + (m.date || 0)
          + '" src="' + esc(m.media) + '" alt="Photo">'
          + '<button type="button" class="photo-download" '
          + 'data-photo-download data-date="' + (m.date || 0) + '">'
          + 'Télécharger</button></div>';
      }
      if (m.kind === 'voice') {
        return '<div class="msg-request-bubble">Message vocal'
          + (m.dur ? ' · ' + fmtDur(m.dur) : '') + '</div>';
      }
      return '<div class="msg-request-bubble">' + esc(m.body || '')
        + '</div>';
    }).join('');
    return '<div class="msg-request">'
      + '<div class="msg-request-head">' + avatarHtml(req.pseudo)
      + '<div class="conv-main"><div class="conv-name">' + esc(label)
      + '</div><div class="conv-last">' + esc(displayId(req.pseudo))
      + ' · ' + req.count + ' message' + (req.count > 1 ? 's' : '')
      + ' (max ' + PM.MSG_REQUEST_MAX + ')'
      + (req.overflow
        ? ' · ' + req.overflow + ' de plus jeté'
          + (req.overflow > 1 ? 's' : '') : '')
      + '</div></div></div>'
      + '<div class="msg-request-msgs">' + bubbles + '</div>'
      + '<div class="msg-request-actions">'
      + '<button class="friend-btn" data-msgreq-action="accept" data-pseudo="'
      + esc(req.pseudo) + '">Accepter</button>'
      + '<button class="friend-btn secondary" data-msgreq-action="ignore" data-pseudo="'
      + esc(req.pseudo) + '">Ignorer</button>'
      + '<button class="friend-btn danger" data-msgreq-action="block" data-pseudo="'
      + esc(req.pseudo) + '">Bloquer</button>'
      + '</div></div>';
  }
  function bindMessageRequestActions(root) {
    Array.prototype.forEach.call(
      root.querySelectorAll('[data-msgreq-action]'), function (btn) {
        btn.addEventListener('click', async function () {
          var pseudo = btn.getAttribute('data-pseudo');
          var action = btn.getAttribute('data-msgreq-action');
          if (action === 'ignore' && !window.confirm(
              'Ignorer la demande de ' + displayId(pseudo)
              + ' ? Ses messages seront supprimés et il sera mis '
              + 'en silence 30 jours.')) return;
          if (action === 'block' && !window.confirm(
              'Bloquer ' + displayId(pseudo)
              + ' ? Il ne pourra plus t\'envoyer de messages, de '
              + 'demandes d\'ami ni de stories visibles ici. '
              + 'Tu pourras le débloquer dans Amis.')) return;
          busy(true);
          try {
            if (action === 'accept') {
              await client.acceptMessageRequest(pseudo);
              busy(false);
              toast('Demande acceptée : discussion ouverte avec '
                + displayId(pseudo) + '.');
              renderFriends();
              renderList();
              openChat(pseudo);
              return;
            } else if (action === 'ignore') {
              await client.refuseMessageRequest(pseudo);
              toast('Demande de ' + displayId(pseudo)
                + ' ignorée (silence 30 jours).');
            } else if (action === 'block') {
              await client.blockUser(pseudo);
              toast(displayId(pseudo) + ' bloqué.');
              refreshStories(true);
            }
            renderFriends();
            updateBadge();
          } catch (e) {
            toast(e.message);
          } finally {
            busy(false);
          }
        });
      });
    Array.prototype.forEach.call(
      root.querySelectorAll('.req-photo'), function (img) {
        img.addEventListener('click', function () {
          openPhotoOverlay(img.src, img.getAttribute('data-date'));
        });
      });
  }
  function renderMessageRequests() {
    var requests = client.hasIdentity() ? client.messageRequests() : [];
    setCountCircle('menuMessageRequestsCount', requests.length);
    $('messageRequestsTitle').textContent = 'Demandes de message'
      + (requests.length ? ' (' + requests.length + ')' : '');
    $('messageRequestsCard').classList.toggle('hidden',
      !messageRequestsOpen);
    $('menuMessageRequestsBtn').setAttribute('aria-expanded',
      messageRequestsOpen ? 'true' : 'false');
    $('messageRequests').innerHTML = requests.length
      ? requests.map(msgRequestHtml).join('')
      : '<p class="friend-empty">Aucune demande de message.</p>';
    bindMessageRequestActions($('messageRequests'));
    var blocked = client.hasIdentity() ? client.blockedUsers() : [];
    $('blockedCard').classList.toggle('hidden', !blocked.length);
    $('blockedList').innerHTML = blocked.map(function (b) {
      return '<div class="friend-row">' + avatarHtml(b.pseudo)
        + '<div class="conv-main"><div class="conv-name">'
        + esc(contactName(b.pseudo) || b.name || displayId(b.pseudo))
        + '</div><div class="conv-last">' + esc(displayId(b.pseudo))
        + '</div></div><div class="friend-actions">'
        + '<button class="friend-btn secondary" data-unblock="'
        + esc(b.pseudo) + '">Débloquer</button></div></div>';
    }).join('');
    Array.prototype.forEach.call(
      $('blockedList').querySelectorAll('[data-unblock]'),
      function (btn) {
        btn.addEventListener('click', async function () {
          busy(true);
          try {
            await client.unblockUser(btn.getAttribute('data-unblock'));
            toast(displayId(btn.getAttribute('data-unblock'))
              + ' débloqué.');
            renderFriends();
          } catch (e) { toast(e.message); }
          busy(false);
        });
      });
  }

  function renderFriends() {
    var pending = client.hasIdentity() ? client.pendingFriendCount() : 0;
    var msgPending = client.hasIdentity()
      ? client.pendingMessageRequestCount() : 0;
    var totalPending = pending + msgPending;
    var label = 'Amis' + (totalPending > 0 ? ' (' + totalPending + ')' : '');
    $('friendsTabBtn').textContent = label;
    $('friendsTabActive').textContent = label;
    setCountCircle('menuFriendRequestsCount', pending);
    setCountCircle('menuFriendsCount',
      client.hasIdentity() ? client.friends().length : 0);
    setCountCircle('menuMessageRequestsCount', msgPending);
    if (currentView !== 'friends') return;
    renderMessageRequests();
    $('friendResults').innerHTML = !friendQuery
      ? '<p class="friend-empty">Tape un @pseudo, un nom ou un '
        + 'numéro de téléphone, puis Chercher.</p>'
      : (friendResults.length
        ? friendResults.map(function (f) {
            f.state = client.friendStateFor(f.pseudo);
            return friendRowHtml(f, displayId(f.pseudo) + (f.phone && !PM.isPhoneId(f.pseudo) ? ' · ' + PM.formatPhone(f.phone) : ''));
          }).join('')
        : '<p class="friend-empty">Aucun profil trouvé. Vérifie '
          + 'le @pseudo, le nom ou le numéro exact.</p>');
    var incoming = client.incomingFriendRequests();
    $('friendRequestsTitle').textContent = 'Demandes reçues'
      + (incoming.length ? ' (' + incoming.length + ')' : '');
    $('friendRequests').innerHTML = incoming.length
      ? incoming.map(function (f) {
          return friendRowHtml(f, displayId(f.pseudo)
            + ' veut être ton ami');
        }).join('')
      : '<p class="friend-empty">Aucune demande en attente.</p>';
    var myFriends = client.friends();
    $('friendList').innerHTML = myFriends.length
      ? myFriends.map(function (f) {
          return friendRowHtml(f, displayId(f.pseudo) + (f.phone && !PM.isPhoneId(f.pseudo) ? ' · ' + PM.formatPhone(f.phone) : ''));
        }).join('')
      : '<p class="friend-empty">Pas encore d\'amis. Recherche '
        + 'un @pseudo, un nom ou un numéro ci-dessus.</p>';
    var outgoing = client.outgoingFriendRequests();
    $('friendOutgoingCard').classList.toggle('hidden', !outgoing.length);
    $('friendOutgoing').innerHTML = outgoing.map(function (f) {
      return friendRowHtml(f, displayId(f.pseudo) + (f.phone && !PM.isPhoneId(f.pseudo) ? ' · ' + PM.formatPhone(f.phone) : ''));
    }).join('');
    bindFriendActions($('viewFriends'));
  }
  async function doFriendSearch() {
    friendQuery = $('friendSearch').value.trim();
    busy(true);
    try {
      friendResults = await client.searchProfiles(friendQuery);
      if (!friendResults.length) {
        toast('Aucun profil trouvé pour « ' + friendQuery + ' ».');
      }
      renderFriends();
    } catch (e) {
      toast(e.message);
    } finally {
      busy(false);
    }
  }
  async function fetchFriendsThrottled() {
    if (!client.hasIdentity()) return;
    var now = Date.now();
    if (client.nonEssentialPaused() || now - lastFriendsFetchAt < 60000) return;
    lastFriendsFetchAt = now;
    try {
      var changed = await client.fetchFriendRequests();
      warnUnreadable();
      var newFriends = client.drainNewFriendPrompts
        ? client.drainNewFriendPrompts() : [];
      newFriends.forEach(function (pseudo) {
        showLocalNotification('Nouvelle demande d\'ami',
          titleFor(pseudo) + ' veut être ton ami.', null);
        toast('Nouvelle demande d\'ami de ' + titleFor(pseudo)
          + ' : va dans Amis pour accepter ou refuser.', 6000);
      });
      if (changed || newFriends.length) renderFriends();
      else if (currentView === 'list') renderFriends();
      updateBadge();
    } catch (e) { warnIdentityStale(e); }
  }

  // ---------- Bulle vocale façon WhatsApp ----------
  // Un élément <audio> global par id de message, remonté dans la
  // nouvelle bulle à chaque re-render (polling) : la lecture en
  // cours n'est jamais coupée. Un seul vocal à la fois.
  var voicePlayers = {}; // id -> {audio, ui, dur, started}
  var PLAY_SVG = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M8 5v14l11-7z"/></svg>';
  var PAUSE_SVG = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M6 5h4v14H6zM14 5h4v14h-4z"/></svg>';
  var MIC_SVG = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 15a3 3 0 0 0 3-3V6a3 3 0 1 0-6 0v6a3 3 0 0 0 3 3zm5-3a5 5 0 0 1-10 0H5a7 7 0 0 0 6 6.92V21h2v-2.08A7 7 0 0 0 19 12h-2z"/></svg>';

  // Barres déterministes : hash de l'id du message (même onde à
  // chaque affichage, aucun décodage audio nécessaire).
  function voiceBars(id) {
    var h = 2166136261;
    var str = String(id);
    for (var i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    var bars = [];
    for (var j = 0; j < 28; j++) {
      h ^= h << 13; h ^= h >>> 17; h ^= h << 5;
      var v = (h >>> 0) % 100;
      // Enveloppe douce : plus haut au milieu qu'aux bords.
      var envelope = 0.45 + 0.55 * Math.sin(Math.PI * (j + 0.5) / 28);
      bars.push(Math.max(4, Math.round((5 + v * 0.22) * envelope)));
    }
    return bars;
  }
  function voiceAvatarHtml(m) {
    var inner;
    if (m.mine) {
      var mine = client.myProfile();
      var myPseudo = client.myPseudo() || '?';
      inner = mine.avatar
        ? '<img src="data:image/jpeg;base64,' + esc(mine.avatar) + '" alt="">'
        : esc((mine.name || myPseudo).charAt(0));
    } else {
      var profile = client.contactProfile(openPseudo);
      inner = profile.avatar
        ? '<img src="data:image/jpeg;base64,' + esc(profile.avatar) + '" alt="">'
        : esc((profile.name || openPseudo || '?').charAt(0));
    }
    return '<div class="voice-avatar-wrap">'
      + '<div class="avatar voice-avatar">' + inner + '</div>'
      + '<span class="voice-mic-badge">' + MIC_SVG + '</span></div>';
  }
  function voiceTicksHtml(m) {
    if (!m.mine) return '';
    if (m.pending) return '<span class="voice-ticks" title="Envoi…">&#128337;</span>';
    if (m.seen) return '<span class="voice-ticks seen" title="Vu">&#10003;&#10003;</span>';
    if (m.delivered) return '<span class="voice-ticks" title="Reçu">&#10003;&#10003;</span>';
    return '<span class="voice-ticks" title="Envoyé">&#10003;</span>';
  }
  function voiceBubbleHtml(m, progress) {
    var isAmr = m.media.indexOf('data:audio/amr') === 0;
    var bars = voiceBars(m.id).map(function (height) {
      return '<span class="bar" style="height:' + height + 'px"></span>';
    }).join('');
    return '<div class="bubble voice ' + (m.mine ? 'mine' : 'theirs')
      + (m.pending ? ' pending' : '') + '" data-voice-id="' + esc(m.id) + '">'
      + '<div class="voice-row">'
      + '<button type="button" class="voice-play" '
      + 'aria-label="Lire le message vocal">' + PLAY_SVG + '</button>'
      + '<div class="voice-main">'
      + '<div class="voice-wave" role="slider" aria-label="Position du message vocal">'
      + bars + '<span class="voice-cursor hidden"></span></div>'
      + '<div class="voice-bottom">'
      + '<span class="voice-dur">' + fmtDur(m.dur || 0) + '</span>'
      + '<span class="voice-time">' + fmtTime(m.date)
      + voiceTicksHtml(m) + '</span>'
      + '</div></div>'
      + voiceAvatarHtml(m)
      + '</div>'
      + (isAmr
        ? '<div class="voice-note">Vocal AMR (ancien Android) : '
          + 'touche Lire, il sera converti sur cet iPhone.</div>'
        : '')
      + progress
      + '</div>';
  }
  function syncVoiceUi(player) {
    var ui = player.ui;
    if (!ui || !document.contains(ui.root)) return;
    var audio = player.audio;
    var total = (isFinite(audio.duration) && audio.duration > 0)
      ? audio.duration : player.dur;
    var playing = !audio.paused && !audio.ended;
    var elapsed = audio.ended ? 0 : audio.currentTime;
    var fraction = total > 0 ? Math.min(1, elapsed / total) : 0;
    ui.playBtn.innerHTML = playing ? PAUSE_SVG : PLAY_SVG;
    ui.playBtn.setAttribute('aria-label', playing
      ? 'Mettre le message vocal en pause'
      : 'Lire le message vocal');
    // Durée écoulée pendant lecture/pause, totale sinon.
    ui.durEl.textContent = fmtDur(
      (playing || (player.started && !audio.ended)) ? elapsed : total);
    var playedCount = Math.round(fraction * ui.bars.length);
    ui.bars.forEach(function (bar, i) {
      bar.classList.toggle('played', i < playedCount);
    });
    if (player.started && !audio.ended && fraction > 0) {
      ui.cursor.classList.remove('hidden');
      ui.cursor.style.left = (fraction * 100) + '%';
    } else {
      ui.cursor.classList.add('hidden');
    }
  }
  // Anciens vocaux AMR (Android) : Safari ne les lit pas, on les
  // décode sur l'iPhone avec le décodeur vendoré amr/ (import
  // dynamique seulement à la première lecture d'un vocal AMR),
  // conversion PCM -> WAV blob -> lecteur audio normal. Les
  // nouveaux vocaux Android AAC/MP4 se lisent directement.
  function pcmToWavBlob(samples, sampleRate) {
    var buffer = new ArrayBuffer(44 + samples.length * 2);
    var view = new DataView(buffer);
    function writeStr(off, str) {
      for (var i = 0; i < str.length; i++) {
        view.setUint8(off + i, str.charCodeAt(i));
      }
    }
    writeStr(0, 'RIFF');
    view.setUint32(4, 36 + samples.length * 2, true);
    writeStr(8, 'WAVE');
    writeStr(12, 'fmt ');
    view.setUint32(16, 16, true);
    view.setUint16(20, 1, true); // PCM
    view.setUint16(22, 1, true); // mono
    view.setUint32(24, sampleRate, true);
    view.setUint32(28, sampleRate * 2, true);
    view.setUint16(32, 2, true);
    view.setUint16(34, 16, true);
    writeStr(36, 'data');
    view.setUint32(40, samples.length * 2, true);
    for (var j = 0; j < samples.length; j++) {
      var v = Math.max(-1, Math.min(1, samples[j]));
      view.setInt16(44 + j * 2, v < 0 ? v * 0x8000 : v * 0x7fff, true);
    }
    return new Blob([buffer], { type: 'audio/wav' });
  }
  function ensureAmrDecoded(player, m) {
    if (player.amrUrl) return Promise.resolve(player.amrUrl);
    if (player.amrPromise) return player.amrPromise;
    player.amrPromise = import('./amr/decode-amr.js')
      .then(function (mod) {
        var decode = mod.default || mod.decode;
        if (!decode) throw new Error('décodeur AMR absent');
        return decode(PM.dataUrlBytes(m.media));
      })
      .then(function (result) {
        var samples = result && result.channelData
          && result.channelData[0];
        if (!samples || !samples.length || !result.sampleRate) {
          throw new Error('vocal AMR illisible');
        }
        var blob = pcmToWavBlob(samples, result.sampleRate);
        player.amrUrl = URL.createObjectURL(blob);
        player.audio.src = player.amrUrl;
        if (result.sampleRate) {
          player.dur = samples.length / result.sampleRate;
        }
        return player.amrUrl;
      })
      .catch(function (e) {
        player.amrPromise = null;
        throw e;
      });
    return player.amrPromise;
  }
  function showAmrFailure(player, m) {
    toast('Ce vocal AMR n\'a pas pu être converti sur cet iPhone. '
      + 'Tu peux le télécharger pour l\'écouter ailleurs.', 8000);
    if (player.ui && player.ui.root) {
      var note = player.ui.root.querySelector('.voice-note');
      if (!note) {
        note = document.createElement('div');
        note.className = 'voice-note';
        player.ui.root.appendChild(note);
      }
      note.innerHTML = 'Conversion impossible sur cet iPhone. '
        + '<a download="vocal.amr" href="' + esc(m.media)
        + '">Télécharger le vocal</a>';
    }
  }
  function getVoicePlayer(m) {
    var player = voicePlayers[m.id];
    if (player) {
      player.dur = m.dur || player.dur;
      return player;
    }
    var audio = document.createElement('audio');
    audio.preload = 'metadata';
    var isAmr = m.media.indexOf('data:audio/amr') === 0;
    if (!isAmr) audio.src = m.media;
    audio.className = 'voice-audio-hidden';
    player = {
      audio: audio, ui: null, dur: m.dur || 0, started: false,
      isAmr: isAmr, amrUrl: null, amrPromise: null
    };
    voicePlayers[m.id] = player;
    ['play', 'pause', 'timeupdate', 'ended', 'loadedmetadata',
      'durationchange', 'seeked'].forEach(function (eventName) {
      audio.addEventListener(eventName, function () {
        if (eventName === 'play') {
          player.started = true;
          // Un seul vocal à la fois.
          Object.keys(voicePlayers).forEach(function (otherId) {
            var other = voicePlayers[otherId];
            if (other !== player && !other.audio.paused) {
              other.audio.pause();
            }
          });
        }
        if (eventName === 'ended') player.started = false;
        syncVoiceUi(player);
      });
    });
    return player;
  }
  // Après chaque renderChat : remonter l'audio global de chaque
  // vocal dans sa nouvelle bulle et rebrancher boutons/onde.
  function mountVoiceBubbles(msgs) {
    var byId = {};
    msgs.forEach(function (m) { byId[m.id] = m; });
    Array.prototype.forEach.call(
      document.querySelectorAll('.bubble.voice[data-voice-id]'),
      function (root) {
        var m = byId[root.getAttribute('data-voice-id')];
        if (!m || !m.media) return;
        var player = getVoicePlayer(m);
        root.appendChild(player.audio); // déplace, ne recrée pas
        player.ui = {
          root: root,
          playBtn: root.querySelector('.voice-play'),
          wave: root.querySelector('.voice-wave'),
          bars: Array.prototype.slice.call(
            root.querySelectorAll('.voice-wave .bar')),
          cursor: root.querySelector('.voice-cursor'),
          durEl: root.querySelector('.voice-dur')
        };
        player.ui.playBtn.addEventListener('click', async function () {
          var audio = player.audio;
          if (!audio.paused && !audio.ended) {
            audio.pause();
            return;
          }
          if (player.isAmr && !player.amrUrl) {
            player.ui.playBtn.disabled = true;
            try {
              await ensureAmrDecoded(player, m);
            } catch (e) {
              player.ui.playBtn.disabled = false;
              showAmrFailure(player, m);
              syncVoiceUi(player);
              return;
            }
            player.ui.playBtn.disabled = false;
          }
          if (audio.ended) audio.currentTime = 0;
          var promise = audio.play();
          if (promise && promise.catch) {
            promise.catch(function () {
              if (player.isAmr) showAmrFailure(player, m);
              else {
                toast('Ce message vocal ne peut pas être lu sur cet iPhone.');
              }
              syncVoiceUi(player);
            });
          }
        });
        player.ui.wave.addEventListener('click', async function (ev) {
          var audio = player.audio;
          if (player.isAmr && !player.amrUrl) {
            try { await ensureAmrDecoded(player, m); }
            catch (e) { showAmrFailure(player, m); return; }
          }
          var total = (isFinite(audio.duration) && audio.duration > 0)
            ? audio.duration : player.dur;
          if (!total) return;
          var rect = player.ui.wave.getBoundingClientRect();
          if (!rect.width) return;
          var ratio = (ev.clientX - rect.left) / rect.width;
          ratio = Math.max(0, Math.min(1, ratio));
          player.started = true;
          try { audio.currentTime = ratio * total; } catch (e) {}
          syncVoiceUi(player);
        });
        syncVoiceUi(player);
      });
  }
  function stopAllVoices(clear) {
    Object.keys(voicePlayers).forEach(function (id) {
      var player = voicePlayers[id];
      if (!player.audio.paused) player.audio.pause();
      if (clear) {
        if (player.amrUrl) {
          try { URL.revokeObjectURL(player.amrUrl); } catch (e) {}
          player.amrUrl = null;
        }
        player.audio.removeAttribute('src');
        if (player.audio.parentNode) {
          player.audio.parentNode.removeChild(player.audio);
        }
        delete voicePlayers[id];
      }
    });
  }

  function bubbleHtml(m) {
    var cls = m.mine ? 'mine' : 'theirs';
    var progress = mediaProgress[m.id]
      ? '<div class="media-progress">' + esc(mediaProgress[m.id]) + '</div>' : '';
    var inner;
    if (m.kind === 'photo' && m.media) {
      inner = '<img class="chat-photo" data-date="' + (m.date || 0)
        + '" src="' + esc(m.media)
        + '" alt="Photo" loading="lazy">'
        + '<button type="button" class="photo-download" '
        + 'data-photo-download data-date="' + (m.date || 0) + '">'
        + 'Télécharger</button>' + progress;
      return '<div class="bubble media ' + cls
        + (m.pending ? ' pending' : '') + '">' + inner + '</div>';
    }
    if (m.kind === 'voice' && m.media) {
      return voiceBubbleHtml(m, progress);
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
  var forceChatBottom = false;
  function renderChat() {
    if (!openPseudo) return;
    var doc = document.documentElement;
    var wasNearBottom = window.innerHeight + window.scrollY
      >= Math.max(doc.scrollHeight, document.body.scrollHeight) - 160;
    var restoreY = window.scrollY;
    if (forceChatBottom) { wasNearBottom = true; forceChatBottom = false; }
    var msgs = client.loadThread(openPseudo);
    var lastMineId = null;
    msgs.forEach(function (m) { if (m.mine) lastMineId = m.id; });
    $('messages').innerHTML = msgs.map(function (m) {
      var cls = m.mine ? 'mine' : 'theirs';
      // Vocal : heure + coches sont dans la bulle (façon WhatsApp).
      if (m.kind === 'voice' && m.media) return bubbleHtml(m);
      var meta = fmtTime(m.date);
      if (m.mine && m.id === lastMineId) {
        meta += ' · ' + statusText(m);
      } else if (m.pending && !mediaProgress[m.id]) {
        meta += ' · en attente d\'envoi';
      }
      return bubbleHtml(m)
        + '<div class="msg-meta ' + cls + '">' + meta + '</div>';
    }).join('');
    mountVoiceBubbles(msgs);
    Array.prototype.forEach.call(
      document.querySelectorAll('.chat-photo'), function (img) {
        img.addEventListener('click', function () {
          openPhotoOverlay(img.src, img.getAttribute('data-date'));
        });
      });
    // Stable : bas seulement si on y etait deja, sinon position
    // de lecture conservee. Jamais d'animation de scroll.
    if (wasNearBottom) {
      window.scrollTo(0, Math.max(doc.scrollHeight,
        document.body.scrollHeight));
    } else {
      window.scrollTo(0, restoreY);
    }
  }

  // ---------- Notifications locales + badge ----------
  // Maximum réel sans serveur push : permission Notification,
  // notification locale (service worker showNotification si
  // possible, sinon Notification API) dès qu'un message arrive
  // appli ouverte ou récemment en arrière-plan, badge compteur via
  // navigator.setAppBadge si iOS le permet. Appli fermée, iOS
  // exige PWA installée (16.4+) + Web Push serveur VAPID : sans
  // serveur, pas de notification instantanée (documenté dans
  // les Paramètres et README-INSTALLATION.md).
  function totalUnread() {
    var total = 0;
    client.loadConvs().forEach(function (c) { total += c.unread || 0; });
    if (client.hasIdentity()) {
      total += client.pendingMessageRequestCount();
    }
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
  // extra (optionnel) : {tag, requireInteraction, vibrate,
  // data} pour les appels. Ne demande jamais la permission :
  // sans autorisation déjà accordée, rien n'est affiché.
  async function showLocalNotification(title, body, pseudo, extra) {
    if (notifPermission() !== 'granted') return false;
    extra = extra || {};
    var options = {
      body: body,
      icon: 'icon-192.png',
      badge: 'icon-192.png',
      tag: extra.tag || (pseudo ? 'pm-' + pseudo : 'pm-info'),
      renotify: true,
      data: extra.data || { pseudo: pseudo || null }
    };
    if (extra.requireInteraction) options.requireInteraction = true;
    if (extra.vibrate) options.vibrate = extra.vibrate;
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
          try {
            // vibrate/requireInteraction refusés ici : on
            // garde au moins tag + data (anti-doublon).
            await reg.showNotification(title, {
              body: body, icon: options.icon, badge: options.badge,
              tag: options.tag, renotify: true, data: options.data
            });
          } catch (e1b) {
            await reg.showNotification(title, {
              body: body, tag: options.tag, data: options.data
            });
          }
        }
        return true;
      }
    } catch (e) { /* on retombe sur la Notification API */ }
    try {
      var n;
      try {
        n = new Notification(title, options);
      } catch (e2) {
        try {
          n = new Notification(title, {
            body: body, icon: options.icon, tag: options.tag,
            requireInteraction: !!options.requireInteraction,
            data: options.data
          });
        } catch (e2b) {
          n = new Notification(title, { body: body, tag: options.tag });
        }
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
      var delta = (conv.unread || 0) - prevUnread;
      // Copie de synchro de mes autres appareils / accusé :
      // aucun nouveau non-lu, pas de notification.
      if (delta <= 0) return;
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

  // Un seul relevé à la fois (garde anti-concurrence) : au
  // rythme d'appel de 700 ms, un relevé lent ne doit pas faire
  // s'empiler les réceptions (doublons / double notif) ; le
  // tick suivant relèvera dès que celui-ci se termine.
  async function receive(showErrors) {
    if (receiveInFlight || client.nonEssentialPaused()) return false;
    lastReceiveAt = Date.now();
    receiveInFlight = true;
    try {
      return await receiveInner(showErrors);
    } finally {
      receiveInFlight = false;
    }
  }
  var keyChangeDeclined = {};
  var identityStaleWarned = false;
  function warnIdentityStale(e) {
    if (e && e.identityStale && !identityStaleWarned) {
      identityStaleWarned = true;
      toast(e.message);
      // Session d'avant le correctif : rouvrir directement la
      // connexion (pseudo pré-rempli, identité locale gardée)
      // pour ré-ajouter cet appareil avec le mot de passe,
      // sans passer par une déconnexion qui efface la clé.
      if (client.myPseudo()) {
        $('loginPseudo').value = client.myPseudo();
        $('createBox').classList.add('hidden');
        $('loginBox').classList.remove('hidden');
        show('onboarding');
        updateLoginKind();
      }
      return true;
    }
    return false;
  }
  function warnUnreadable() {
    if (client.drainUnreadablePrompts) client.drainUnreadablePrompts();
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
      // Signaux d'appel CALL1 relevés au même polling (même
      // hors discussion, même au premier relevé : une offre de
      // plus de 60 s a déjà été ignorée côté protocole).
      drainCallSignalsUi();
      // Accusés Vu reçus : réafficher sans notification.
      var receipts = client.drainReceiptUpdates();
      if (changed.length || receipts.length) {
        if (currentView === 'list' && changed.length) renderList();
        if (currentView === 'chat') renderChat();
      }
      notifyNewMessages(changed, before, isFirstReceive);
      warnUnreadable();
      var msgReqPrompts = client.drainMessageRequestPrompts
        ? client.drainMessageRequestPrompts() : [];
      msgReqPrompts.forEach(function (pseudo) {
        showLocalNotification('Demande de message',
          titleFor(pseudo) + ' veut te parler. Voir dans Amis > '
          + 'Demandes de message.', null);
        toast('Demande de message de ' + titleFor(pseudo)
          + ' : Amis > Demandes de message.', 6000);
      });
      if (msgReqPrompts.length) updateBadge();
      renderFriends();
      fetchFriendsThrottled();
      var keyPrompts = client.drainKeyChangedPrompts
        ? client.drainKeyChangedPrompts() : [];
      for (var kp = 0; kp < keyPrompts.length; kp++) {
        var kcPseudo = keyPrompts[kp];
        if (keyChangeDeclined[kcPseudo]) continue;
        if (confirm('La clé de sécurité de @' + kcPseudo
            + ' a changé (nouveau téléphone, réinstallation ou '
            + 'reconnexion). Ses nouveaux messages sont gardés en '
            + 'attente. Si c\'est bien cette personne, accepter '
            + 'la nouvelle clé pour les relire ?')) {
          try {
            await client.lookupPublicKey(kcPseudo, true);
            return receiveInner(showErrors);
          } catch (e2) { if (showErrors) toast(e2.message); }
        } else {
          keyChangeDeclined[kcPseudo] = true;
        }
      }
      // Message arrivé discussion ouverte : accusé Vu tout de suite.
      if (changed.length) maybeSendSeen();
      return true;
    } catch (e) {
      drainCallSignalsUi();
      if (warnIdentityStale(e)) return false;
      if (e.keyChanged) {
        if (keyChangeDeclined[e.keyChanged]) return false;
        if (confirm('La clé de sécurité de @' + e.keyChanged
            + ' a changé (nouveau téléphone, réinstallation ou '
            + 'reconnexion). Ses nouveaux messages sont gardés en '
            + 'attente. Si c\'est bien cette personne, accepter '
            + 'la nouvelle clé pour les relire ?')) {
          try {
            await client.lookupPublicKey(e.keyChanged, true);
            return receiveInner(showErrors);
          } catch (e2) { if (showErrors) toast(e2.message); }
        } else {
          keyChangeDeclined[e.keyChanged] = true;
        }
        return false;
      }
      if (showErrors) toast(e.message);
      return false;
    }
  }

  var retryPendingInFlight = false;
  async function retryPending() {
    if (retryPendingInFlight || !client.hasIdentity()) return;
    if (Date.now() < priorityRetryNotBefore) return;
    retryPendingInFlight = true;
    lastRetryPendingAt = Date.now();
    try {
      var pending = client.pendingMessages();
      for (var i = 0; i < pending.length; i++) {
        try {
          await client.sendMessage(pending[i].pseudo, pending[i].msg.id,
            pending[i].msg.body, pending[i].msg.date);
          client.markSent(pending[i].pseudo, pending[i].msg.id);
        } catch (e) {
          warnIdentityStale(e);
          if (e.rateLimited) {
            schedulePriorityRetry(e.retryAfterMs);
            return;
          }
        }
      }
      var pendingMedia = client.pendingMediaMessages();
      for (var j = 0; j < pendingMedia.length; j++) {
        var p = pendingMedia[j];
        if (mediaProgress[p.msg.id]) continue;
        try {
          await client.sendMedia(p.pseudo, p.msg.id, p.msg.kind,
            PM.dataUrlBytes(p.msg.media), p.msg.dur, p.msg.date,
            progressFn(p.msg.id));
          client.markSent(p.pseudo, p.msg.id);
        } catch (e2) {
          if (e2.rateLimited) {
            delete mediaProgress[p.msg.id];
            schedulePriorityRetry(e2.retryAfterMs);
            return;
          }
        }
        delete mediaProgress[p.msg.id];
      }
      if (!client.pendingMessages().length
          && !client.pendingMediaMessages().length
          && client.hasPendingAvatar()) {
        try {
          await client.processPendingAvatar();
          renderMyProfile();
          toast('Photo de profil enregistrée.');
        } catch (e3) {
          if (e3.rateLimited) schedulePriorityRetry(e3.retryAfterMs);
        }
      }
      if ((pending.length || pendingMedia.length)
          && currentView === 'chat') renderChat();
    } finally {
      retryPendingInFlight = false;
    }
  }

  function progressFn(id) {
    return function (done, total) {
      mediaProgress[id] = 'Envoi… ' + done + '/' + total;
      if (currentView === 'chat') renderChat();
    };
  }

  function retryPendingThrottled() {
    if (Date.now() - lastRetryPendingAt < 15000) return;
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
    if (seenSendInFlight || client.nonEssentialPaused()
        || !openPseudo || document.hidden
        || currentView !== 'chat' || !client.hasIdentity()) return;
    var pseudo = openPseudo;
    var msgs = client.loadThread(pseudo);
    var lastTheirs = null;
    msgs.forEach(function (m) {
      if (!m.mine && !m.unreadable
          && !(typeof m.body === 'string'
            && (m.body.indexOf('[message illisible') === 0
              || m.body.charCodeAt(0) === 1))) {
        lastTheirs = m;
      }
    });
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
    if (client.nonEssentialPaused() || (!force && now - lastAckCheckAt < 15000)) return;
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
      // 1) File prioritaire toujours d'abord.
      retryPendingThrottled();
      // 2) Envoi en cours ou cooldown 429 : aucun relevé,
      // amis, accusé, profil ou story.
      if (client.nonEssentialPaused()) return;
      // Pendant un appel (sonnerie, connexion ou actif),
      // relevé à 700 ms : réponse et raccroché arrivent par
      // le même polling, ils ne doivent pas attendre 3 s.
      // Discussion ouverte 2 s, liste 4 s, caché 30 s.
      var interval = call ? 700
        : document.hidden ? 30000
        : currentView === 'chat' ? 2000 : 4000;
      if (now - lastReceiveAt >= interval) {
        lastPollAt = now;
        receive(false);
      }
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
    forceChatBottom = true;
    renderChat();
    // Clavier ouvert direct, champ pret a ecrire. Focus
    // synchrone dans le geste d'ouverture (exige par iOS).
    $('composerText').focus();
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

  // ---------- Appels audio/video WebRTC (feat:7) ----------
  // + appels audio natifs-relais CALL2 (feat:9, crypto.js) :
  // si les deux côtés ont WebRTC, CALL1 inchangé ; sinon
  // contact acalls feat>=9 (Android 4.4.4/5 natif…) = CALL2,
  // média mu-law 8 kHz chiffré AES-256-CTR via
  // call/<relay>/a|b (POST ~200 ms fenêtre 10 chunks de
  // 100 ms, GET opposé ~150 ms, latence ~0,5-1 s). Vidéo :
  // WebRTC seulement, proposition audio si contact relais
  // seul. Même UI/sonnerie/durée/mute que CALL1.
  // Video : media:"video" CALL1 + devices[].video (crypto.js),
  // camera avant par defaut, bascule avant/arriere par
  // replaceTrack, coupure camera = track.enabled=false.
  // Reponse audio seule a une offer video = downgrade signale
  // des deux cotes, jamais silencieux.
  // Signalisation chiffrée E2E CALL1 via la boîte existante
  // (crypto.js), SDP non-trickle (ICE complet, timeout 3 s),
  // STUN Cloudflare, pas de TURN : certains NAT symétriques
  // ne connecteront pas (message clair, repli vocal proposé).
  // Un seul appel à la fois ; sonnerie 45 s max des deux côtés.
  var call = null;
  var callNoticePeer = null;
  var CALL_RING_TIMEOUT_MS = 45000;
  var CALL_ICE_TIMEOUT_MS = 3000;
  var CALL_CONNECT_TIMEOUT_MS = 30000;

  function myCallCaps() {
    return client.myCallCaps ? client.myCallCaps()
      : PM.detectCallCaps();
  }
  function callMedia(c) {
    return c && c.video ? 'video' : 'audio';
  }
  // Signal sortant pour un appel en cours : CALL2 (v:2) si
  // transport relais, sinon CALL1. key/relay seulement dans
  // l'offer (ajoutés par l'appelant, jamais ici).
  function callSignalFor(c, kind) {
    var sig = { id: c.id, kind: kind, ts: Date.now(),
      media: callMedia(c) };
    if (c.transport === 'relay') {
      sig.v = 2;
      sig.transport = 'relay';
      sig.media = 'audio';
    }
    return sig;
  }
  // Réponse à un signal reçu (busy/decline/end tardif) :
  // même transport que le signal d'origine.
  function signalReplyFor(sig, kind) {
    var out = { id: sig.id, kind: kind, ts: Date.now(),
      media: sig.media || 'audio' };
    if (sig.v === 2) { out.v = 2; out.transport = 'relay'; }
    return out;
  }
  function setCallStatus(text) {
    $('callStatus').textContent = text;
  }
  function renderCallUi() {
    if (!call) {
      $('callOverlay').classList.add('hidden');
      return;
    }
    $('callOverlay').classList.remove('hidden');
    $('callOverlay').classList.toggle('video-call', !!call.video);
    $('callRemoteVideo').classList.toggle('hidden', !call.video);
    $('callLocalVideo').classList.toggle('hidden',
      !call.video || !call.localStream || !call.cameraOn);
    if (call.video && call.localStream
        && $('callLocalVideo').srcObject !== call.localStream) {
      $('callLocalVideo').srcObject = call.localStream;
    }
    $('callLocalVideo').classList.toggle('mirror',
      call.facing !== 'environment');
    $('callName').textContent = titleFor(call.peer);
    $('callPeerId').textContent = displayId(call.peer);
    fillAvatarEl($('callAvatar'), contactName(call.peer), call.peer,
      client.contactProfile(call.peer).avatar);
    $('callAvatar').classList.toggle('ringing',
      call.state === 'ringing' || call.state === 'calling');
    var incoming = call.direction === 'in'
      && call.state === 'ringing';
    $('callAcceptBtn').classList.toggle('hidden', !incoming);
    $('callDeclineBtn').classList.toggle('hidden', !incoming);
    $('callHangupBtn').classList.toggle('hidden', incoming);
    $('callMuteBtn').classList.toggle('hidden',
      incoming || !call.localStream);
    $('callMuteBtn').textContent = call.muted
      ? 'Réactiver le micro' : 'Couper le micro';
    $('callMuteBtn').setAttribute('aria-pressed',
      call.muted ? 'true' : 'false');
    $('callMuteBtn').classList.toggle('muted', !!call.muted);
    var showCam = !incoming && !!call.video
      && !!call.localStream && !call.downgraded;
    $('callCameraBtn').classList.toggle('hidden', !showCam);
    $('callSwitchBtn').classList.toggle('hidden', !showCam);
    $('callCameraBtn').textContent = call.cameraOn
      ? 'Couper la caméra' : 'Réactiver la caméra';
    $('callCameraBtn').setAttribute('aria-pressed',
      call.cameraOn ? 'false' : 'true');
    $('callDuration').textContent =
      (call.state === 'active' && call.startedAt)
        ? fmtDur((Date.now() - call.startedAt) / 1000) : '';
  }
  function showCallNotice(peer, message, offerAudio) {
    callNoticePeer = peer;
    $('callNoticeText').textContent = message;
    document.querySelector('#callNoticeCard h2').textContent =
      offerAudio ? 'Appel vidéo impossible'
        : 'Appel audio impossible';
    $('callNoticeAudioBtn').classList.toggle('hidden',
      !offerAudio);
    $('callNoticeOverlay').classList.remove('hidden');
  }
  function hideCallNotice() {
    $('callNoticeOverlay').classList.add('hidden');
    callNoticePeer = null;
  }
  // Message clair quand aucun appareil du contact n'est
  // compatible appels (Android < 6 signalé nommément).
  function callUnsupportedMessage(peer, support) {
    var name = titleFor(peer);
    if (support && support.androidTooOld && !support.hasIosOrWeb
        && !support.canRelayCall) {
      var d = support.androidTooOld;
      var osLabel = d.os || (d.sdk ? 'sdk ' + d.sdk : '');
      return name + ' est sur un Android ancien'
        + (osLabel ? ' (' + osLabel + ')' : '')
        + ' : les appels audio y passent par le relais '
        + '(Android 4.4 minimum), mais son appli Pixel '
        + 'Messages n\'est pas encore à jour. Demande-lui de '
        + 'la mettre à jour, ou envoie-lui un message vocal.';
    }
    if (support && support.hasAndroid && !support.hasIosOrWeb) {
      return name + ' ne peut pas encore recevoir d\'appels '
        + 'audio : son appli Pixel Messages Android n\'est pas '
        + 'à jour (ou les appels y sont indisponibles). '
        + 'Demande-lui de la mettre à jour, ou envoie-lui un '
        + 'message vocal.';
    }
    if (support && support.hasIosOrWeb) {
      return name + ' ne peut pas encore recevoir d\'appels '
        + 'audio sur son iPhone/navigateur (appli ou navigateur '
        + 'pas à jour). Envoie-lui un message vocal à la place.';
    }
    return name + ' ne peut pas recevoir d\'appels audio pour '
      + 'le moment : aucun de ses appareils n\'est compatible '
      + 'appels (appli trop ancienne ?). Envoie-lui un message '
      + 'vocal à la place.';
  }
  function sendCallSignalQuiet(peer, signal, targetDev) {
    return client.sendCallSignal(peer, signal, targetDev)
      .catch(function () { /* best effort (end/decline/busy) */ });
  }
  function stopCallTracks(c) {
    if (c && c.localStream) {
      c.localStream.getTracks().forEach(function (t) {
        try { t.stop(); } catch (e) {}
      });
      c.localStream = null;
    }
  }
  // Nettoyage complet : timers, micro, PeerConnection, audio.
  function cleanupCall(c, message) {
    if (!c) c = call;
    if (!c) return;
    if (call === c) call = null;
    clearTimeout(c.ringTimer);
    clearTimeout(c.connectTimer);
    clearTimeout(c.disconnectTimer);
    clearInterval(c.durationTimer);
    stopRelayMedia(c);
    stopCallTracks(c);
    if (c.pc) {
      try {
        c.pc.ontrack = null;
        c.pc.onconnectionstatechange = null;
        c.pc.oniceconnectionstatechange = null;
        c.pc.close();
      } catch (e) {}
      c.pc = null;
    }
    c.remoteStream = null;
    var audio = $('callRemoteAudio');
    try { audio.pause(); } catch (e) {}
    audio.srcObject = null;
    ['callRemoteVideo', 'callLocalVideo'].forEach(function (id) {
      var v = $(id);
      try { v.pause(); } catch (e) {}
      v.srcObject = null;
    });
    renderCallUi();
    if (message) toast(message, 6000);
  }
  function failCall(c, message) {
    if (!c || call !== c) return;
    sendCallSignalQuiet(c.peer, callSignalFor(c, 'end'),
      c.peerDev);
    cleanupCall(c, message);
  }
  function startCallDurationTimer(c) {
    clearInterval(c.durationTimer);
    c.durationTimer = setInterval(function () {
      if (call === c && c.state === 'active') renderCallUi();
    }, 500);
  }
  function armCallConnectTimeout(c) {
    clearTimeout(c.connectTimer);
    c.connectTimer = setTimeout(function () {
      if (call === c && c.state === 'connecting') {
        failCall(c, 'Connexion d\'appel impossible (réseau/NAT '
          + 'sans relais TURN). Réessaie ou envoie un vocal.');
      }
    }, CALL_CONNECT_TIMEOUT_MS);
  }
  function handleCallConnectionState(c) {
    if (!call || call !== c || !c.pc) return;
    var cs = c.pc.connectionState;
    var ice = c.pc.iceConnectionState;
    if (cs === 'connected' || ice === 'connected'
        || ice === 'completed') {
      clearTimeout(c.disconnectTimer);
      if (c.state !== 'active') {
        c.state = 'active';
        c.startedAt = Date.now();
        clearTimeout(c.ringTimer);
        clearTimeout(c.connectTimer);
        setCallStatus('En appel');
        startCallDurationTimer(c);
        renderCallUi();
      }
    } else if (cs === 'failed' || ice === 'failed') {
      failCall(c, 'Connexion d\'appel impossible (réseau/NAT '
        + 'sans relais TURN). Réessaie ou envoie un vocal.');
    } else if ((cs === 'disconnected' || ice === 'disconnected')
        && c.state === 'active') {
      setCallStatus('Connexion instable…');
      clearTimeout(c.disconnectTimer);
      c.disconnectTimer = setTimeout(function () {
        if (call === c) {
          failCall(c, 'Appel interrompu (connexion perdue).');
        }
      }, 8000);
    }
  }
  function createCallPeer(c) {
    var pc = new RTCPeerConnection({
      iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }]
    });
    c.pc = pc;
    pc.ontrack = function (ev) {
      var stream = (ev.streams && ev.streams[0])
        || c.remoteStream || new MediaStream();
      if (!ev.streams || !ev.streams[0]) {
        try { stream.addTrack(ev.track); } catch (e) {}
      }
      c.remoteStream = stream;
      if (ev.track && ev.track.kind === 'video') {
        var video = $('callRemoteVideo');
        if (video.srcObject !== stream) {
          video.srcObject = stream;
        }
        var audioEl = $('callRemoteAudio');
        try { audioEl.pause(); } catch (e) {}
        audioEl.srcObject = null;
        var pv = video.play();
        if (pv && pv.catch) pv.catch(function () {});
        renderCallUi();
        return;
      }
      if ($('callRemoteVideo').srcObject) return;
      var audio = $('callRemoteAudio');
      if (audio.srcObject !== stream) audio.srcObject = stream;
      var played = audio.play();
      if (played && played.catch) played.catch(function () {});
    };
    pc.onconnectionstatechange = function () {
      handleCallConnectionState(c);
    };
    pc.oniceconnectionstatechange = function () {
      handleCallConnectionState(c);
    };
    return pc;
  }
  // SDP non-trickle : attendre la fin de la collecte ICE
  // (3 s max, puis on envoie le SDP avec les candidats déjà là).
  function waitIceGathering(pc) {
    return new Promise(function (resolve) {
      if (!pc || pc.iceGatheringState === 'complete') {
        resolve();
        return;
      }
      var done = false;
      var timer = setTimeout(finish, CALL_ICE_TIMEOUT_MS);
      function check() {
        if (pc.iceGatheringState === 'complete') finish();
      }
      function finish() {
        if (done) return;
        done = true;
        clearTimeout(timer);
        try {
          pc.removeEventListener('icegatheringstatechange', check);
        } catch (e) {}
        resolve();
      }
      pc.addEventListener('icegatheringstatechange', check);
    });
  }
  async function getCallStream(video, facing) {
    var audio = {
      echoCancellation: true,
      noiseSuppression: true,
      autoGainControl: true
    };
    try {
      return await navigator.mediaDevices.getUserMedia({
        audio: audio,
        video: video ? {
          facingMode: { ideal: facing || 'user' },
          width: { ideal: 640 }, height: { ideal: 480 }
        } : false
      });
    } catch (e) {
      if (e && (e.name === 'OverconstrainedError'
          || e.name === 'ConstraintNotSatisfiedError')) {
        return navigator.mediaDevices.getUserMedia({
          audio: true, video: !!video });
      }
      throw e;
    }
  }
  function isCameraError(e) {
    return e && (e.name === 'NotAllowedError'
      || e.name === 'SecurityError'
      || e.name === 'NotFoundError'
      || e.name === 'NotReadableError');
  }
  function callMicErrorMessage(e, answering) {
    if (e && (e.name === 'NotAllowedError'
        || e.name === 'SecurityError')) {
      return 'Micro refusé : autorise le micro pour '
        + (answering ? 'répondre.' : 'appeler.');
    }
    if (e && e.name === 'NotFoundError') {
      return 'Aucun micro trouvé sur cet appareil.';
    }
    return null;
  }

  // ---------- Média relais CALL2 (mu-law 8 kHz) ----------
  // Capture : getUserMedia (echoCancellation/
  // noiseSuppression, getCallStream) + ScriptProcessor
  // (compat Safari iOS, pas d'AudioWorklet), downsample
  // vers 8000 Hz, chunks 100 ms = 800 échantillons mu-law,
  // AES-256-CTR (crypto.js relayCrypt), POST fenêtre des
  // 10 derniers ~toutes les 200 ms. Lecture : GET opposé
  // ~toutes les 150 ms, décodage, AudioBuffer 8 kHz
  // schedulés avec ~350 ms de jitter ; trou = silence
  // (5 chunks max) puis saut, retard > ~1,2 s = chunk jeté.
  // Mute = chunks silence, seq continu. AudioContext créé/
  // repris dans le geste appeler/accepter (exigence iOS),
  // réutilisé d'un appel à l'autre, suspendu au nettoyage.
  var relayAudioCtx = null;
  function ensureRelayAudioContext() {
    if (!relayAudioCtx) {
      var AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return null;
      try { relayAudioCtx = new AC(); }
      catch (e) { return null; }
    }
    if (relayAudioCtx.state === 'suspended'
        && relayAudioCtx.resume) {
      var resumed = relayAudioCtx.resume();
      if (resumed && resumed.catch) resumed.catch(function () {});
    }
    return relayAudioCtx;
  }
  function suspendRelayAudioContext() {
    if (relayAudioCtx && relayAudioCtx.state === 'running'
        && relayAudioCtx.suspend) {
      var done = relayAudioCtx.suspend();
      if (done && done.catch) done.catch(function () {});
    }
  }
  function relaySide(c) {
    return c.direction === 'out' ? 'a' : 'b';
  }
  function relayPeerSide(c) {
    return c.direction === 'out' ? 'b' : 'a';
  }
  function startRelayMedia(c) {
    if (c.relayMedia) return true;
    var ctx = ensureRelayAudioContext();
    if (!ctx || !c.localStream || !ctx.createScriptProcessor
        || !ctx.createMediaStreamSource) {
      return false;
    }
    var r = {
      ctx: ctx, seqOut: 0, nextSeqIn: 0, outChunks: [],
      inBuffer: [], samplesPerChunk: Math.round(ctx.sampleRate / 10),
      playAt: 0, sources: [], stopped: false,
      lastChunkAt: Date.now(), postedSeq: -1, lastPostAt: 0,
      posting: false, polling: false, postNotBefore: 0,
      pollNotBefore: 0, postErrors: 0, pollErrors: 0,
      encChain: Promise.resolve(), decChain: Promise.resolve(),
      source: null, processor: null, gain: null,
      postTimer: null, pollTimer: null
    };
    c.relayMedia = r;
    c.relayStarted = true;
    try {
      r.source = ctx.createMediaStreamSource(c.localStream);
      r.processor = ctx.createScriptProcessor(4096, 1, 1);
      // Gain 0 vers la destination : garde le processeur
      // actif (Safari) sans renvoyer le micro aux haut-parleurs.
      r.gain = ctx.createGain();
      r.gain.gain.value = 0;
      r.processor.onaudioprocess = function (ev) {
        if (r.stopped || call !== c) return;
        var data = ev.inputBuffer.getChannelData(0);
        for (var i = 0; i < data.length; i++) {
          r.inBuffer.push(data[i]);
        }
        while (r.inBuffer.length >= r.samplesPerChunk) {
          queueRelayChunk(c,
            r.inBuffer.splice(0, r.samplesPerChunk));
        }
      };
      r.source.connect(r.processor);
      r.processor.connect(r.gain);
      r.gain.connect(ctx.destination);
    } catch (e) {
      c.relayMedia = null;
      return false;
    }
    r.postTimer = setInterval(function () {
      postRelayChunks(c);
    }, 200);
    r.pollTimer = setInterval(function () {
      pollRelayChunks(c);
    }, 150);
    pollRelayChunks(c);
    return true;
  }
  function queueRelayChunk(c, block) {
    var r = c.relayMedia;
    if (!r || r.stopped) return;
    var seq = r.seqOut++;
    var plain;
    if (c.muted) {
      plain = new Uint8Array(800);
      for (var i = 0; i < 800; i++) plain[i] = 0xff; // silence mu-law
    } else {
      var samples = PM.resampleMono(
        Float32Array.from(block), r.ctx.sampleRate, 8000);
      if (samples.length !== 800) {
        var fixed = new Float32Array(800);
        fixed.set(samples.subarray(0,
          Math.min(800, samples.length)));
        samples = fixed;
      }
      plain = PM.muLawEncode(samples);
    }
    // Chaîne de promesses : ordre des seq préservé même si
    // WebCrypto répond dans le désordre.
    r.encChain = r.encChain.then(async function () {
      var ct = await PM.relayCrypt(c.relayKeyBytes, seq,
        relaySide(c), plain);
      r.outChunks = PM.relayWindow(r.outChunks.concat(
        [{ s: seq, d: PM._crypto.b64(ct) }]), 10);
    }).catch(function () { /* chunk perdu : trou comblé en face */ });
  }
  async function postRelayChunks(c) {
    var r = c.relayMedia;
    if (!r || r.stopped || r.posting
        || Date.now() < r.postNotBefore) return;
    var payload = PM.relayPayload(r.outChunks, 10);
    if (payload.seq < 0) return;
    // Fenêtre inchangée (micro en pause) : heartbeat 1 s
    // seulement, pour ne pas brûler le quota du relais.
    if (payload.seq === r.postedSeq
        && Date.now() - r.lastPostAt < 1000) return;
    r.posting = true;
    try {
      await client.callRelayPost(c.relayId, relaySide(c),
        payload);
      r.postedSeq = payload.seq;
      r.lastPostAt = Date.now();
      r.postErrors = 0;
    } catch (e) {
      r.postErrors++;
      r.postNotBefore = Date.now()
        + ((e && e.retryAfterMs) || Math.min(5000,
          400 * Math.pow(2, Math.min(4, r.postErrors))));
    } finally {
      r.posting = false;
    }
  }
  function relayAliveCheck(c) {
    var r = c.relayMedia;
    if (r && !r.stopped && c.state === 'active'
        && Date.now() - r.lastChunkAt > 20000) {
      failCall(c, 'Appel interrompu (relais sans réponse '
        + 'depuis 20 s). Réessaie ou envoie un vocal.');
      return false;
    }
    return true;
  }
  async function pollRelayChunks(c) {
    var r = c.relayMedia;
    if (!r || r.stopped || r.polling
        || Date.now() < r.pollNotBefore) return;
    r.polling = true;
    try {
      var payload = await client.callRelayGet(c.relayId,
        relayPeerSide(c));
      r.pollErrors = 0;
      if (r.stopped || call !== c) return;
      PM.relayChunksFrom(payload, r.nextSeqIn)
        .forEach(function (chunk) {
          queueRelayPlayback(c, chunk);
        });
      relayAliveCheck(c);
    } catch (e) {
      r.pollErrors++;
      r.pollNotBefore = Date.now()
        + ((e && e.retryAfterMs) || Math.min(5000,
          400 * Math.pow(2, Math.min(4, r.pollErrors))));
      relayAliveCheck(c);
    } finally {
      r.polling = false;
    }
  }
  function queueRelayPlayback(c, chunk) {
    var r = c.relayMedia;
    if (!r || chunk.s < r.nextSeqIn) return;
    var gap = chunk.s - r.nextSeqIn;
    r.nextSeqIn = chunk.s + 1;
    r.lastChunkAt = Date.now();
    r.decChain = r.decChain.then(async function () {
      if (r.stopped || call !== c) return;
      if (gap > 0) {
        // Trou : silence borné, puis on saute le retard.
        var silence = Math.min(gap, 5);
        for (var i = 0; i < silence; i++) {
          scheduleRelaySamples(c, new Float32Array(800));
        }
      }
      var ct;
      try { ct = PM._crypto.unb64(chunk.d); }
      catch (e) { return; }
      var plain = await PM.relayCrypt(c.relayKeyBytes,
        chunk.s, relayPeerSide(c), ct);
      scheduleRelaySamples(c, PM.muLawDecode(plain));
    }).catch(function () { /* chunk illisible : ignoré */ });
  }
  function scheduleRelaySamples(c, samples) {
    var r = c.relayMedia;
    if (!r || r.stopped) return;
    var ctx = r.ctx;
    var now = ctx.currentTime;
    if (!r.playAt || r.playAt < now + 0.05) {
      r.playAt = now + 0.35; // jitter ~350 ms
    }
    if (r.playAt > now + 1.2) return; // trop de retard : jeté
    var buffer;
    try {
      buffer = ctx.createBuffer(1, samples.length, 8000);
      buffer.getChannelData(0).set(samples);
    } catch (e) {
      // Safari ancien refuse parfois 8 kHz : rééchantillonner
      // à la fréquence du contexte.
      var up = PM.resampleMono(samples, 8000, ctx.sampleRate);
      buffer = ctx.createBuffer(1, up.length, ctx.sampleRate);
      buffer.getChannelData(0).set(up);
    }
    var src = ctx.createBufferSource();
    src.buffer = buffer;
    src.connect(ctx.destination);
    r.sources.push(src);
    src.onended = function () {
      var i = r.sources.indexOf(src);
      if (i >= 0) r.sources.splice(i, 1);
    };
    src.start(r.playAt);
    r.playAt += samples.length / 8000;
  }
  function stopRelayMedia(c) {
    if (!c) return;
    var r = c.relayMedia;
    if (r) {
      r.stopped = true;
      clearInterval(r.postTimer);
      clearInterval(r.pollTimer);
      if (r.processor) r.processor.onaudioprocess = null;
      [r.source, r.processor, r.gain].forEach(function (node) {
        if (node) {
          try { node.disconnect(); } catch (e) {}
        }
      });
      r.sources.forEach(function (src) {
        try { src.stop(); } catch (e) {}
      });
      r.sources = [];
      c.relayMedia = null;
      suspendRelayAudioContext();
    }
    // DELETE de son côté du relais, best effort, seulement
    // si le média avait démarré (sinon rien n'a été déposé).
    if (c.transport === 'relay' && c.relayId && c.relayStarted
        && client.callRelayDelete) {
      client.callRelayDelete(c.relayId, relaySide(c))
        .catch(function () {});
      c.relayStarted = false;
    }
  }
  async function startCall(peer, video) {
    if (!peer) return;
    if (call) {
      toast('Tu es déjà en appel avec ' + titleFor(call.peer) + '.');
      return;
    }
    if (recorder || recordStarting) {
      toast('Termine d\'abord ton message vocal.');
      return;
    }
    var caps = myCallCaps();
    if (!video) {
      // Geste utilisateur : créer/reprendre l'AudioContext du
      // relais maintenant (iOS), même si CALL1 gagne ensuite
      // (il sera suspendu). Sans ça, un appel relais vers un
      // Android 4.4 resterait muet sur iPhone.
      ensureRelayAudioContext();
    }
    if ((video && !caps.video)
        || (!video && !caps.calls && !caps.acalls)) {
      showCallNotice(peer, 'Les appels '
        + (video ? 'vidéo' : 'audio') + ' ne sont pas '
        + 'disponibles dans ce navigateur (WebRTC ou micro '
        + 'absent, ou page non sécurisée). Ouvre Pixel Messages '
        + 'en https dans un navigateur récent, ou envoie un '
        + 'message vocal.');
      return;
    }
    busy(true);
    var info;
    try {
      info = await client.contactCallInfo(peer);
    } catch (e) {
      busy(false);
      toast(e.message);
      return;
    }
    busy(false);
    if (call) return; // un appel entrant a pris la place
    if (!info.exists) {
      showCallNotice(peer, titleFor(peer) + ' est introuvable '
        + 'sur Pixel Messages. Envoie-lui un message vocal '
        + 'quand son compte existera.');
      return;
    }
    var canAudioHere = (caps.calls && info.support.canCall)
      || (caps.acalls && info.support.canRelayCall);
    if (video && !info.support.canVideoCall) {
      // Vidéo = WebRTC seulement. Contact relais seul
      // (Android 4.4.4/5) : message clair + audio proposé.
      showCallNotice(peer, titleFor(peer)
        + ' ne peut pas recevoir d\'appel vidéo : '
        + (info.support.canRelayCall && !info.support.canCall
          ? 'son appareil ne fait que les appels audio '
            + 'relais (pas de WebRTC, ex. Android 4.4/5). '
          : 'aucun de ses appareils n\'a Pixel Messages à '
            + 'jour avec les appels vidéo et une caméra. ')
        + (canAudioHere
          ? 'Tu peux l\'appeler en audio à la place.'
          : 'Envoie-lui un message vocal à la place.'),
        canAudioHere);
      return;
    }
    // Choix du transport audio : CALL1 si les deux côtés ont
    // WebRTC, sinon CALL2 relais si le contact est acalls.
    var transport = 'webrtc';
    if (!video) {
      if (caps.calls && info.support.canCall) {
        transport = 'webrtc';
      } else if (caps.acalls && info.support.canRelayCall) {
        transport = 'relay';
      } else if (info.support.canRelayCall && !caps.acalls) {
        showCallNotice(peer, titleFor(peer)
          + ' ne peut recevoir que des appels audio relais '
          + '(appareil sans WebRTC), et ce navigateur ne sait '
          + 'pas les faire (micro/AudioContext absent ou page '
          + 'non sécurisée). Ouvre Pixel Messages en https '
          + 'dans un navigateur récent, ou envoie un vocal.');
        return;
      } else if (info.support.canCall && !caps.calls) {
        showCallNotice(peer, 'Les appels audio WebRTC ne '
          + 'sont pas disponibles dans ce navigateur, et '
          + titleFor(peer) + ' n\'a pas d\'appareil compatible '
          + 'relais. Ouvre Pixel Messages en https dans un '
          + 'navigateur récent, ou envoie un message vocal.');
        return;
      } else {
        showCallNotice(peer,
          callUnsupportedMessage(peer, info.support));
        return;
      }
    }
    if (transport === 'webrtc') suspendRelayAudioContext();
    var c = {
      id: newId(), peer: info.pseudo || peer, peerDev: '',
      direction: 'out', state: 'calling', pc: null,
      localStream: null, remoteStream: null, muted: false,
      video: !!video, cameraOn: true, facing: 'user',
      downgraded: false, transport: transport,
      relayId: '', relayKey: '', relayKeyBytes: null,
      relayMedia: null, relayStarted: false,
      startedAt: 0, offerSent: false, offerAttempted: false,
      cancelled: false, known: true
    };
    if (transport === 'relay') {
      var secrets = PM.newRelaySecrets();
      c.relayId = secrets.relay;
      c.relayKey = secrets.key;
      c.relayKeyBytes = PM._crypto.unb64(secrets.key);
    }
    call = c;
    setCallStatus((video ? 'Appel vidéo de ' : 'Appel de ')
      + titleFor(c.peer) + '…');
    renderCallUi();
    try {
      try {
        c.localStream = await getCallStream(c.video, c.facing);
      } catch (e) {
        if (c.video && isCameraError(e)) {
          cleanupCall(c);
          showCallNotice(peer, 'Caméra refusée ou absente : '
            + 'pas d\'appel vidéo. Tu peux appeler '
            + titleFor(peer) + ' en audio à la place.', true);
          return;
        }
        throw e;
      }
      if (call !== c) { stopCallTracks(c); return; }
      renderCallUi();
      if (c.transport === 'relay') {
        // Offer CALL2 (clé + relais dans l'offer E2E), média
        // côté a seulement après l'answer.
        setCallStatus('Sonnerie chez ' + titleFor(c.peer) + '…');
        c.offerAttempted = true;
        await client.sendCallSignal(c.peer, {
          v: 2, transport: 'relay', id: c.id, kind: 'offer',
          media: 'audio', key: c.relayKey, relay: c.relayId,
          ts: Date.now()
        });
        c.relayKey = ''; // plus besoin du base64 après l'offer
        c.offerSent = true;
        if (call !== c) {
          sendCallSignalQuiet(c.peer,
            callSignalFor(c, 'end'), c.peerDev);
          return;
        }
        c.ringTimer = setTimeout(function () {
          if (call === c && c.state === 'calling') {
            sendCallSignalQuiet(c.peer,
              callSignalFor(c, 'end'), c.peerDev);
            cleanupCall(c,
              'Pas de réponse de ' + titleFor(c.peer) + '.');
          }
        }, CALL_RING_TIMEOUT_MS);
        receive(false);
        return;
      }
      var pc = createCallPeer(c);
      c.localStream.getTracks().forEach(function (t) {
        pc.addTrack(t, c.localStream);
      });
      var offer = await pc.createOffer(
        { offerToReceiveAudio: true,
          offerToReceiveVideo: !!c.video });
      await pc.setLocalDescription(offer);
      await waitIceGathering(pc);
      if (call !== c) return;
      setCallStatus('Sonnerie chez ' + titleFor(c.peer) + '…');
      c.offerAttempted = true;
      await client.sendCallSignal(c.peer, {
        id: c.id, kind: 'offer', media: callMedia(c),
        sdp: pc.localDescription.sdp, ts: Date.now()
      });
      c.offerSent = true;
      if (call !== c) {
        sendCallSignalQuiet(c.peer,
          callSignalFor(c, 'end'), c.peerDev);
        return;
      }
      c.ringTimer = setTimeout(function () {
        if (call === c && c.state === 'calling') {
          sendCallSignalQuiet(c.peer,
            callSignalFor(c, 'end'), c.peerDev);
          cleanupCall(c,
            'Pas de réponse de ' + titleFor(c.peer) + '.');
        }
      }, CALL_RING_TIMEOUT_MS);
      receive(false);
    } catch (e) {
      if (call !== c) return;
      if (c.offerAttempted) {
        sendCallSignalQuiet(c.peer,
          callSignalFor(c, 'end'), c.peerDev);
      }
      cleanupCall(c, callMicErrorMessage(e, false)
        || e.message || 'Appel impossible.');
    }
  }
  // Notification d'appel entrant, appli ouverte mais onglet
  // caché (ou visible : bannière système en plus de l'écran
  // d'appel). Tag unique par appel : un même offer relevé à
  // plusieurs polls ne renotifie pas, et elle n'écrase pas la
  // notification de message du même contact. requireInteraction
  // et vibration si le navigateur les accepte (repli propre
  // dans showLocalNotification). Aucune permission demandée
  // ici. Limite honnête : appli fermée sur iPhone, aucun push
  // n'arrive sans serveur Web Push, donc pas de sonnerie.
  var notifiedIncomingCalls = {};
  function notifyIncomingCall(c) {
    var now = Date.now();
    Object.keys(notifiedIncomingCalls).forEach(function (id) {
      if (now - notifiedIncomingCalls[id] > 120000) {
        delete notifiedIncomingCalls[id];
      }
    });
    if (notifiedIncomingCalls[c.id]) return;
    notifiedIncomingCalls[c.id] = now;
    var who = titleFor(c.peer);
    var idLabel = displayId(c.peer);
    if (who !== idLabel) who += ' (' + idLabel + ')';
    showLocalNotification('Appel entrant',
      who + ' t\'appelle sur Pixel Messages.', c.peer, {
        tag: 'pm-call-' + c.id,
        requireInteraction: true,
        vibrate: [300, 150, 300, 150, 300],
        data: { pseudo: c.peer, callId: c.id }
      });
  }
  function handleIncomingOffer(entry) {
    var sig = entry.signal;
    // Inconnu (ni ami ni contact accepté) : silence total,
    // comme Android. crypto.js ne met déjà pas ces offres
    // en file ; garde ici aussi (bloqués jamais).
    if (entry.known === false) return;
    if (call) {
      if (call.id === sig.id) return; // doublon de la même offre
      sendCallSignalQuiet(entry.from,
        signalReplyFor(sig, 'busy'), entry.fromDev);
      return;
    }
    // CALL2 sonne même sans WebRTC, si le relais est possible
    // ici (acalls) ; CALL1 exige WebRTC comme avant.
    var relay = sig.v === 2;
    if (relay ? !myCallCaps().acalls : !myCallCaps().calls) {
      sendCallSignalQuiet(entry.from,
        signalReplyFor(sig, 'decline'), entry.fromDev);
      toast('Appel de ' + titleFor(entry.from) + ' refusé : '
        + 'appels non disponibles dans ce navigateur.');
      return;
    }
    var c = {
      id: sig.id, peer: entry.from,
      peerDev: entry.fromDev || sig.fromDev || '',
      direction: 'in', state: 'ringing', pc: null,
      localStream: null, remoteStream: null, muted: false,
      video: sig.media === 'video', cameraOn: true,
      facing: 'user', downgraded: false,
      transport: relay ? 'relay' : 'webrtc',
      relayId: relay ? sig.relay : '', relayKey: '',
      relayKeyBytes: relay ? PM._crypto.unb64(sig.key) : null,
      relayMedia: null, relayStarted: false,
      startedAt: 0, offerSdp: sig.sdp,
      known: entry.known !== false, cancelled: false
    };
    call = c;
    setCallStatus(c.video ? 'Appel vidéo entrant'
      : 'Appel audio entrant');
    renderCallUi();
    if (navigator.vibrate) {
      try { navigator.vibrate([300, 150, 300]); } catch (e) {}
    }
    notifyIncomingCall(c);
    if (!document.hidden) {
      toast('Appel entrant de ' + titleFor(c.peer), 8000);
    }
    c.ringTimer = setTimeout(function () {
      if (call === c && c.state === 'ringing') {
        cleanupCall(c,
          'Appel manqué de ' + titleFor(c.peer) + '.');
      }
    }, CALL_RING_TIMEOUT_MS);
    client.refreshContactProfile(c.peer, false).then(function () {
      if (call === c) renderCallUi();
    }).catch(function () {});
  }
  function handleCallSignal(entry) {
    var sig = entry && entry.signal;
    if (!sig) return;
    if (sig.kind === 'offer') {
      handleIncomingOffer(entry);
      return;
    }
    if (!call || call.id !== sig.id) {
      // Réponse tardive (j'ai raccroché / timeout) : libérer
      // l'appareil qui a répondu.
      if (sig.kind === 'answer') {
        sendCallSignalQuiet(entry.from,
          signalReplyFor(sig, 'end'), entry.fromDev);
      }
      return;
    }
    var c = call;
    if (sig.kind === 'answer') {
      if (c.direction !== 'out') return;
      if (c.state === 'connecting' || c.state === 'active') {
        // Un autre appareil du contact a aussi répondu :
        // le libérer sans toucher à l'appel en cours.
        if (entry.fromDev && entry.fromDev !== c.peerDev) {
          sendCallSignalQuiet(c.peer,
            callSignalFor(c, 'end'), entry.fromDev);
        }
        return;
      }
      c.peerDev = entry.fromDev || sig.fromDev || c.peerDev;
      if (c.transport === 'relay') {
        // Answer CALL2 reçue : média côté a dès maintenant.
        clearTimeout(c.ringTimer);
        c.state = 'active';
        c.startedAt = Date.now();
        setCallStatus('En appel');
        startCallDurationTimer(c);
        renderCallUi();
        if (!startRelayMedia(c)) {
          failCall(c, 'Audio relais indisponible dans ce '
            + 'navigateur. Réessaie ou envoie un vocal.');
        }
        return;
      }
      c.state = 'connecting';
      if (c.video && (sig.media !== 'video'
          || !/(^|\n)m=video /.test(sig.sdp || ''))) {
        c.downgraded = true;
        c.cameraOn = false;
        if (c.localStream) {
          c.localStream.getVideoTracks().forEach(function (t) {
            t.enabled = false;
          });
        }
        toast(titleFor(c.peer) + ' répond en audio seule '
          + '(caméra indisponible ou refusée chez lui).', 6000);
      }
      clearTimeout(c.ringTimer);
      setCallStatus('Connexion…');
      renderCallUi();
      armCallConnectTimeout(c);
      c.pc.setRemoteDescription(
        { type: 'answer', sdp: sig.sdp }).catch(function () {
          failCall(c, 'Réponse d\'appel illisible. Réessaie '
            + 'ou envoie un vocal.');
        });
    } else if (sig.kind === 'decline') {
      // Après une réponse, un refus d'un autre appareil du
      // contact ne doit pas couper l'appel en cours.
      if (c.direction === 'out' && c.state === 'calling') {
        cleanupCall(c,
          titleFor(c.peer) + ' a refusé l\'appel.');
      }
    } else if (sig.kind === 'busy') {
      if (c.direction === 'out' && c.state === 'calling') {
        cleanupCall(c, titleFor(c.peer)
          + ' est déjà en appel (occupé).');
      }
    } else if (sig.kind === 'end') {
      if (c.state === 'active' && c.peerDev && entry.fromDev
          && entry.fromDev !== c.peerDev) {
        return; // raccroché depuis un autre appareil : ignoré
      }
      cleanupCall(c, c.state === 'ringing'
        ? 'Appel manqué de ' + titleFor(c.peer) + '.'
        : c.state === 'active' ? 'Appel terminé.'
        : 'Appel terminé par ' + titleFor(c.peer) + '.');
    }
  }
  function drainCallSignalsUi() {
    if (!client.drainCallSignals) return;
    client.drainCallSignals().forEach(handleCallSignal);
  }
  async function acceptCall() {
    var c = call;
    if (!c || c.direction !== 'in' || c.state !== 'ringing') {
      return;
    }
    // Geste accepter : AudioContext du relais repris ici,
    // avant tout await (exigence iOS Safari).
    if (c.transport === 'relay') ensureRelayAudioContext();
    c.state = 'connecting';
    clearTimeout(c.ringTimer);
    setCallStatus('Connexion…');
    renderCallUi();
    armCallConnectTimeout(c);
    try {
      try {
        c.localStream = await getCallStream(c.video, c.facing);
      } catch (e) {
        if (!c.video || !isCameraError(e)) throw e;
        // Camera refusee/absente : reponse audio seule,
        // signalee par l'answer media:"audio".
        c.video = false;
        c.downgraded = true;
        toast('Caméra indisponible : réponse en audio seule.',
          6000);
        c.localStream = await getCallStream(false);
      }
      if (call !== c) { stopCallTracks(c); return; }
      renderCallUi();
      if (c.transport === 'relay') {
        // Answer CALL2, puis média côté b.
        await client.sendCallSignal(c.peer,
          callSignalFor(c, 'answer'), c.peerDev);
        if (call !== c) {
          sendCallSignalQuiet(c.peer,
            callSignalFor(c, 'end'), c.peerDev);
          return;
        }
        clearTimeout(c.connectTimer);
        c.state = 'active';
        c.startedAt = Date.now();
        setCallStatus('En appel');
        startCallDurationTimer(c);
        renderCallUi();
        if (!startRelayMedia(c)) {
          failCall(c, 'Audio relais indisponible dans ce '
            + 'navigateur.');
          return;
        }
        receive(false);
        return;
      }
      var pc = createCallPeer(c);
      c.localStream.getTracks().forEach(function (t) {
        pc.addTrack(t, c.localStream);
      });
      await pc.setRemoteDescription(
        { type: 'offer', sdp: c.offerSdp });
      var answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await waitIceGathering(pc);
      if (call !== c) return;
      await client.sendCallSignal(c.peer, {
        id: c.id, kind: 'answer', media: callMedia(c),
        sdp: pc.localDescription.sdp, ts: Date.now()
      }, c.peerDev);
      if (call !== c) {
        sendCallSignalQuiet(c.peer,
          callSignalFor(c, 'end'), c.peerDev);
        return;
      }
      renderCallUi();
      receive(false);
    } catch (e) {
      if (call !== c) return;
      var micMsg = callMicErrorMessage(e, true);
      sendCallSignalQuiet(c.peer,
        callSignalFor(c, micMsg ? 'decline' : 'end'),
        c.peerDev);
      cleanupCall(c, micMsg
        || ('Impossible de répondre : '
          + (e.message || 'erreur')));
    }
  }
  function declineCall() {
    var c = call;
    if (!c) return;
    sendCallSignalQuiet(c.peer,
      callSignalFor(c, 'decline'), c.peerDev);
    cleanupCall(c);
  }
  function hangupCall() {
    var c = call;
    if (!c) return;
    c.cancelled = true;
    if (c.direction === 'in' && c.state === 'ringing') {
      declineCall();
      return;
    }
    if (c.offerSent || c.direction === 'in'
        || c.state === 'active' || c.state === 'connecting') {
      sendCallSignalQuiet(c.peer,
        callSignalFor(c, 'end'), c.peerDev);
    }
    cleanupCall(c);
  }
  function toggleCallCamera() {
    if (!call || !call.localStream || !call.video) return;
    call.cameraOn = !call.cameraOn;
    call.localStream.getVideoTracks().forEach(function (t) {
      t.enabled = call.cameraOn;
    });
    renderCallUi();
  }
  async function switchCallCamera() {
    var c = call;
    if (!c || !c.localStream || !c.video) return;
    var target = c.facing === 'user' ? 'environment' : 'user';
    try {
      var ns = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: { facingMode: { exact: target },
          width: { ideal: 640 }, height: { ideal: 480 } }
      });
      var nt = ns.getVideoTracks()[0];
      if (!nt) throw new Error('pas de caméra');
      var sender = null;
      if (c.pc && c.pc.getSenders) {
        c.pc.getSenders().forEach(function (sn) {
          if (sn.track && sn.track.kind === 'video') sender = sn;
        });
      }
      if (sender && sender.replaceTrack) {
        await sender.replaceTrack(nt);
      } else if (c.pc) {
        nt.stop();
        throw new Error('replaceTrack absent');
      }
      c.localStream.getVideoTracks().forEach(function (t) {
        c.localStream.removeTrack(t);
        t.stop();
      });
      nt.enabled = c.cameraOn;
      c.localStream.addTrack(nt);
      c.facing = target;
      $('callLocalVideo').srcObject = c.localStream;
      toast(target === 'user' ? 'Caméra avant'
        : 'Caméra arrière');
      renderCallUi();
    } catch (e) {
      toast('Impossible de retourner la caméra sur cet '
        + 'appareil.');
    }
  }
  function toggleCallMute() {
    if (!call || !call.localStream) return;
    call.muted = !call.muted;
    // Relais : ne pas couper la piste (le ScriptProcessor
    // doit continuer, seq continu), les chunks partent en
    // silence mu-law tant que muted.
    if (call.transport === 'relay') {
      ensureRelayAudioContext(); // geste : reprise iOS si suspendu
    } else {
      call.localStream.getAudioTracks().forEach(function (t) {
        t.enabled = !call.muted;
      });
    }
    renderCallUi();
  }

  // ---------- Actions ----------
  // ---------- Mot de passe / compte Pixel lié ----------
  // Le libellé du champ de connexion suit le type de compte :
  // 'Mot de passe du compte Pixel' si dir/<pseudo>.pixelAccount,
  // sinon 'Mot de passe' (Messages, ancien code numérique OK).
  var loginKindSeq = 0;
  var loginKindTimer = null;
  async function updateLoginKind() {
    var seq = ++loginKindSeq;
    var identifier = PM.normalizeIdentifier($('loginPseudo').value);
    var kind = 'unknown';
    if (identifier && !PM.validateIdentifier(identifier)
        && client.loginKind) {
      try { kind = await client.loginKind(identifier); }
      catch (e) { kind = 'unknown'; }
    }
    if (seq !== loginKindSeq) return; // saisie plus récente
    $('loginCodeLabel').textContent = kind === 'pixel'
      ? 'Mot de passe du compte Pixel' : 'Mot de passe';
  }
  function scheduleLoginKind() {
    clearTimeout(loginKindTimer);
    loginKindTimer = setTimeout(updateLoginKind, 600);
  }
  // Paramètres : mêmes libellés pour changer de pseudo / de mot
  // de passe, et rappel si le mot de passe se change dans le
  // compte Pixel.
  async function updateSettingsPasswordLabels() {
    var me = client.myPseudo();
    if (!me || !client.loginKind) return;
    var kind = 'unknown';
    try { kind = await client.loginKind(me); } catch (e) {}
    if (client.myPseudo() !== me) return;
    var pixel = kind === 'pixel';
    $('changePseudoCodeLabel').textContent = pixel
      ? 'Mot de passe du compte Pixel' : 'Mot de passe actuel';
    $('oldCodeLabel').textContent = pixel
      ? 'Mot de passe du compte Pixel' : 'Mot de passe actuel';
    $('changeCodeHint').textContent = pixel
      ? 'Ce compte est lié à un compte Pixel : le mot de passe '
        + 'se change dans ton compte Pixel, pas ici.'
      : 'Le nouveau mot de passe servira à te reconnecter avec '
        + 'ton pseudo. Tes discussions et tes clés ne changent pas.';
  }

  async function doCreate() {
    var identifier = PM.normalizeIdentifier($('createPseudo').value);
    var code = $('createCode').value;
    var code2 = $('createCode2').value;
    var err = PM.validateIdentifier(identifier) || PM.validatePassword(code);
    if (err) return toast(err);
    if (code !== code2) return toast('Les deux mots de passe ne sont pas identiques.');
    busy(true);
    try {
      await client.register(identifier, code, $('createName').value,
        { showPhone: $('createShowPhone').checked });
      toast('Compte ' + displayId(identifier) + ' créé. Bienvenue !');
      show('new');
      startPolling();
    } catch (e) { toast(e.message); }
    busy(false);
  }

  async function doLogin() {
    var identifier = PM.normalizeIdentifier($('loginPseudo').value);
    var code = $('loginCode').value;
    // Aucun contrôle de format : mot de passe Messages (ancien
    // code numérique accepté), ou mot de passe du compte Pixel
    // si le compte est lié.
    var err = PM.validateIdentifier(identifier)
      || (!code ? 'Entre ton mot de passe.' : null);
    if (err) return toast(err);
    busy(true);
    try {
      var canonical = await client.login(identifier, code)
        || client.myPseudo() || identifier;
      toast('Connecté comme ' + displayId(canonical)
        + '. Tes autres appareils restent connectés.');
      show('list');
      renderList();
      receive(true);
      startPolling();
    } catch (e) { toast(e.message); }
    busy(false);
  }
  async function doLinkPhone() {
    if (!client.hasIdentity()) {
      return toast('Crée d\'abord ton compte, puis reviens ici.');
    }
    var raw = $('phoneInput').value;
    if (!PM.normalizePhone(raw)) {
      return toast('Numéro invalide. Exemple : 06 12 34 56 78 '
        + 'ou +33 6 12 34 56 78.');
    }
    busy(true);
    try {
      var phone = await client.linkPhone(raw, $('phoneShow').checked);
      renderPhoneSettings();
      toast('Numéro ' + PM.formatPhone(phone) + ' lié à ton compte'
        + ($('phoneShow').checked
          ? ' et affiché sur ton profil.'
          : ', sans affichage sur ton profil.')
        + ' Toute personne qui connaît ce numéro peut te trouver '
        + 'et t\'écrire.', 9000);
    } catch (e) { toast(e.message); }
    busy(false);
  }
  async function doUnlinkPhone() {
    if (!client.hasIdentity()) return;
    if (!confirm('Retirer ton numéro de ton compte ?\n\n'
        + 'On ne pourra plus te trouver ni t\'écrire avec ce '
        + 'numéro. Ton pseudo et tes discussions ne changent pas.')) {
      return;
    }
    busy(true);
    try {
      await client.unlinkPhone();
      $('phoneInput').value = '';
      $('phoneShow').checked = false;
      renderPhoneSettings();
      toast('Numéro retiré. On ne peut plus te trouver avec ce numéro.');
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
  // Photo de profil : rognage manuel. L'utilisateur déplace la
  // photo et zoome ; la partie dans le rond devient la photo
  // (96x96, JPEG, qualité baissée jusqu'à 20000 car. base64).
  // Aucun recadrage automatique centré n'est appliqué.
  var avatarCrop = null;
  function avatarCropClamp() {
    if (!avatarCrop) return;
    var c = avatarCrop;
    var minScale = c.stage / Math.min(c.img.width, c.img.height);
    c.scale = Math.max(minScale, Math.min(minScale * 4, c.scale));
    var w = c.img.width * c.scale, h = c.img.height * c.scale;
    var r = c.stage / 2;
    // Le rond doit rester entièrement couvert par la photo.
    c.x = Math.max(c.stage - r - w, Math.min(r, c.x));
    c.y = Math.max(c.stage - r - h, Math.min(r, c.y));
    // Bornes ci-dessus en coordonnées stage : centre du rond au
    // centre du stage, rayon = stage/2 - marge. Recalcul exact :
    var cx = c.stage / 2, cy = c.stage / 2, rad = c.stage / 2 - 24;
    c.x = Math.max(cx + rad - w, Math.min(cx - rad, c.x));
    c.y = Math.max(cy + rad - h, Math.min(cy - rad, c.y));
    var zoom = $('avatarCropZoom');
    if (zoom) zoom.value = String(Math.round(c.scale / minScale * 100));
  }
  function drawAvatarCrop() {
    if (!avatarCrop) return;
    avatarCropClamp();
    var c = avatarCrop;
    var canvas = $('avatarCropCanvas');
    var ctx = canvas.getContext('2d');
    var s = c.stage;
    ctx.clearRect(0, 0, s, s);
    ctx.fillStyle = '#111';
    ctx.fillRect(0, 0, s, s);
    ctx.drawImage(c.img, c.x, c.y,
      c.img.width * c.scale, c.img.height * c.scale);
    var cx = s / 2, cy = s / 2, rad = s / 2 - 24;
    // Assombrir tout ce qui est hors du rond.
    ctx.beginPath();
    ctx.rect(0, 0, s, s);
    ctx.arc(cx, cy, rad, 0, Math.PI * 2, true);
    ctx.fillStyle = 'rgba(0,0,0,.62)';
    ctx.fill('evenodd');
    ctx.beginPath();
    ctx.arc(cx, cy, rad, 0, Math.PI * 2);
    ctx.strokeStyle = '#fff';
    ctx.lineWidth = 4;
    ctx.stroke();
  }
  async function openAvatarCrop(file) {
    var img = await loadImageFile(file);
    if (!img.width || !img.height) throw new Error('image illisible');
    var stage = 640;
    var minScale = stage / Math.min(img.width, img.height);
    avatarCrop = {
      img: img, stage: stage, scale: minScale,
      x: (stage - img.width * minScale) / 2,
      y: (stage - img.height * minScale) / 2,
      pointers: {}, pinchDist: 0, pinchScale: minScale
    };
    $('avatarCropOverlay').classList.remove('hidden');
    drawAvatarCrop();
  }
  function closeAvatarCrop() {
    avatarCrop = null;
    $('avatarCropOverlay').classList.add('hidden');
  }
  function makeAvatarBase64FromCrop() {
    var c = avatarCrop;
    if (!c) throw new Error('aucune photo');
    var rad = c.stage / 2 - 24;
    var sx = (c.stage / 2 - rad - c.x) / c.scale;
    var sy = (c.stage / 2 - rad - c.y) / c.scale;
    var side = (rad * 2) / c.scale;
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
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, size, size);
      ctx.drawImage(c.img, sx, sy, side, side, 0, 0, size, size);
      var dataUrl = canvas.toDataURL('image/jpeg', attempts[i][1]);
      var b64 = dataUrl.substring(dataUrl.indexOf(',') + 1);
      if (b64.length <= PM.AVATAR_MAX_B64) return b64;
    }
    throw new Error('photo trop lourde même en vignette');
  }
  async function saveAvatarB64(b64) {
    busy(true);
    try {
      await client.setAvatar(b64);
      renderMyProfile();
      toast('Photo de profil enregistrée.');
    } catch (e) {
      renderMyProfile();
      if (client.hasPendingAvatar()) {
        schedulePriorityRetry(e.retryAfterMs || 5000);
        toast('Photo gardée en file : elle partira toute seule '
          + 'dès que le serveur répond.', 8000);
      } else {
        toast('Impossible d\'enregistrer cette photo (' + e.message + ').');
      }
    }
    busy(false);
  }
  async function doAvatarChosen(file) {
    if (!file) return;
    if (!client.hasIdentity()) {
      return toast('Crée d\'abord ton pseudo, puis reviens ici.');
    }
    try {
      await openAvatarCrop(file);
    } catch (e) {
      toast('Impossible d\'ouvrir cette photo (' + e.message + ').');
    }
  }
  function initAvatarCrop() {
    var canvas = $('avatarCropCanvas');
    if (!canvas || canvas.dataset.ready) return;
    canvas.dataset.ready = '1';
    function pos(ev) {
      var rect = canvas.getBoundingClientRect();
      return {
        x: (ev.clientX - rect.left) * avatarCrop.stage / rect.width,
        y: (ev.clientY - rect.top) * avatarCrop.stage / rect.height
      };
    }
    canvas.addEventListener('pointerdown', function (ev) {
      if (!avatarCrop) return;
      canvas.setPointerCapture(ev.pointerId);
      avatarCrop.pointers[ev.pointerId] = pos(ev);
      var pts = Object.keys(avatarCrop.pointers);
      if (pts.length === 2) {
        var a = avatarCrop.pointers[pts[0]];
        var b = avatarCrop.pointers[pts[1]];
        avatarCrop.pinchDist = Math.hypot(a.x - b.x, a.y - b.y);
        avatarCrop.pinchScale = avatarCrop.scale;
      }
    });
    canvas.addEventListener('pointermove', function (ev) {
      if (!avatarCrop || !avatarCrop.pointers[ev.pointerId]) return;
      var before = avatarCrop.pointers[ev.pointerId];
      var now = pos(ev);
      var pts = Object.keys(avatarCrop.pointers);
      if (pts.length === 1) {
        avatarCrop.x += now.x - before.x;
        avatarCrop.y += now.y - before.y;
      }
      avatarCrop.pointers[ev.pointerId] = now;
      if (pts.length === 2 && avatarCrop.pinchDist > 0) {
        var a = avatarCrop.pointers[pts[0]];
        var b = avatarCrop.pointers[pts[1]];
        var dist = Math.hypot(a.x - b.x, a.y - b.y);
        var cx = avatarCrop.stage / 2, cy = avatarCrop.stage / 2;
        var old = avatarCrop.scale;
        var minScale = avatarCrop.stage
          / Math.min(avatarCrop.img.width, avatarCrop.img.height);
        var next = Math.max(minScale, Math.min(minScale * 4,
          avatarCrop.pinchScale * dist / avatarCrop.pinchDist));
        avatarCrop.x = cx - (cx - avatarCrop.x) * next / old;
        avatarCrop.y = cy - (cy - avatarCrop.y) * next / old;
        avatarCrop.scale = next;
      }
      drawAvatarCrop();
    });
    function up(ev) {
      if (avatarCrop) delete avatarCrop.pointers[ev.pointerId];
    }
    canvas.addEventListener('pointerup', up);
    canvas.addEventListener('pointercancel', up);
    canvas.addEventListener('wheel', function (ev) {
      if (!avatarCrop) return;
      ev.preventDefault();
      var minScale = avatarCrop.stage
        / Math.min(avatarCrop.img.width, avatarCrop.img.height);
      var cx = avatarCrop.stage / 2, cy = avatarCrop.stage / 2;
      var old = avatarCrop.scale;
      var next = Math.max(minScale, Math.min(minScale * 4,
        old * (ev.deltaY < 0 ? 1.08 : 0.92)));
      avatarCrop.x = cx - (cx - avatarCrop.x) * next / old;
      avatarCrop.y = cy - (cy - avatarCrop.y) * next / old;
      avatarCrop.scale = next;
      drawAvatarCrop();
    }, { passive: false });
    $('avatarCropZoom').addEventListener('input', function () {
      if (!avatarCrop) return;
      var minScale = avatarCrop.stage
        / Math.min(avatarCrop.img.width, avatarCrop.img.height);
      var cx = avatarCrop.stage / 2, cy = avatarCrop.stage / 2;
      var old = avatarCrop.scale;
      var next = minScale * Number(this.value) / 100;
      avatarCrop.x = cx - (cx - avatarCrop.x) * next / old;
      avatarCrop.y = cy - (cy - avatarCrop.y) * next / old;
      avatarCrop.scale = next;
      drawAvatarCrop();
    });
    $('avatarCropCancel').addEventListener('click', closeAvatarCrop);
    $('avatarCropConfirm').addEventListener('click', function () {
      var b64;
      try { b64 = makeAvatarBase64FromCrop(); }
      catch (e) { return toast(e.message); }
      closeAvatarCrop();
      saveAvatarB64(b64);
    });
  }
  async function doRemoveAvatar() {
    busy(true);
    try {
      await client.removeAvatar();
      renderMyProfile();
      toast('Photo de profil supprimée.');
    } catch (e) {
      renderMyProfile();
      if (client.hasPendingAvatar()) {
        schedulePriorityRetry(e.retryAfterMs || 5000);
        toast('Suppression gardée en file, réessai automatique.', 8000);
      } else toast(e.message);
    }
    busy(false);
  }

  // ---------- Paramètres : pseudo, code, déconnexion ----------
  async function doChangePseudo() {
    if (!client.hasIdentity()) {
      return toast('Crée d\'abord ton pseudo, puis reviens ici.');
    }
    var pseudo = PM.normalizePseudo($('newPseudo').value);
    var code = $('changePseudoCode').value;
    var err = PM.validatePseudo(pseudo)
      || (!code ? 'Entre ton mot de passe actuel.' : null);
    if (err) return toast(err);
    if (pseudo === client.myPseudo()) {
      return toast('C\'est déjà ton pseudo actuel.');
    }
    if (!confirm('Changer ton pseudo @' + client.myPseudo()
        + ' en @' + pseudo + ' ?\n\n'
        + 'Ton historique, tes clés, ton nom et ta photo ne changent pas. '
        + 'L\'ancien pseudo ne pourra plus être réutilisé. '
        + 'Les contacts qui ont l\'appli à jour et écrivent à l\'ancien '
        + 'arriveront sur le nouveau, mais préviens quand même tes contacts.')) {
      return;
    }
    busy(true);
    try {
      var oldPseudo = client.myPseudo();
      await client.changePseudo(pseudo, code);
      $('newPseudo').value = '';
      $('changePseudoCode').value = '';
      renderMyProfile();
      $('myPseudoInfo').textContent = 'Ton compte : '
        + displayId(client.myPseudo());
      toast('Pseudo changé : @' + oldPseudo + ' → @' + pseudo
        + '. Préviens tes contacts de ton nouveau pseudo.', 9000);
    } catch (e) { toast(e.message); }
    busy(false);
  }
  async function doChangeCode() {
    if (!client.hasIdentity()) {
      return toast('Crée d\'abord ton pseudo, puis reviens ici.');
    }
    var oldCode = $('oldCode').value;
    var newCode = $('newCode').value;
    var err = (!oldCode ? 'Entre ton mot de passe actuel.' : null)
      || PM.validatePassword(newCode);
    if (err) return toast(err);
    if (newCode !== $('newCode2').value) {
      return toast('Les deux nouveaux mots de passe ne sont pas identiques.');
    }
    busy(true);
    try {
      await client.changeCode(oldCode, newCode);
      $('oldCode').value = '';
      $('newCode').value = '';
      $('newCode2').value = '';
      toast('Mot de passe changé. Utilise le nouveau pour te reconnecter.');
    } catch (e) { toast(e.message); }
    busy(false);
  }
  function doLogout() {
    if (!client.hasIdentity()) return;
    if (!confirm('Se déconnecter de '
        + displayId(client.myPseudo()) + ' sur cet iPhone ?\n\n'
        + 'Seul cet iPhone sera retiré de ton compte : tes autres '
        + 'appareils resteront connectés. L\'historique reste sur '
        + 'cet iPhone. Tu pourras te reconnecter ici avec ton '
        + 'pseudo ou ton numéro et ton mot de passe ; cet iPhone '
        + 'sera alors réajouté.')) {
      return;
    }
    if (call) hangupCall();
    hideCallNotice();
    stopPolling();
    stopAllVoices(true);
    if (recorder) finishRecording(true);
    openPseudo = null;
    client.logout();
    ['newPseudo', 'changePseudoCode', 'oldCode', 'newCode', 'newCode2',
      'profileName', 'loginCode', 'createCode', 'createCode2',
      'phoneInput']
      .forEach(function (id) { $(id).value = ''; });
    $('loginPseudo').value = '';
    $('createBox').classList.remove('hidden');
    $('loginBox').classList.add('hidden');
    lastBadgeTotal = 0;
    document.title = 'Pixel Messages';
    try {
      if (navigator.clearAppBadge) {
        var r = navigator.clearAppBadge();
        if (r && r.catch) r.catch(function () {});
      }
    } catch (e) {}
    show('onboarding');
    toast('Déconnecté sur cet iPhone. Tes autres appareils restent '
      + 'connectés. Reconnecte-toi ici avec ton pseudo ou ton '
      + 'numéro et ton mot de passe quand tu veux.');
  }

  async function doStartChat() {
    var identifier = PM.normalizeIdentifier($('contactPseudo').value);
    var err = PM.validateIdentifier(identifier);
    if (err) return toast(err);
    if (identifier === client.myPseudo()
        || (client.myPhone && identifier === client.myPhone())) {
      return toast('C\'est ton propre compte. Rentre celui de l\'autre personne.');
    }
    if (client.isBlocked && client.isBlocked(identifier)) {
      return toast('Tu as bloqué ' + displayId(identifier)
        + '. Débloque cette personne dans Amis pour lui écrire.');
    }
    busy(true);
    try {
      var pub = await client.lookupPublicKey(identifier, false);
      if (pub == null) {
        toast(displayId(identifier) + ' n\'existe pas encore. Demande-lui d\'ouvrir Pixel Messages et de créer son compte.');
        busy(false);
        return;
      }
      var resolved = (await client.canonicalPseudo(identifier))
        || client.localAlias(identifier) || identifier;
      var hasThread = client.loadConvs().some(function (c) {
        return c.pseudo === identifier;
      }) || client.loadThread(identifier).length > 0;
      var target = hasThread ? identifier : resolved;
      if (resolved !== identifier) {
        toast(displayId(identifier) + ' correspond à '
          + displayId(resolved) + '.');
      }
      if (target === client.myPseudo()) {
        busy(false);
        return toast('C\'est ton propre compte. Rentre celui de l\'autre personne.');
      }
      client.touchConv(target, null, 0, 0, false);
      busy(false);
      openChat(target);
    } catch (e) {
      busy(false);
      if (e.keyChanged && confirm(e.message + '\n\nAccepter la nouvelle clé ?')) {
        try {
          await client.lookupPublicKey(identifier, true);
          var target2 = client.loadThread(identifier).length > 0
            ? identifier
            : ((await client.canonicalPseudo(identifier))
              || client.localAlias(identifier));
          client.touchConv(target2, null, 0, 0, false);
          openChat(target2);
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
    forceChatBottom = true;
    client.addLocalMessage(openPseudo, id, text, date, true, true);
    client.touchConv(openPseudo, text, date, 0, true);
$('composerText').value = '';
    autoGrow();
    renderChat();
    // Champ prêt pour le message suivant, clavier ouvert.
    $('composerText').focus();
    try {
      await client.sendMessage(openPseudo, id, text, date);
client.markSent(openPseudo, id);
      renderChat();
      $('composerText').focus();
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
      if (e.rateLimited) schedulePriorityRetry(e.retryAfterMs);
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
    forceChatBottom = true;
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
        if (e.rateLimited) schedulePriorityRetry(e.retryAfterMs);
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
  async function compressPhoto(file, maxSideOpt, targetBytesOpt) {
    var img = await loadImageFile(file);
    var w0 = img.width, h0 = img.height;
    if (!w0 || !h0) throw new Error('image illisible');
    var maxSide = maxSideOpt || 1024;
    var targetBytes = targetBytesOpt || 200 * 1024;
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
        if (bytes.length <= targetBytes) return bytes;
      }
      maxSide = Math.round(maxSide * 0.75);
    }
    var hardMax = targetBytesOpt ? targetBytes : PM.MEDIA_MAX_BYTES;
    if (best && best.length <= hardMax) return best;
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
  // récent : MP4/AAC). 60 s max, envoi en AAC universel
  // (transcodage si le navigateur enregistre en WebM/Opus).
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
  // ---------- Vocal universel AAC (emission) ----------
  // Meme format partout : AAC-LC, lu par Android 4.4.4 et 17
  // (MediaPlayer), Safari iPhone et Chrome/Electron. Deja
  // MP4/AAC (Safari) ou AAC-ADTS : inchange. Sinon (WebM/Opus
  // Chrome/Electron, Ogg/Opus...) : decodeAudioData -> mono
  // 22050 Hz -> WebCodecs AudioEncoder 'mp4a.40.2' ~32 kbps ->
  // trames ADTS (.aac). Repli si WebCodecs/AAC indisponible :
  // WAV PCM 8 bits mono si il tient dans 240 Ko. Dernier repli
  // (ou tout echec) : l'original, jamais de vocal perdu ni
  // d'envoi bloque.
  var VOICE_AAC_RATE = 22050;
  var VOICE_AAC_BITRATE = 32000;
  async function decodeVoiceMono(bytes, targetRate) {
    var AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) throw new Error('AudioContext absent');
    var ctx = new AC();
    var audioBuf;
    try {
      // Copie : decodeAudioData detache le buffer passe.
      audioBuf = await ctx.decodeAudioData(
        bytes.buffer.slice(bytes.byteOffset,
          bytes.byteOffset + bytes.byteLength));
    } finally {
      if (ctx.close) ctx.close().catch(function () {});
    }
    var duration = audioBuf.duration;
    if (!(duration > 0)) throw new Error('vocal decode vide');
    // Mono + reechantillonnage : OfflineAudioContext (mixage
    // navigateur), repli interpolation lineaire (crypto.js).
    if (typeof OfflineAudioContext !== 'undefined') {
      try {
        var frames = Math.max(1, Math.ceil(duration * targetRate));
        var offline = new OfflineAudioContext(1, frames, targetRate);
        var src = offline.createBufferSource();
        src.buffer = audioBuf;
        src.connect(offline.destination);
        src.start();
        var rendered = await offline.startRendering();
        return { samples: rendered.getChannelData(0),
          sampleRate: targetRate, duration: duration };
      } catch (e) { /* repli manuel ci-dessous */ }
    }
    var mono = new Float32Array(audioBuf.length);
    for (var c = 0; c < audioBuf.numberOfChannels; c++) {
      var ch = audioBuf.getChannelData(c);
      for (var i = 0; i < ch.length; i++) mono[i] += ch[i];
    }
    var n = Math.max(1, audioBuf.numberOfChannels);
    for (var j = 0; j < mono.length; j++) mono[j] /= n;
    return { samples: PM.resampleMono(mono, audioBuf.sampleRate,
        targetRate),
      sampleRate: targetRate, duration: duration };
  }
  async function encodeVoiceAacAdts(samples, sampleRate) {
    if (typeof AudioEncoder === 'undefined'
        || typeof AudioData === 'undefined') {
      throw new Error('WebCodecs absent');
    }
    var config = { codec: 'mp4a.40.2', sampleRate: sampleRate,
      numberOfChannels: 1, bitrate: VOICE_AAC_BITRATE };
    if (AudioEncoder.isConfigSupported) {
      var support = await AudioEncoder.isConfigSupported(config);
      if (!support || !support.supported) {
        throw new Error('AAC WebCodecs non supporte');
      }
      if (support.config) config = support.config;
    }
    var parts = [];
    var total = 0;
    var encodeError = null;
    var encoder = new AudioEncoder({
      output: function (chunk) {
        try {
          var frame = new Uint8Array(chunk.byteLength);
          chunk.copyTo(frame);
          var adts = PM.adtsFrame(frame, sampleRate, 1);
          parts.push(adts);
          total += adts.length;
        } catch (e) { encodeError = encodeError || e; }
      },
      error: function (e) { encodeError = encodeError || e; }
    });
    try {
      encoder.configure(config);
      // Trames AAC-LC = 1024 echantillons ; dernier bloc complete
      // par des zeros. Format 'f32-planar' mono.
      var FRAME = 1024;
      for (var off = 0; off < samples.length; off += FRAME) {
        var block = new Float32Array(FRAME);
        block.set(samples.subarray(off,
          Math.min(samples.length, off + FRAME)));
        var data = new AudioData({
          format: 'f32-planar', sampleRate: sampleRate,
          numberOfFrames: FRAME, numberOfChannels: 1,
          timestamp: Math.round(off / sampleRate * 1000000),
          data: block
        });
        encoder.encode(data);
        data.close();
        if (encodeError) throw encodeError;
      }
      await encoder.flush();
    } finally {
      try { encoder.close(); } catch (e) {}
    }
    if (encodeError) throw encodeError;
    if (!parts.length || total < 100) {
      throw new Error('encodage AAC vide');
    }
    var out = new Uint8Array(total);
    var pos = 0;
    parts.forEach(function (p) { out.set(p, pos); pos += p.length; });
    return out;
  }
  async function transcodeVoiceUniversal(bytes) {
    if (!PM.needsVoiceTranscode(bytes)) return bytes;
    try {
      var decoded = await decodeVoiceMono(bytes, VOICE_AAC_RATE);
      try {
        var aac = await encodeVoiceAacAdts(decoded.samples,
          VOICE_AAC_RATE);
        if (aac.length <= PM.MEDIA_MAX_BYTES) return aac;
        throw new Error('AAC transcode trop gros');
      } catch (aacError) {
        // Repli WAV 8 bits mono, frequence adaptee a 240 Ko.
        var wavRate = PM.wav8SampleRateFor(decoded.duration,
          PM.MEDIA_MAX_BYTES);
        if (wavRate) {
          var wavSamples = wavRate === VOICE_AAC_RATE
            ? decoded.samples
            : PM.resampleMono(decoded.samples, VOICE_AAC_RATE,
              wavRate);
          var wav = PM.encodeWav8(wavSamples, wavRate);
          if (wav.length <= PM.MEDIA_MAX_BYTES) return wav;
        }
        throw aacError;
      }
    } catch (e) {
      // Jamais bloquer l'envoi : original (les Android a jour
      // savent transcoder a la reception les anciens formats).
      if (window.console && console.warn) {
        console.warn('Transcodage vocal AAC impossible, envoi '
          + 'au format original (' + PM.sniffVoiceFormat(bytes)
          + ') :', e && e.message);
      }
      return bytes;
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
      var bytes = new Uint8Array(await blob.arrayBuffer());
      // Format universel : AAC partout. Safari enregistre deja
      // en MP4/AAC (garde tel quel) ; Chrome/Electron en
      // WebM/Opus, illisible sur Android : transcodage AAC-ADTS
      // (repli WAV 8 bits, puis original) avant envoi. La borne
      // 240 Ko s'applique au fichier finalement envoye.
      bytes = await transcodeVoiceUniversal(bytes);
      if (bytes.length > PM.MEDIA_MAX_BYTES) {
        return toast('Vocal trop long (240 Ko max, environ 60 secondes).');
      }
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
    updateLoginKind();
  });
  $('loginPseudo').addEventListener('input', scheduleLoginKind);
  $('loginPseudo').addEventListener('blur', updateLoginKind);
  $('showCreateBtn').addEventListener('click', function () {
    $('loginBox').classList.add('hidden');
    $('createBox').classList.remove('hidden');
  });
  $('newBtn').addEventListener('click', function () {
    $('contactPseudo').value = '';
    show('new');
  });
  $('friendsTabBtn').addEventListener('click', function () {
    show('friends');
    renderFriends();
    lastFriendsFetchAt = 0;
    fetchFriendsThrottled();
  });
  $('discussionsTabBtn').addEventListener('click', function () {
    show('list');
    renderList();
  });
  $('menuMessageRequestsBtn').addEventListener('click', function () {
    messageRequestsOpen = !messageRequestsOpen;
    renderFriends();
    if (messageRequestsOpen) {
      $('messageRequestsCard').scrollIntoView({ behavior: 'smooth' });
    }
  });
  $('menuFriendRequestsBtn').addEventListener('click', function () {
    $('friendRequestsCard').scrollIntoView({ behavior: 'smooth' });
  });
  $('menuFriendsBtn').addEventListener('click', function () {
    $('friendListCard').scrollIntoView({ behavior: 'smooth' });
  });
  $('storyInput').addEventListener('change', function () {
    var file = this.files && this.files[0];
    this.value = '';
    doStoryChosen(file);
  });
  $('storyClose').addEventListener('click', closeStoryViewer);
  // Glisser de haut en bas sur la story = fermer.
  var storyTouchStart = null;
  var storySwipeClosedAt = 0;
  $('storyOverlay').addEventListener('touchstart', function (e) {
    if (!$('storyViewersOverlay').classList.contains('hidden')) {
      storyTouchStart = null; return;
    }
    var t = e.changedTouches[0];
    storyTouchStart = { x: t.clientX, y: t.clientY };
  }, { passive: true });
  $('storyOverlay').addEventListener('touchmove', function (e) {
    if (!storyTouchStart) return;
    var t = e.changedTouches[0];
    var dy = t.clientY - storyTouchStart.y;
    var dx = t.clientX - storyTouchStart.x;
    if (dy > 80 && dy > Math.abs(dx) * 1.5) {
      storyTouchStart = null;
      storySwipeClosedAt = Date.now();
      closeStoryViewer();
    }
  }, { passive: true });
  $('storyOverlay').addEventListener('touchend', function () {
    storyTouchStart = null;
  }, { passive: true });
  $('storyViewers').addEventListener('click', function () {
    var views = (storyViewer && storyViewer.views) || [];
    $('storyViewersTitle').textContent = views.length
      + (views.length > 1 ? ' spectateurs' : ' spectateur');
    $('storyViewersList').innerHTML = views.length
      ? views.map(function (v) {
          var label = contactName(v.viewer) || displayId(v.viewer);
          return '<button type="button" class="story-viewer-row"'
            + ' data-viewer="' + esc(v.viewer) + '"'
            + ' aria-label="Ouvrir la discussion avec '
            + esc(label) + '">'
            + avatarHtml(v.viewer, 'story-viewer-avatar')
            + '<span class="story-viewer-texts">'
            + '<span class="story-viewer-name">' + esc(label)
            + '</span>'
            + '<span class="story-viewer-sub">'
            + esc(displayId(v.viewer)) + ' · '
            + esc(fmtDate(v.date)) + ' ' + esc(fmtTime(v.date))
            + '</span></span></button>';
        }).join('')
      : '<div class="story-viewer-row">Personne n\'a encore vu '
        + 'cette story.</div>';
    Array.prototype.forEach.call(
      $('storyViewersList').querySelectorAll('[data-viewer]'),
      function (row) {
        row.addEventListener('click', function () {
          var pseudo = row.getAttribute('data-viewer');
          // Fermer la story d'abord : le retour depuis la
          // conversation va a l'accueil, pas a la story.
          closeStoryViewer();
          openChat(pseudo);
        });
      });
    $('storyViewersOverlay').classList.remove('hidden');
  });
  $('storyViewersClose').addEventListener('click', function () {
    $('storyViewersOverlay').classList.add('hidden');
  });
  $('storyPrev').addEventListener('click', function () {
    if (Date.now() - storySwipeClosedAt < 500) return;
    if (storyViewer && storyViewer.index > 0) {
      storyViewer.index--;
      showStoryItem();
    }
  });
  $('storyNext').addEventListener('click', function () {
    if (Date.now() - storySwipeClosedAt < 500) return;
    if (storyViewer
        && storyViewer.index < storyViewer.group.items.length - 1) {
      storyViewer.index++;
      showStoryItem();
    }
  });
  $('storyDelete').addEventListener('click', async function () {
    if (!storyViewer || !storyViewer.group.mine) return;
    if (!window.confirm('Supprimer cette story ?')) return;
    var item = storyViewer.group.items[storyViewer.index];
    busy(true);
    try {
      await client.deleteStory(item);
      toast('Story supprimée.');
      closeStoryViewer();
      await refreshStories(true);
    } catch (e) { toast(e.message); }
    busy(false);
  });
  $('friendSearchBtn').addEventListener('click', doFriendSearch);
  $('friendSearch').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); doFriendSearch(); }
  });
  $('startChatBtn').addEventListener('click', doStartChat);
// Ne pas voler le focus au champ : le clavier reste ouvert.
  $('sendBtn').addEventListener('pointerdown', function (e) {
    e.preventDefault();
  });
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
  $('photoOverlay').addEventListener('click', function (e) {
    if (e.target && e.target.id === 'photoOverlayDownload') return;
    $('photoOverlay').classList.add('hidden');
    $('photoOverlayImg').removeAttribute('src');
  });
  $('photoOverlayDownload').addEventListener('click', function () {
    downloadPhoto($('photoOverlayImg').src, photoOverlayDate);
  });
  // Boutons Telecharger des bulles : delegation, marche pour
  // toute bulle photo (discussion, demande, groupe) sans
  // rebranchement a chaque rendu.
  document.addEventListener('click', function (e) {
    var btn = e.target && e.target.closest
      ? e.target.closest('.photo-download') : null;
    if (!btn) return;
    var bubble = btn.parentNode;
    var img = bubble ? bubble.querySelector('img') : null;
    downloadPhoto(img ? img.src : '',
      btn.getAttribute('data-date'));
  });
  $('composerText').addEventListener('input', autoGrow);
  $('composerText').addEventListener('keydown', function (e) {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); doSend(); }
  });
  $('backBtn').addEventListener('click', function () {
    if (recorder) finishRecording(true);
    stopAllVoices(false);
    $('emojiPanel').classList.add('hidden');
    openPseudo = null;
    if (!client.hasIdentity()) {
      show('onboarding');
      return;
    }
    show('list');
    renderList();
    updateBadge();
    receive(false);
  });

  var contactSheetPseudo = null;
  var contactNamePressTimer = null;
  function renderContactSheet() {
    if (!contactSheetPseudo) return;
    var pseudo = contactSheetPseudo;
    var profile = client.contactProfile(pseudo);
    var custom = client.customNameFor(pseudo);
    fillAvatarEl($('contactAvatar'), contactName(pseudo), pseudo,
      profile.avatar);
    $('contactName').textContent = contactName(pseudo)
      || displayId(pseudo);
    $('contactSheetPseudo').textContent = displayId(pseudo);
    var showOriginal = custom && profile.name
      && custom !== profile.name;
    $('contactOriginal').textContent = showOriginal
      ? 'Nom de profil : ' + profile.name : '';
    $('contactOriginal').classList.toggle('hidden', !showOriginal);
    var phone = client.shownPhoneFor(pseudo)
      || (PM.isPhoneId(pseudo) ? pseudo : '');
    $('contactPhone').textContent = phone
      ? 'Numéro : ' + PM.formatPhone(phone) : '';
    $('contactPhone').classList.toggle('hidden', !phone);
    var state = client.friendStateFor(pseudo);
    var blocked = client.isBlocked && client.isBlocked(pseudo);
    var friendBtn = $('contactFriendBtn');
    friendBtn.textContent = blocked ? 'Bloqué'
      : state === 'friend' ? 'Amis'
      : state === 'outgoing' ? 'Ajouté'
      : state === 'incoming' ? 'Accepter' : 'Ajouter';
    friendBtn.classList.toggle('secondary',
      blocked || state === 'friend' || state === 'outgoing');
    friendBtn.setAttribute('aria-label',
      'État ami : ' + friendBtn.textContent);
  }
  function openContactSheet() {
    if (!openPseudo) return;
    contactSheetPseudo = openPseudo;
    $('customNameBox').classList.add('hidden');
    renderContactSheet();
    $('contactOverlay').classList.remove('hidden');
    client.refreshContactProfile(contactSheetPseudo, false)
      .then(function () {
        renderContactSheet();
        renderChatHeader();
      }).catch(function () {});
  }
  function closeContactSheet() {
    $('contactOverlay').classList.add('hidden');
    contactSheetPseudo = null;
    if (currentView === 'chat') $('composerText').focus();
  }
  function showCustomNameEditor() {
    if (!contactSheetPseudo) return;
    $('customNameInput').value =
      client.customNameFor(contactSheetPseudo);
    $('customNameBox').classList.remove('hidden');
    $('customNameInput').focus();
  }

  // ---------- Compte administrateur (3.17) ----------
  var adminVerifiedUntil = 0;
  function adminSessionOk() {
    return client.isAdminAccount && client.isAdminAccount()
      && Date.now() < adminVerifiedUntil;
  }
  function renderAdminCard() {
    var card = $('adminCard');
    if (!card) return;
    var showAdmin = !!(client.isAdminAccount && client.isAdminAccount());
    card.classList.toggle('hidden', !showAdmin);
    if (!showAdmin) { adminVerifiedUntil = 0; return; }
    $('adminVerifyBox').classList.toggle('hidden', adminSessionOk());
    $('adminPanel').classList.toggle('hidden', !adminSessionOk());
  }
  async function refreshAdminUsers() {
    if (!adminSessionOk()) { renderAdminCard(); return; }
    busy(true);
    try {
      var users = await client.adminListUsers();
      $('adminStatus').textContent = users.length + ' utilisateur(s) sur le serveur.' + (users.serverListOk === false ? ' Liste incomplète, touche Actualiser.' : '');
      $('adminUsers').innerHTML = users.map(function (u) {
        var label = '@' + u.pseudo
          + (u.name ? ' · ' + u.name : '')
          + (u.test ? ' · test' : '')
          + (u.moved ? ' · ancien @' : '')
          + (u.adminCreated ? ' · créé par l\'admin' : '');
        return '<div class="friend-row"><div class="conv-main">'
          + '<div class="conv-name">' + esc(label) + '</div></div>'
          + '<div class="friend-actions">'
          + '<button class="friend-btn secondary" type="button" '
          + 'data-admin-delete="' + esc(u.pseudo) + '">Supprimer</button>'
          + '</div></div>';
      }).join('');
      Array.prototype.forEach.call(
        $('adminUsers').querySelectorAll('[data-admin-delete]'),
        function (btn) {
          btn.addEventListener('click', async function () {
            var pseudo = btn.getAttribute('data-admin-delete');
            if (!adminSessionOk()) { renderAdminCard(); return; }
            if (!window.confirm('Supprimer @' + pseudo
                + ' du serveur ?\n\nSon compte, sa boîte, ses '
                + 'demandes d\'ami et ses stories seront supprimés. '
                + 'La personne ne pourra plus se connecter avec ce @. '
                + 'C\'est définitif.')) return;
            busy(true);
            try {
              await client.adminDeleteUser(pseudo);
              toast('@' + pseudo + ' supprimé du serveur.');
              await refreshAdminUsers();
              renderFriends();
            } catch (e) { toast(e.message); }
            busy(false);
          });
        });
    } catch (e) { toast(e.message); }
    busy(false);
  }
  function bindAdminUi() {
    if (!$('adminCard')) return;
    $('adminVerifyBtn').addEventListener('click', async function () {
      busy(true);
      try {
        await client.adminVerify($('adminPseudo').value,
          $('adminCode').value);
        $('adminCode').value = '';
        adminVerifiedUntil = Date.now() + 10 * 60 * 1000;
        renderAdminCard();
        await refreshAdminUsers();
      } catch (e) { toast(e.message); }
      busy(false);
    });
    $('adminCreateBtn').addEventListener('click', async function () {
      if (!adminSessionOk()) { renderAdminCard(); return; }
      var pseudo = PM.normalizeIdentifier($('adminNewPseudo').value);
      var code = $('adminNewCode').value;
      var err = PM.validateIdentifier(pseudo) || PM.validatePassword(code);
      if (!err && code !== $('adminNewCode2').value) {
        err = 'Les deux mots de passe ne sont pas identiques.';
      }
      if (err) return toast(err);
      busy(true);
      try {
        await client.adminCreateUser(pseudo, code,
          $('adminNewName').value);
        $('adminNewPseudo').value = '';
        $('adminNewName').value = '';
        $('adminNewCode').value = '';
        $('adminNewCode2').value = '';
        toast('@' + pseudo + ' créé. Donne-lui son @ et son mot de passe en privé.', 9000);
        await refreshAdminUsers();
      } catch (e) { toast(e.message); }
      busy(false);
    });
    $('adminRefreshBtn').addEventListener('click', refreshAdminUsers);
    $('adminLockBtn').addEventListener('click', function () {
      adminVerifiedUntil = 0;
      $('adminUsers').innerHTML = '';
      renderAdminCard();
    });
  }

  function openSettings() {
    $('myPseudoInfo').textContent = client.myPseudo()
      ? 'Ton compte : ' + displayId(client.myPseudo()) : '';
    var d = client.quotaDiagnostic();
    $('quotaDiagnostic').textContent = 'Diagnostic quota : '
      + d.requestsLastMinute + ' requête(s) sur la dernière minute · '
      + 'dernière limite 429 : '
      + (d.last429At ? new Date(d.last429At).toLocaleTimeString('fr-FR') : 'aucune')
      + ' · pause non essentielle : '
      + (d.cooldownMs > 0 ? Math.ceil(d.cooldownMs / 1000) + ' s restantes'
        : d.priorityActive ? 'envoi prioritaire en cours' : 'non')
      + ' · messages en file : ' + d.pendingMessages
      + ' · photo en file : ' + (d.pendingAvatar ? 'oui' : 'non')
      + '. Quota serveur partagé : 10 000 requêtes/jour.';
    renderMyProfile();
    renderAdminCard();
    updateSettingsPasswordLabels();
    updateNotifUi();
    show('info');
  }
  $('infoBtn').addEventListener('click', openContactSheet);
  $('chatIdentity').addEventListener('click', openContactSheet);
  $('contactClose').addEventListener('click', closeContactSheet);
  $('contactFriendBtn').addEventListener('click', async function () {
    if (!contactSheetPseudo) return;
    var pseudo = contactSheetPseudo;
    var state = client.friendStateFor(pseudo);
    if (state === 'friend') { toast('Vous êtes déjà amis.'); return; }
    if (client.isBlocked && client.isBlocked(pseudo)) {
      toast('Cette personne est bloquée.'); return;
    }
    busy(true);
    try {
      if (state === 'incoming') {
        await client.respondFriendRequest(pseudo, true);
        toast(displayId(pseudo) + ' est maintenant ton ami.');
      } else if (state === 'outgoing') {
        await client.cancelFriendRequest(pseudo);
        toast('Demande à ' + displayId(pseudo) + ' annulée.');
      } else {
        await client.sendFriendRequest(pseudo);
        toast('Demande envoyée à ' + displayId(pseudo) + '.');
      }
      renderContactSheet();
      renderFriends();
    } catch (e) { toast(e.message); }
    busy(false);
  });
  $('contactOverlay').addEventListener('click', function (e) {
    if (e.target === $('contactOverlay')) closeContactSheet();
  });
  $('contactName').addEventListener('pointerdown', function (e) {
    e.preventDefault();
    clearTimeout(contactNamePressTimer);
    contactNamePressTimer = setTimeout(showCustomNameEditor, 1000);
  });
  ['pointerup', 'pointercancel', 'pointerleave'].forEach(function (ev) {
    $('contactName').addEventListener(ev, function () {
      clearTimeout(contactNamePressTimer);
    });
  });
  $('contactName').addEventListener('contextmenu', function (e) {
    e.preventDefault();
  });
  $('customNameCancel').addEventListener('click', function () {
    $('customNameBox').classList.add('hidden');
  });
  $('customNameSave').addEventListener('click', function () {
    if (!contactSheetPseudo) return;
    client.setCustomName(contactSheetPseudo,
      $('customNameInput').value);
    $('customNameBox').classList.add('hidden');
    renderContactSheet();
    renderChatHeader();
    renderList();
    toast('Nom personnalisé enregistré juste pour toi.');
  });
  $('callBtn').addEventListener('click', function () {
    startCall(openPseudo, false);
  });
  $('videoCallBtn').addEventListener('click', function () {
    startCall(openPseudo, true);
  });
  $('callCameraBtn').addEventListener('click',
    toggleCallCamera);
  $('callSwitchBtn').addEventListener('click',
    switchCallCamera);
  $('callNoticeAudioBtn').addEventListener('click',
    function () {
      var peer = callNoticePeer;
      hideCallNotice();
      if (peer) startCall(peer, false);
    });
  $('callAcceptBtn').addEventListener('click', acceptCall);
  $('callDeclineBtn').addEventListener('click', declineCall);
  $('callHangupBtn').addEventListener('click', hangupCall);
  $('callMuteBtn').addEventListener('click', toggleCallMute);
  $('callNoticeCloseBtn').addEventListener('click',
    hideCallNotice);
  $('callNoticeOverlay').addEventListener('click', function (e) {
    if (e.target === $('callNoticeOverlay')) hideCallNotice();
  });
  $('callNoticeVoiceBtn').addEventListener('click', function () {
    var peer = callNoticePeer;
    hideCallNotice();
    if (!peer) return;
    if (currentView !== 'chat' || openPseudo !== peer) {
      openChat(peer);
    }
    startRecording('tap');
  });
  $('settingsBtn').addEventListener('click', openSettings);
  bindAdminUi();
  $('linkPhoneBtn').addEventListener('click', doLinkPhone);
  $('sharePhoneBtn').addEventListener('click', async function () {
    var me = client.myPseudo() || '';
    var phone = PM.isPhoneId(me) ? me : client.myPhone();
    if (!phone) return;
    var text = 'Écris-moi sur Pixel Messages avec mon numéro : '
      + PM.formatPhone(phone);
    try {
      if (navigator.share) await navigator.share({ text: text });
      else if (navigator.clipboard) {
        await navigator.clipboard.writeText(text);
        toast('Numéro copié, tu peux le coller où tu veux.');
      } else toast(text, 8000);
    } catch (e) { if (!e || e.name !== 'AbortError') toast(text, 8000); }
  });
  $('copyPhoneBtn').addEventListener('click', async function () {
    var me = client.myPseudo() || '';
    var phone = PM.isPhoneId(me) ? me : client.myPhone();
    if (!phone) return;
    try {
      await navigator.clipboard.writeText(PM.formatPhone(phone));
      toast('Numéro copié : ' + PM.formatPhone(phone));
    } catch (e) { toast(PM.formatPhone(phone), 8000); }
  });
  $('unlinkPhoneBtn').addEventListener('click', doUnlinkPhone);
  $('changePseudoBtn').addEventListener('click', doChangePseudo);
  $('changeCodeBtn').addEventListener('click', doChangeCode);
  $('logoutBtn').addEventListener('click', doLogout);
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
  initAvatarCrop();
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
    if (call && (call.state === 'active'
        || call.state === 'connecting' || call.offerSent)) {
      sendCallSignalQuiet(call.peer,
        callSignalFor(call, 'end'), call.peerDev);
    }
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
    // Identité déjà présente : feat:3 dans dir/<moi> si besoin et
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
        var chatPseudo = PM.normalizeIdentifier(chatParam);
        if (!PM.validateIdentifier(chatPseudo)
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

  if ('serviceWorker' in navigator && !window.__PIXEL_NATIVE__) {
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
