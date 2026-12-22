// Messagerie Wi-Fi/4G Pixel Messages — version web (iPhone PWA).
// Même backend kvdb dédié, même protocole et même chiffrement que
// l'appli Android (~/workspace/pixel-sms, Wifi.java + Crypto.java) :
//   dir:<pseudo>    annuaire {v,salt,hash,iter,pub,created}
//   inbox:<pseudo>  boîte {v,msgs:[{id,from,to,date,wk,iv,ct,mac,sig}]}
//   ack:<pseudo>    {ids:[...]}
// Chiffrement : RSA 2048, clé de session 64 octets chiffrée en
// RSA PKCS#1 v1.5, AES-128-CBC, HMAC-SHA256, signature SHA256withRSA,
// code secret en PBKDF2-HMAC-SHA256 (60 000 itérations).
// WebCrypto ne sait pas chiffrer en RSA PKCS#1 v1.5 (OAEP seulement) :
// cette partie est faite ici en JS pur (BigInt + parsing DER), le
// reste passe par WebCrypto. Aucune librairie externe, aucun CDN.
// L'identifiant du bucket est embarqué comme dans l'APK Android :
// limite assumée et documentée (le contenu reste chiffré).
(function (global) {
  'use strict';

  var BASE = 'https://kvdb.io/N8gEyAejiNwXeeoYJsXMDH/';
  var MAX_BOX_MESSAGES = 12;
  var MAX_BOX_BYTES = 14000;
  var MAX_TEXT_LENGTH = 1000;
  var PBKDF2_ITERATIONS = 60000;

  function WifiError(message) {
    var e = new Error(message);
    e.name = 'WifiError';
    return e;
  }

  // ---------- Base64 / octets ----------
  function b64(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function unb64(s) {
    var bin = atob(String(s).replace(/\s/g, ''));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function utf8(s) { return new TextEncoder().encode(s); }
  function fromUtf8(bytes) { return new TextDecoder().decode(bytes); }
  function concat(parts) {
    var total = 0, i;
    for (i = 0; i < parts.length; i++) total += parts[i].length;
    var out = new Uint8Array(total), off = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], off); off += parts[i].length; }
    return out;
  }
  function randomBytes(n) {
    var b = new Uint8Array(n);
    crypto.getRandomValues(b);
    return b;
  }
  function constantTimeEquals(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }
  async function sha256Hex(text) {
    var digest = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(text)));
    var out = '';
    for (var i = 0; i < digest.length; i++) out += ('0' + digest[i].toString(16)).slice(-2);
    return out;
  }

  // ---------- DER (clés RSA SPKI / PKCS#8) ----------
  function readTlv(bytes, offset) {
    var tag = bytes[offset++];
    var lenByte = bytes[offset++];
    var len;
    if (lenByte & 0x80) {
      var n = lenByte & 0x7f;
      len = 0;
      for (var i = 0; i < n; i++) len = (len << 8) | bytes[offset++];
    } else {
      len = lenByte;
    }
    return { tag: tag, start: offset, end: offset + len, next: offset + len };
  }
  function children(bytes, tlv) {
    var out = [], off = tlv.start;
    while (off < tlv.end) {
      var c = readTlv(bytes, off);
      out.push(c);
      off = c.next;
    }
    return out;
  }
  function intBytes(bytes, tlv) {
    var v = bytes.subarray(tlv.start, tlv.end);
    while (v.length > 1 && v[0] === 0) v = v.subarray(1);
    return v;
  }
  function bytesToBigInt(bytes) {
    var n = 0n;
    for (var i = 0; i < bytes.length; i++) n = (n << 8n) | BigInt(bytes[i]);
    return n;
  }
  function bigIntToBytes(n, length) {
    var out = new Uint8Array(length);
    for (var i = length - 1; i >= 0; i--) {
      out[i] = Number(n & 0xffn);
      n >>= 8n;
    }
    return out;
  }
  function modPow(base, exp, mod) {
    var result = 1n;
    base %= mod;
    while (exp > 0n) {
      if (exp & 1n) result = (result * base) % mod;
      exp >>= 1n;
      base = (base * base) % mod;
    }
    return result;
  }
  // Clé publique SPKI base64 (format Android) -> {n, e, size}
  function parsePublic(pubB64) {
    var der = unb64(pubB64);
    var top = readTlv(der, 0);
    var parts = children(der, top); // [algId, BIT STRING]
    var bitString = parts[1];
    var inner = readTlv(der, bitString.start + 1); // octet inutilisé + SEQ
    var ints = children(der, inner);
    var nBytes = intBytes(der, ints[0]);
    return {
      n: bytesToBigInt(nBytes),
      e: bytesToBigInt(intBytes(der, ints[1])),
      size: nBytes.length
    };
  }
  // Clé privée PKCS#8 base64 (format Android) -> composantes CRT
  function parsePrivate(privB64) {
    var der = unb64(privB64);
    var top = readTlv(der, 0);
    var parts = children(der, top); // [version, algId, OCTET STRING]
    var octet = parts[2];
    var inner = readTlv(der, octet.start);
    var ints = children(der, inner);
    // version, n, e, d, p, q, dp, dq, qinv
    function bi(i) { return bytesToBigInt(intBytes(der, ints[i])); }
    return {
      n: bi(1), e: bi(2), d: bi(3), p: bi(4), q: bi(5),
      dp: bi(6), dq: bi(7), qinv: bi(8),
      size: intBytes(der, ints[1]).length
    };
  }
  // RSA PKCS#1 v1.5, chiffrement type 2 (comme Android
  // "RSA/ECB/PKCS1Padding")
  function rsaEncryptPkcs1(pubB64, message) {
    var key = parsePublic(pubB64);
    var k = key.size;
    if (message.length > k - 11) throw new Error('message trop long pour RSA');
    var psLen = k - message.length - 3;
    var ps = new Uint8Array(psLen);
    var filled = 0;
    while (filled < psLen) {
      var rnd = randomBytes(psLen - filled);
      for (var i = 0; i < rnd.length && filled < psLen; i++) {
        if (rnd[i] !== 0) ps[filled++] = rnd[i];
      }
    }
    var em = concat([new Uint8Array([0, 2]), ps, new Uint8Array([0]), message]);
    return bigIntToBytes(modPow(bytesToBigInt(em), key.e, key.n), k);
  }
  function rsaDecryptPkcs1(privB64, cipher) {
    var key = parsePrivate(privB64);
    var c = bytesToBigInt(cipher);
    var m;
    if (key.p > 0n && key.q > 0n) {
      var m1 = modPow(c % key.p, key.dp, key.p);
      var m2 = modPow(c % key.q, key.dq, key.q);
      var h = ((m1 - m2) * key.qinv) % key.p;
      if (h < 0n) h += key.p;
      m = m2 + h * key.q;
    } else {
      m = modPow(c, key.d, key.n);
    }
    var em = bigIntToBytes(m, key.size);
    if (em[0] !== 0 || em[1] !== 2) throw new Error('padding RSA invalide');
    var sep = -1;
    for (var i = 2; i < em.length; i++) {
      if (em[i] === 0) { sep = i; break; }
    }
    if (sep < 10) throw new Error('padding RSA invalide');
    return em.subarray(sep + 1);
  }

  // ---------- WebCrypto : clés, signature, AES, HMAC, PBKDF2 ----------
  async function generateKeyPair() {
    var pair = await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true, ['sign', 'verify']);
    var pub = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
    var priv = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
    return { pub: b64(pub), priv: b64(priv) };
  }
  async function sign(privB64, data) {
    var key = await crypto.subtle.importKey('pkcs8', unb64(privB64),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, data));
  }
  async function verify(pubB64, signature, data) {
    var key = await crypto.subtle.importKey('spki', unb64(pubB64),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature, data);
  }
  async function pbkdf2(code, salt, iterations) {
    var key = await crypto.subtle.importKey('raw', utf8(code), 'PBKDF2', false, ['deriveBits']);
    var bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: salt, iterations: iterations, hash: 'SHA-256' },
      key, 256);
    return new Uint8Array(bits);
  }
  async function hmac(macKey, data) {
    var key = await crypto.subtle.importKey('raw', macKey,
      { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
  }
  async function aesCbc(encrypt, aesKey, iv, data) {
    var key = await crypto.subtle.importKey('raw', aesKey, { name: 'AES-CBC' },
      false, [encrypt ? 'encrypt' : 'decrypt']);
    var out = encrypt
      ? await crypto.subtle.encrypt({ name: 'AES-CBC', iv: iv }, key, data)
      : await crypto.subtle.decrypt({ name: 'AES-CBC', iv: iv }, key, data);
    return new Uint8Array(out);
  }

  function aad(from, to, id, date) {
    return utf8(from + '|' + to + '|' + id + '|' + date);
  }

  // Même construction que Crypto.seal côté Android.
  async function seal(text, recipientPub, senderPriv, aadBytes) {
    var session = randomBytes(64);
    var aesKey = session.subarray(0, 16);
    var macKey = session.subarray(32, 64);
    var iv = randomBytes(16);
    var ct = await aesCbc(true, aesKey, iv, utf8(text));
    var macValue = await hmac(macKey, concat([aadBytes, iv, ct]));
    var wrapped = rsaEncryptPkcs1(recipientPub, session);
    var signature = await sign(senderPriv,
      concat([aadBytes, wrapped, iv, ct, macValue]));
    return {
      wk: b64(wrapped), iv: b64(iv), ct: b64(ct),
      mac: b64(macValue), sig: b64(signature)
    };
  }
  async function open(sealed, recipientPriv, senderPub, aadBytes) {
    var wrapped = unb64(sealed.wk), iv = unb64(sealed.iv);
    var ct = unb64(sealed.ct), macValue = unb64(sealed.mac);
    var signature = unb64(sealed.sig);
    var ok = await verify(senderPub, signature,
      concat([aadBytes, wrapped, iv, ct, macValue]));
    if (!ok) throw new Error('signature invalide');
    var session = rsaDecryptPkcs1(recipientPriv, wrapped);
    if (session.length !== 64) throw new Error('cle de session invalide');
    var expected = await hmac(session.subarray(32, 64),
      concat([aadBytes, iv, ct]));
    if (!constantTimeEquals(expected, macValue)) throw new Error('MAC invalide');
    var plain = await aesCbc(false, session.subarray(0, 16), iv, ct);
    return fromUtf8(plain);
  }

  // ---------- Validation (mêmes règles qu'Android) ----------
  function normalizePseudo(raw) {
    var p = String(raw || '').trim().toLowerCase();
    while (p.charAt(0) === '@') p = p.substring(1);
    return p.trim();
  }
  function validatePseudo(pseudo) {
    if (pseudo.length < 3 || pseudo.length > 20) {
      return 'Le pseudo doit faire entre 3 et 20 caractères.';
    }
    if (!/^[a-z0-9_.]+$/.test(pseudo)) {
      return 'Pseudo : minuscules, chiffres, _ et . uniquement.';
    }
    if (pseudo.charAt(0) === '.' || pseudo.charAt(pseudo.length - 1) === '.'
        || pseudo.indexOf('..') >= 0) {
      return 'Le pseudo ne doit pas commencer/finir par un point ni contenir deux points de suite.';
    }
    var reserved = ['gemini', 'admin', 'pixel', 'sms', 'wifi',
      'messages', 'support', 'systeme'];
    if (reserved.indexOf(pseudo) >= 0) {
      return 'Ce pseudo est réservé, choisis-en un autre.';
    }
    return null;
  }
  function validateCode(code) {
    if (!code || code.length < 4 || code.length > 12) {
      return 'Le code secret doit faire entre 4 et 12 chiffres (6 ou plus, c\'est mieux).';
    }
    if (!/^[0-9]+$/.test(code)) return 'Le code secret : chiffres uniquement.';
    return null;
  }

  // ---------- Protocole kvdb (miroir de Wifi.java) ----------
  // storage : {get(k), set(k,v)} chaînes ; fetchFn injectable (tests).
  function createClient(storage, fetchFn, base) {
    base = base || BASE;
    fetchFn = fetchFn || function (url, opts) { return fetch(url, opts); };

    function loadJson(key, fallback) {
      try {
        var raw = storage.get(key);
        return raw ? JSON.parse(raw) : fallback;
      } catch (e) { return fallback; }
    }
    function saveJson(key, value) { storage.set(key, JSON.stringify(value)); }

    async function request(method, key, body) {
      var opts = { method: method, headers: { 'Accept': 'application/json' } };
      if (body != null) {
        opts.headers['Content-Type'] = 'application/json; charset=utf-8';
        opts.body = body;
      }
      var resp;
      try {
        resp = await fetchFn(base + key, opts);
      } catch (e) {
        throw WifiError('Pas de connexion au service de messagerie. Vérifie ton Wi-Fi ou ta 4G, puis réessaie.');
      }
      var text = await resp.text();
      if (resp.status === 404) return null;
      if (resp.status === 403 && text.indexOf('email address not verified') >= 0) {
        throw WifiError('Le service de messagerie n\'est pas encore activé : Alex doit valider l\'e-mail de confirmation kvdb reçu sur sa boîte mail, puis réessaie.');
      }
      if (resp.status === 429) {
        throw WifiError('Trop de demandes pour le moment, attends une minute puis réessaie.');
      }
      if (resp.status < 200 || resp.status >= 300) {
        throw WifiError('Le service a répondu une erreur ' + resp.status + '. Réessaie dans un moment.');
      }
      return text;
    }
    async function getJson(key) {
      var body = await request('GET', key, null);
      if (body == null || body.trim().length === 0) return null;
      return JSON.parse(body);
    }
    async function putJson(key, value) {
      try {
        await request('POST', key + '?ttl=2592000', JSON.stringify(value));
      } catch (e) {
        if (e.message && e.message.indexOf('erreur 400') >= 0) {
          await request('POST', key, JSON.stringify(value));
        } else { throw e; }
      }
    }

    function myPseudo() {
      var id = loadJson('pm_identity', null);
      return id ? id.pseudo : null;
    }
    function identity() { return loadJson('pm_identity', null); }

    async function pinKey(pseudo, pub) {
      var pins = loadJson('pm_pins', {});
      pins[pseudo] = await sha256Hex(pub);
      saveJson('pm_pins', pins);
      storage.set('pm_pub_' + pseudo, pub);
    }
    function saveIdentity(pseudo, pair) {
      saveJson('pm_identity', { pseudo: pseudo, pub: pair.pub, priv: pair.priv });
      storage.set('pm_dir_refresh', String(Date.now()));
    }

    async function register(pseudo, code) {
      var existing = await getJson('dir:' + pseudo);
      if (existing != null) {
        throw WifiError('Le pseudo @' + pseudo + ' est déjà pris. Choisis-en un autre, ou connecte-toi avec ton code si c\'est le tien.');
      }
      var pair = await generateKeyPair();
      var salt = randomBytes(16);
      var hash = await pbkdf2(code, salt, PBKDF2_ITERATIONS);
      var entry = {
        v: 1, salt: b64(salt), hash: b64(hash),
        iter: PBKDF2_ITERATIONS, pub: pair.pub, created: Date.now()
      };
      await putJson('dir:' + pseudo, entry);
      var check = await getJson('dir:' + pseudo);
      if (check == null || check.pub !== pair.pub) {
        throw WifiError('Le pseudo @' + pseudo + ' vient d\'être pris par quelqu\'un d\'autre. Choisis-en un autre.');
      }
      try { await putJson('inbox:' + pseudo, { v: 1, msgs: [] }); } catch (e) {}
      saveIdentity(pseudo, pair);
      await pinKey(pseudo, pair.pub);
    }

    async function login(pseudo, code) {
      var entry = await getJson('dir:' + pseudo);
      if (entry == null) {
        throw WifiError('Le pseudo @' + pseudo + ' n\'existe pas encore. Vérifie l\'orthographe, ou crée-le.');
      }
      var actual = await pbkdf2(code, unb64(entry.salt || ''),
        entry.iter || PBKDF2_ITERATIONS);
      if (!constantTimeEquals(unb64(entry.hash || ''), actual)) {
        throw WifiError('Code secret incorrect pour @' + pseudo + '.');
      }
      var pair = await generateKeyPair();
      entry.pub = pair.pub;
      entry.rotated = Date.now();
      await putJson('dir:' + pseudo, entry);
      saveIdentity(pseudo, pair);
      await pinKey(pseudo, pair.pub);
    }

    async function lookupPublicKey(pseudo, forcePin) {
      var entry = await getJson('dir:' + pseudo);
      if (entry == null) return null;
      var pub = entry.pub || '';
      if (!pub) return null;
      var pins = loadJson('pm_pins', {});
      var pinned = pins[pseudo] || '';
      var fingerprint = await sha256Hex(pub);
      if (pinned && pinned !== fingerprint && !forcePin) {
        var err = WifiError('La clé de sécurité de @' + pseudo + ' a changé (nouveau téléphone ou réinstallation ?). Vérifie avec la personne avant de continuer.');
        err.keyChanged = pseudo;
        throw err;
      }
      await pinKey(pseudo, pub);
      return pub;
    }

    async function refreshDirectoryIfNeeded() {
      try {
        var me = myPseudo();
        if (!me) return;
        var last = parseInt(storage.get('pm_dir_refresh') || '0', 10);
        if (Date.now() - last < 24 * 60 * 60 * 1000) return;
        var entry = await getJson('dir:' + me);
        if (entry == null) return;
        if (identity().pub !== entry.pub) return;
        await putJson('dir:' + me, entry);
        storage.set('pm_dir_refresh', String(Date.now()));
      } catch (e) {}
    }

    // ---------- Stockage local ----------
    function loadConvs() { return loadJson('pm_convs', []); }
    function touchConv(pseudo, lastBody, date, unreadDelta, resetUnread) {
      var convs = loadConvs();
      var found = null;
      for (var i = 0; i < convs.length; i++) {
        if (convs[i].pseudo === pseudo) { found = convs[i]; break; }
      }
      if (!found) {
        found = { pseudo: pseudo, lastBody: '', lastDate: 0, unread: 0 };
        convs.push(found);
      }
      if (lastBody != null) found.lastBody = lastBody;
      if (date > 0) found.lastDate = Math.max(found.lastDate, date);
      found.unread = resetUnread ? 0 : Math.max(0, found.unread + unreadDelta);
      saveJson('pm_convs', convs);
    }
    function loadThread(pseudo) { return loadJson('pm_thread_' + pseudo, []); }
    function addLocalMessage(pseudo, id, body, date, mine, pending) {
      var msgs = loadThread(pseudo);
      for (var i = 0; i < msgs.length; i++) {
        if (msgs[i].id === id) return msgs[i];
      }
      var m = { id: id, body: body, date: date, mine: mine, pending: pending };
      msgs.push(m);
      msgs.sort(function (a, b) { return a.date - b.date; });
      if (msgs.length > 500) msgs = msgs.slice(msgs.length - 500);
      saveJson('pm_thread_' + pseudo, msgs);
      return m;
    }
    function markSent(pseudo, id) {
      var msgs = loadThread(pseudo);
      msgs.forEach(function (m) { if (m.id === id) m.pending = false; });
      saveJson('pm_thread_' + pseudo, msgs);
    }
    function pendingMessages() {
      var out = [];
      loadConvs().forEach(function (c) {
        loadThread(c.pseudo).forEach(function (m) {
          if (m.mine && m.pending) out.push({ pseudo: c.pseudo, msg: m });
        });
      });
      return out;
    }

    // ---------- Envoi / réception ----------
    async function sendMessage(to, id, text, date) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var pub = storage.get('pm_pub_' + to) || '';
      if (!pub) {
        pub = await lookupPublicKey(to, false);
        if (pub == null) {
          throw WifiError('Le pseudo @' + to + ' n\'existe pas encore. Demande-lui d\'ouvrir Pixel Messages et de créer son pseudo.');
        }
      }
      var sealed = await seal(text, pub, identity().priv, aad(me, to, id, date));
      var msg = {
        id: id, from: me, to: to, date: date,
        wk: sealed.wk, iv: sealed.iv, ct: sealed.ct,
        mac: sealed.mac, sig: sealed.sig
      };
      for (var attempt = 0; attempt < 3; attempt++) {
        var box = await getJson('inbox:' + to);
        var msgs = (box && box.msgs) || [];
        var acked = {};
        try {
          var ack = await getJson('ack:' + to);
          if (ack && ack.ids) ack.ids.forEach(function (x) { acked[x] = true; });
        } catch (e) {}
        var kept = [], alreadyThere = false;
        msgs.forEach(function (m) {
          if (!m) return;
          if (m.id === id) alreadyThere = true;
          if (!acked[m.id]) kept.push(m);
        });
        if (!alreadyThere) {
          if (kept.length >= MAX_BOX_MESSAGES) {
            throw WifiError('La boîte de @' + to + ' est pleine de messages non lus. Demande-lui d\'ouvrir Pixel Messages, puis réessaie.');
          }
          kept.push(msg);
        }
        var newBox = { v: 1, msgs: kept };
        if (JSON.stringify(newBox).length > MAX_BOX_BYTES) {
          throw WifiError('Message trop long ou boîte de @' + to + ' pleine. Raccourcis le message ou attends qu\'il ouvre l\'appli.');
        }
        await putJson('inbox:' + to, newBox);
        var verifyBox = await getJson('inbox:' + to);
        var present = verifyBox && (verifyBox.msgs || []).some(function (m) {
          return m && m.id === id;
        });
        if (present) return;
      }
      throw WifiError('Envoi impossible pour le moment, réessaie.');
    }

    async function receiveMessages(openPseudo) {
      var changed = [];
      var me = myPseudo();
      if (!me) return changed;
      var box = await getJson('inbox:' + me);
      if (box == null || !box.msgs) return changed;
      var seen = loadJson('pm_seen', []);
      var seenSet = {};
      seen.forEach(function (x) { seenSet[x] = true; });
      var seenChanged = false;
      for (var i = 0; i < box.msgs.length; i++) {
        var m = box.msgs[i];
        if (!m || !m.id || !m.from) continue;
        if (seenSet[m.id]) continue;
        if (m.from === me) { seenSet[m.id] = true; seenChanged = true; continue; }
        var senderPub = storage.get('pm_pub_' + m.from) || '';
        try {
          if (!senderPub) senderPub = await lookupPublicKey(m.from, false);
          if (senderPub == null) continue;
          var text = await open(m, identity().priv, senderPub,
            aad(m.from, me, m.id, m.date));
          addLocalMessage(m.from, m.id, text, m.date, false, false);
          var isOpen = m.from === openPseudo;
          touchConv(m.from, text, m.date, isOpen ? 0 : 1, isOpen);
          if (changed.indexOf(m.from) < 0) changed.push(m.from);
        } catch (e) {
          if (e.name === 'WifiError') throw e;
          addLocalMessage(m.from, m.id,
            '[message illisible : il a peut-être été envoyé avant un changement de téléphone]',
            m.date, false, false);
          var open2 = m.from === openPseudo;
          touchConv(m.from, '[message illisible]', m.date, open2 ? 0 : 1, open2);
          if (changed.indexOf(m.from) < 0) changed.push(m.from);
        }
        seenSet[m.id] = true;
        seenChanged = true;
      }
      if (seenChanged) {
        var ids = Object.keys(seenSet).slice(-500);
        saveJson('pm_seen', ids);
        try {
          await putJson('ack:' + me, { ids: ids.slice(-100) });
        } catch (e) {}
      }
      return changed;
    }

    return {
      myPseudo: myPseudo,
      hasIdentity: function () { return !!myPseudo(); },
      register: register,
      login: login,
      lookupPublicKey: lookupPublicKey,
      pseudoExists: async function (pseudo) {
        return (await getJson('dir:' + pseudo)) != null;
      },
      refreshDirectoryIfNeeded: refreshDirectoryIfNeeded,
      loadConvs: loadConvs,
      touchConv: touchConv,
      loadThread: loadThread,
      addLocalMessage: addLocalMessage,
      markSent: markSent,
      pendingMessages: pendingMessages,
      sendMessage: sendMessage,
      receiveMessages: receiveMessages
    };
  }

  var api = {
    WifiError: WifiError,
    normalizePseudo: normalizePseudo,
    validatePseudo: validatePseudo,
    validateCode: validateCode,
    createClient: createClient,
    MAX_TEXT_LENGTH: MAX_TEXT_LENGTH,
    _crypto: {
      generateKeyPair: generateKeyPair, seal: seal, open: open,
      aad: aad, pbkdf2: pbkdf2, b64: b64, unb64: unb64
    }
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.PixelMessagesWifi = api;
})(typeof window !== 'undefined' ? window : globalThis);
