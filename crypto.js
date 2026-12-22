// Messagerie Wi-Fi/4G Pixel Messages — version web (iPhone PWA).
// Même backend MantleDB dédié, même protocole et même chiffrement que
// l'appli Android (~/workspace/pixel-sms, Wifi.java + Crypto.java) :
//   dir/<pseudo>    annuaire {v,salt,hash,iter,pub,created,
//                     name?,avatar?,feat?,movedFrom?} (2.0 : nom
//                     d'affichage 40 car. max, avatar JPEG base64
//                     sans préfixe data: ~96px / 20000 car. max,
//                     feat>=2 = comprend les accusés Vu SEEN1 ;
//                     3.0 : feat:3 = comprend aussi le changement
//                     de pseudo. Après un changement, l'ancien
//                     dir/<ancien> devient une redirection
//                     {v:1,movedTo:<nouveau>,feat:3,movedAt} sans
//                     pub ni hash : l'ancien @ n'est pas
//                     réutilisable, et les clients à jour suivent
//                     movedTo (3 sauts max) pour écrire dans
//                     inbox/<nouveau>. Les anciens clients
//                     ignorent ces champs)
//   inbox/<pseudo>  boîte {v,msgs:[{id,from,to,date,wk,iv,ct,mac,sig}]}
//   ack/<pseudo>    {ids:[...]} (accusé Reçu)
//   media/<dest>/<id>/<i>  morceaux MEDIA1 chiffrés (voir sendMedia)
// Manifeste média (texte chiffré, boîte normale) :
//   \u0001MEDIA1|<photo|voice>|<id>|<morceaux>|<octets>|<durée s>
// Accusé Vu (texte chiffré, boîte normale, id propre aléatoire) :
//   \u0001SEEN1|<id du dernier message vu>|<date ms du message vu>
//   Envoyé seulement si dir/<contact>.feat >= 2, sinon l'ancienne
//   version afficherait le texte de contrôle comme un message.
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

  var BASE = 'https://mantledb.sh/v2/pixel-messages-93bf60873222edb8175d2c52f1dd19c5/';
  var MAX_BOX_MESSAGES = 12;
  var MAX_BOX_BYTES = 14000;
  var MAX_TEXT_LENGTH = 1000;
  var PBKDF2_ITERATIONS = 60000;
  // Protocole MEDIA1 (identique à Wifi.java) : fichier encodé base64,
  // découpé en segments de 40 000 caractères, chaque segment chiffré
  // par seal() avec AAD from|to|<id>-<i>|date, déposé dans
  // media/<destinataire>/<id>/<i>. Max 8 morceaux (~240 Ko).
  var MEDIA_CHUNK_CHARS = 40000;
  var MEDIA_MAX_CHUNKS = 8;
  var MEDIA_MAX_BYTES = 240 * 1024;
  // Protocole 3.0 (identique au lot Android parallèle) : feat:3
  // écrit partout où feat:2 l'était. SEEN1 inchangé : envoyé dès
  // que le contact a feat >= 2.
  var FEAT = 4;
  var MAX_REDIRECTS = 3; // sauts movedTo suivis au maximum
  var DISPLAY_NAME_MAX = 40;
  var AVATAR_MAX_B64 = 20000;
  var PROFILE_REFRESH_MS = 60000; // throttle GET dir/<contact>

  function WifiError(message) {
    var e = new Error(message);
    e.name = 'WifiError';
    return e;
  }

  // ---------- Base64 / octets ----------
  function b64(bytes) {
    // Par blocs (multiple de 3) : un média fait jusqu'à 240 Ko.
    var out = '';
    for (var i = 0; i < bytes.length; i += 12288) {
      var part = bytes.subarray(i, Math.min(bytes.length, i + 12288));
      var bin = '';
      for (var j = 0; j < part.length; j++) bin += String.fromCharCode(part[j]);
      out += btoa(bin);
    }
    return out;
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

  // ---------- Média MEDIA1 : manifeste et formats ----------
  // Retourne null si ce n'est pas un manifeste, sinon
  // {kind, id, chunks, bytes, dur} (champs validés, bornés).
  function parseMediaManifest(text) {
    if (typeof text !== 'string' || text.indexOf('\u0001MEDIA1|') !== 0) {
      return null;
    }
    var p = text.split('|');
    if (p.length < 6) return { invalid: true };
    var kind = p[1];
    var chunks = parseInt(p[3], 10);
    var bytes = parseInt(p[4], 10);
    var dur = parseInt(p[5], 10);
    if ((kind !== 'photo' && kind !== 'voice') || !p[2]
        || !(chunks >= 1 && chunks <= MEDIA_MAX_CHUNKS)
        || !(bytes >= 1 && bytes <= MEDIA_MAX_BYTES)
        || !(dur >= 0 && dur <= 3600)) {
      return { invalid: true };
    }
    return { kind: kind, id: p[2], chunks: chunks, bytes: bytes, dur: dur };
  }
  function mediaPreview(kind) {
    return kind === 'photo' ? 'Photo' : 'Message vocal';
  }

  // ---------- Profil 2.0 : nom, avatar, feat, accusé Vu ----------
  function cleanDisplayName(name) {
    if (typeof name !== 'string') return '';
    // Une ligne, 40 caractères max (même borne qu'Android).
    return name.replace(/[\u0000-\u001f\u007f]/g, ' ')
      .replace(/\s+/g, ' ').trim().substring(0, DISPLAY_NAME_MAX).trim();
  }
  // Avatar valide : JPEG base64 sans préfixe data:, 20000 car. max.
  // Retourne la chaîne nettoyée ou '' si invalide/absente.
  function cleanAvatar(avatar) {
    if (typeof avatar !== 'string') return '';
    var a = avatar.replace(/\s/g, '');
    if (!a || a.length > AVATAR_MAX_B64) return '';
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(a)) return '';
    if (a.indexOf('/9j/') !== 0) return ''; // en-tête JPEG FF D8 FF
    return a;
  }
  function profileFromEntry(entry) {
    entry = entry || {};
    var feat = parseInt(entry.feat, 10);
    return {
      name: cleanDisplayName(entry.name),
      avatar: cleanAvatar(entry.avatar),
      feat: (feat > 0) ? feat : 0
    };
  }
  // Accusé Vu : null si ce n'est pas un SEEN1, sinon {id, date}
  // (ou {invalid:true} si la forme est mauvaise : jamais affiché).
  function parseSeen(text) {
    if (typeof text !== 'string' || text.indexOf('\u0001SEEN1|') !== 0) {
      return null;
    }
    var p = text.split('|');
    var date = parseInt(p[2], 10);
    if (p.length < 3 || !p[1] || !(date > 0)) return { invalid: true };
    return { id: p[1], date: date };
  }
  // Type MIME deviné depuis l'en-tête du fichier réassemblé : le
  // manifeste MEDIA1 ne transporte pas le format. Photo Android =
  // JPEG, vocal Android = AMR ; vocal iPhone (MediaRecorder) =
  // MP4/AAC le plus souvent. Safari iPhone ne lit pas l'AMR : le
  // lecteur natif s'affichera mais ne jouera pas ces vocaux-là
  // (limite documentée, pas de transcodage possible en PWA simple).
  function sniffMime(kind, bytes) {
    function starts(sig, off) {
      off = off || 0;
      for (var i = 0; i < sig.length; i++) {
        if (bytes[off + i] !== sig.charCodeAt(i)) return false;
      }
      return true;
    }
    if (bytes.length > 3 && bytes[0] === 0xff && bytes[1] === 0xd8) {
      return 'image/jpeg';
    }
    if (starts('\x89PNG')) return 'image/png';
    if (starts('GIF8')) return 'image/gif';
    if (starts('RIFF') && starts('WEBP', 8)) return 'image/webp';
    if (starts('#!AMR')) return 'audio/amr';
    if (starts('ftyp', 4)) return 'audio/mp4';
    if (bytes.length > 4 && bytes[0] === 0x1a && bytes[1] === 0x45
        && bytes[2] === 0xdf && bytes[3] === 0xa3) return 'audio/webm';
    if (starts('OggS')) return 'audio/ogg';
    if (starts('ID3') || (bytes.length > 1 && bytes[0] === 0xff
        && (bytes[1] & 0xe0) === 0xe0)) return 'audio/mpeg';
    if (starts('RIFF') && starts('WAVE', 8)) return 'audio/wav';
    return kind === 'photo' ? 'image/jpeg' : 'audio/mp4';
  }
  function mediaDataUrl(kind, bytes) {
    return 'data:' + sniffMime(kind, bytes) + ';base64,' + b64(bytes);
  }
  function dataUrlBytes(dataUrl) {
    var comma = String(dataUrl).indexOf(',');
    return unb64(String(dataUrl).substring(comma + 1));
  }

  // ---------- Protocole MantleDB (miroir de Wifi.java) ----------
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
    function clearKey(key) {
      if (storage.remove) storage.remove(key);
      else storage.set(key, '');
    }

    // ---------- Alias de changement de pseudo (3.0) ----------
    // pm_aliases : {ancien: nouveau} appris via dir (movedTo /
    // movedFrom). L'ancien @ n'étant jamais réutilisable, un alias
    // appris reste vrai pour toujours.
    function loadAliases() { return loadJson('pm_aliases', {}) || {}; }
    function saveAlias(oldPseudo, newPseudo) {
      if (!oldPseudo || !newPseudo || oldPseudo === newPseudo) return;
      var aliases = loadAliases();
      if (aliases[oldPseudo] === newPseudo) return;
      aliases[oldPseudo] = newPseudo;
      saveJson('pm_aliases', aliases);
    }
    // Suit les alias locaux (sans réseau), 3 sauts max, anti-cycle.
    function resolveLocalAlias(pseudo) {
      var aliases = loadAliases();
      var current = pseudo;
      for (var i = 0; i < MAX_REDIRECTS; i++) {
        var next = aliases[current];
        if (!next || next === current) break;
        current = next;
      }
      return current;
    }
    // Anciens pseudos à moi : pm_old_pseudo (le dernier) +
    // pm_old_pseudos (tous, pour drainer chaque ancienne boîte).
    function myOldPseudos() {
      var list = loadJson('pm_old_pseudos', []) || [];
      var last = storage.get('pm_old_pseudo');
      if (last && list.indexOf(last) < 0) list.push(last);
      return list.filter(function (p) { return p && p !== myPseudo(); });
    }
    function rememberOldPseudo(oldPseudo) {
      if (!oldPseudo) return;
      storage.set('pm_old_pseudo', oldPseudo);
      var list = loadJson('pm_old_pseudos', []) || [];
      if (list.indexOf(oldPseudo) < 0) {
        list.push(oldPseudo);
        saveJson('pm_old_pseudos', list);
      }
    }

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
      if (resp.status === 403 || resp.status === 413) {
        throw WifiError('Le serveur de messagerie refuse l\'écriture (espace plein ou entrée trop grosse). Réessaie plus tard.');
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
      await request('POST', key, JSON.stringify(value));
    }

    function myPseudo() {
      var id = loadJson('pm_identity', null);
      return id ? id.pseudo : null;
    }
    function identity() { return loadJson('pm_identity', null); }
    // 3.0 cause racine des pertes silencieuses : se reconnecter
    // avec le meme pseudo sur un autre appareil fait tourner la
    // cle dans l'annuaire. L'ancien appareil garde une identite
    // perimee : ses envois sont signes avec l'ancienne cle
    // (rejetes en silence chez l'autre) et il ne peut pas lire
    // ce qui est chiffre pour la nouvelle cle (jete+acquitte).
    // On verifie donc AVANT envoi/reception/amis : identite
    // perimee = erreur claire, rien n'est envoye, rien n'est
    // acquitte ni purge, le message reste en attente.
    async function assertOwnIdentityCurrent() {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var entry = await getJson('dir/' + me);
      if (entry == null) return; // annuaire muet : reessai plus tard
      var movedTo = typeof entry.movedTo === 'string'
        ? normalizePseudo(entry.movedTo) : '';
      if (movedTo && movedTo !== me) {
        var e1 = WifiError('Ton pseudo a changé pour @' + movedTo
          + '. Déconnecte-toi puis reconnecte-toi ici avec @'
          + movedTo + ' et ton code secret : rien n\'a été envoyé.');
        e1.identityStale = true;
        throw e1;
      }
      if (!identity() || entry.pub !== identity().pub) {
        var e2 = WifiError('Ce téléphone n\'est plus connecté à @'
          + me + ' : tu t\'es reconnecté avec ce pseudo sur un '
          + 'autre appareil. Déconnecte-toi puis reconnecte-toi '
          + 'ici avec ton code secret. Rien n\'a été envoyé, '
          + 'tes messages restent en attente.');
        e2.identityStale = true;
        throw e2;
      }
    }

    // ---------- Profils (cache local) ----------
    // Mon profil : pm_my_profile {name, avatar}. Contact :
    // pm_profile_<pseudo> {name, avatar, feat, at} (at = dernier
    // GET dir, pour le throttle de rafraîchissement).
    var profileWriteGen = 0; // évite qu'une synchro lente écrase un choix frais
    var receiptUpdates = []; // pseudos dont un Vu vient d'arriver
    var keyChangedPrompts = []; // 2.9 : cles changees a proposer
    var unreadablePrompts = []; // 3.0 : illisibles gardes en attente
    function queueUnreadablePrompt(pseudo) {
      if (pseudo && unreadablePrompts.indexOf(pseudo) < 0) {
        unreadablePrompts.push(pseudo);
      }
    }
    function drainUnreadablePrompts() {
      var out = unreadablePrompts;
      unreadablePrompts = [];
      return out;
    }
    function queueKeyChangedPrompt(pseudo) {
      if (pseudo && keyChangedPrompts.indexOf(pseudo) < 0) {
        keyChangedPrompts.push(pseudo);
      }
    }
    function drainKeyChangedPrompts() {
      var out = keyChangedPrompts;
      keyChangedPrompts = [];
      return out;
    }
    // 2.9 anti-boucle : retirer les anciens placeholders
    // "[message illisible...]" (souvent des accusés Vu chiffrés
    // pour une ancienne clé). Ni bulle en boucle, ni accusé Vu
    // déclenché par un placeholder.
    function cleanupUnreadablePlaceholders() {
      var cleaned = [];
      var convs = loadConvs();
      var convsChanged = false;
      convs.forEach(function (c) {
        var msgs = loadThread(c.pseudo);
        var kept = msgs.filter(function (m) {
          return m.mine || !(m.unreadable
            || (typeof m.body === 'string'
              && m.body.indexOf('[message illisible') === 0));
        });
        if (kept.length === msgs.length) return;
        saveJson('pm_thread_' + c.pseudo, kept);
        if (typeof c.lastBody === 'string'
            && c.lastBody.indexOf('[message illisible') === 0) {
          var last = kept.length ? kept[kept.length - 1] : null;
          c.lastBody = last ? last.body : '';
          c.lastDate = last ? last.date : 0;
          c.unread = 0;
          convsChanged = true;
        }
        cleaned.push(c.pseudo);
      });
      if (convsChanged) saveJson('pm_convs', convs);
      return cleaned;
    }
    function myProfile() {
      var p = loadJson('pm_my_profile', null) || {};
      return {
        name: cleanDisplayName(p.name),
        avatar: cleanAvatar(p.avatar)
      };
    }
    function saveMyProfile(name, avatar) {
      saveJson('pm_my_profile', {
        name: cleanDisplayName(name),
        avatar: cleanAvatar(avatar)
      });
    }
    function contactProfile(pseudo) {
      var p = loadJson('pm_profile_' + pseudo, null);
      if (!p) return { name: '', avatar: '', feat: 0, at: 0 };
      return {
        name: cleanDisplayName(p.name),
        avatar: cleanAvatar(p.avatar),
        feat: (parseInt(p.feat, 10) > 0) ? parseInt(p.feat, 10) : 0,
        at: parseInt(p.at, 10) || 0
      };
    }
    function cacheContactProfile(pseudo, entry) {
      var profile = profileFromEntry(entry);
      profile.at = Date.now();
      saveJson('pm_profile_' + pseudo, profile);
      return profile;
    }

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

    // ---------- Redirection movedTo (3.0) ----------
    // Résout un pseudo vers sa destination réelle : alias local
    // d'abord, puis GET dir en suivant movedTo (3 sauts max).
    // Retourne {pseudo, entry} (entry = entrée finale, ou null si
    // le pseudo final n'existe pas) et persiste les alias appris.
    async function resolveDestination(pseudo) {
      var current = resolveLocalAlias(pseudo);
      var chain = [pseudo];
      if (current !== pseudo) chain.push(current);
      for (var hop = 0; hop <= MAX_REDIRECTS; hop++) {
        var entry = await getJson('dir/' + current);
        if (entry == null) return { pseudo: current, entry: null };
        if (entry.movedFrom) saveAlias(entry.movedFrom, current);
        var movedTo = typeof entry.movedTo === 'string'
          ? normalizePseudo(entry.movedTo) : '';
        if (!movedTo || movedTo === current) {
          chain.forEach(function (p) { saveAlias(p, current); });
          return { pseudo: current, entry: entry };
        }
        if (hop === MAX_REDIRECTS) break;
        saveAlias(current, movedTo);
        current = movedTo;
        chain.push(current);
      }
      throw WifiError('Le pseudo @' + pseudo + ' redirige en boucle '
        + 'sur le serveur. Vérifie le pseudo avec la personne.');
    }
    // Vérifie l'épinglage de clé pour un contact résolu, épingle
    // sous le pseudo final et sous celui demandé (même clé après
    // un changement de @ : l'historique reste rattaché), met le
    // profil en cache sous les deux. Retourne la clé publique.
    async function acceptResolvedKey(requested, resolved, forcePin) {
      var entry = resolved.entry;
      var pub = (entry && entry.pub) || '';
      if (!pub) return null;
      var pins = loadJson('pm_pins', {});
      var fingerprint = await sha256Hex(pub);
      var pinned = pins[resolved.pseudo] || pins[requested] || '';
      if (pinned && pinned !== fingerprint && !forcePin) {
        var err = WifiError('La clé de sécurité de @' + requested + ' a changé (nouveau téléphone ou réinstallation ?). Vérifie avec la personne avant de continuer.');
        err.keyChanged = requested;
        throw err;
      }
      await pinKey(resolved.pseudo, pub);
      if (requested !== resolved.pseudo) await pinKey(requested, pub);
      cacheContactProfile(resolved.pseudo, entry);
      if (requested !== resolved.pseudo) {
        cacheContactProfile(requested, entry);
      }
      return pub;
    }
    // Pseudo de discussion local pour un expéditeur : si le contact
    // a changé de @ et qu'une discussion existe sous l'ancien
    // (alias inverse connu), le message rejoint ce fil existant.
    function threadPseudoFor(from) {
      var convs = loadConvs();
      var has = function (p) {
        return convs.some(function (c) { return c.pseudo === p; })
          || loadThread(p).length > 0;
      };
      if (has(from)) return from;
      var aliases = loadAliases();
      var olds = Object.keys(aliases).filter(function (old) {
        return resolveLocalAlias(old) === from && has(old);
      });
      return olds.length ? olds[0] : from;
    }

    // displayName optionnel (40 car. max) ; feat:3 toujours écrit.
    async function register(pseudo, code, displayName) {
      var existing = await getJson('dir/' + pseudo);
      if (existing != null) {
        if (existing.movedTo) {
          throw WifiError('Le pseudo @' + pseudo + ' est l\'ancien pseudo de @'
            + normalizePseudo(existing.movedTo)
            + ' : il ne peut pas être réutilisé. Choisis-en un autre.');
        }
        throw WifiError('Le pseudo @' + pseudo + ' est déjà pris. Choisis-en un autre, ou connecte-toi avec ton code si c\'est le tien.');
      }
      var pair = await generateKeyPair();
      var salt = randomBytes(16);
      var hash = await pbkdf2(code, salt, PBKDF2_ITERATIONS);
      var entry = {
        v: 1, salt: b64(salt), hash: b64(hash),
        iter: PBKDF2_ITERATIONS, pub: pair.pub, created: Date.now(),
        feat: FEAT
      };
      var name = cleanDisplayName(displayName);
      if (name) entry.name = name;
      await putJson('dir/' + pseudo, entry);
      var check = await getJson('dir/' + pseudo);
      if (check == null || check.pub !== pair.pub) {
        throw WifiError('Le pseudo @' + pseudo + ' vient d\'être pris par quelqu\'un d\'autre. Choisis-en un autre.');
      }
      try { await putJson('inbox/' + pseudo, { v: 1, msgs: [] }); } catch (e) {}
      clearKey('pm_old_pseudo');
      clearKey('pm_old_pseudos');
      saveIdentity(pseudo, pair);
      saveMyProfile(name, '');
      await pinKey(pseudo, pair.pub);
    }

    async function login(pseudo, code) {
      var entry = await getJson('dir/' + pseudo);
      if (entry == null) {
        throw WifiError('Le pseudo @' + pseudo + ' n\'existe pas encore. Vérifie l\'orthographe, ou crée-le.');
      }
      if (entry.movedTo) {
        var resolved = await resolveDestination(pseudo);
        throw WifiError('Le pseudo @' + pseudo + ' a changé : connecte-toi '
          + 'avec @' + resolved.pseudo + ' et ton code secret.');
      }
      var actual = await pbkdf2(code, unb64(entry.salt || ''),
        entry.iter || PBKDF2_ITERATIONS);
      if (!constantTimeEquals(unb64(entry.hash || ''), actual)) {
        throw WifiError('Code secret incorrect pour @' + pseudo + '.');
      }
      var pair = await generateKeyPair();
      entry.pub = pair.pub;
      entry.rotated = Date.now();
      entry.feat = FEAT;
      await putJson('dir/' + pseudo, entry);
      saveIdentity(pseudo, pair);
      // Nom/avatar déjà sur le serveur : gardés en local.
      var profile = profileFromEntry(entry);
      saveMyProfile(profile.name, profile.avatar);
      // Pseudo issu d'un changement : continuer à drainer
      // l'ancienne boîte (messages d'anciennes applis).
      if (entry.movedFrom) {
        saveAlias(entry.movedFrom, pseudo);
        rememberOldPseudo(normalizePseudo(entry.movedFrom));
      }
      await pinKey(pseudo, pair.pub);
    }

    // Vérifie le code actuel + que la clé locale est bien celle
    // publiée pour mon pseudo. Retourne mon entrée dir.
    async function verifyMyCode(code) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var entry = await getJson('dir/' + me);
      if (entry == null || entry.movedTo) {
        throw WifiError('Ton pseudo @' + me + ' est introuvable sur le serveur'
          + (entry && entry.movedTo
            ? ' (il a changé pour @' + normalizePseudo(entry.movedTo) + ')'
            : '')
          + '. Reconnecte-toi avec ton code secret.');
      }
      if (!identity() || entry.pub !== identity().pub) {
        throw WifiError('La clé de @' + me + ' sur le serveur n\'est plus celle de ce téléphone (connexion sur un autre appareil ?). Reconnecte-toi ici avec ton code secret pour reprendre la main.');
      }
      var actual = await pbkdf2(code, unb64(entry.salt || ''),
        entry.iter || PBKDF2_ITERATIONS);
      if (!constantTimeEquals(unb64(entry.hash || ''), actual)) {
        throw WifiError('Code secret actuel incorrect pour @' + me + '.');
      }
      return entry;
    }

    // Change le code secret : ancien vérifié, nouveau sel + hash,
    // clés/nom/avatar inchangés, feat:3.
    async function changeCode(currentCode, newCode) {
      var err = validateCode(newCode);
      if (err) throw WifiError(err);
      var entry = await verifyMyCode(currentCode);
      var salt = randomBytes(16);
      entry.salt = b64(salt);
      entry.hash = b64(await pbkdf2(newCode, salt, PBKDF2_ITERATIONS));
      entry.iter = PBKDF2_ITERATIONS;
      entry.feat = FEAT;
      await putJson('dir/' + myPseudo(), entry);
      var check = await getJson('dir/' + myPseudo());
      if (!check || check.hash !== entry.hash
          || check.pub !== identity().pub) {
        throw WifiError('Le changement de code n\'a pas pu être confirmé sur le serveur. Réessaie.');
      }
    }

    // Change mon @ : mêmes clés, même hash de code, même
    // nom/avatar copiés dans dir/<nouveau> (feat:3,
    // movedFrom=<ancien>), inbox/<nouveau> vide, ack copié, puis
    // dir/<ancien> devient une redirection sans pub ni hash
    // (ancien @ non réutilisable). L'historique local et les
    // discussions ne bougent pas ; l'ancien pseudo est gardé en
    // local pour drainer inbox/<ancien> (anciennes applis).
    // Reprise possible si un essai précédent a créé dir/<nouveau>
    // sans aller jusqu'à la redirection.
    async function changePseudo(newPseudo, currentCode) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      newPseudo = normalizePseudo(newPseudo);
      var err = validatePseudo(newPseudo);
      if (err) throw WifiError(err);
      if (newPseudo === me) {
        throw WifiError('C\'est déjà ton pseudo actuel.');
      }
      var entry = await verifyMyCode(currentCode);
      var existing = await getJson('dir/' + newPseudo);
      var resume = existing != null && existing.pub === identity().pub
        && normalizePseudo(existing.movedFrom || '') === me
        && existing.hash === entry.hash;
      if (existing != null && !resume) {
        if (existing.movedTo) {
          throw WifiError('Le pseudo @' + newPseudo + ' est l\'ancien pseudo de @'
            + normalizePseudo(existing.movedTo)
            + ' : il ne peut pas être réutilisé. Choisis-en un autre.');
        }
        throw WifiError('Le pseudo @' + newPseudo + ' est déjà pris. Choisis-en un autre.');
      }
      if (!resume) {
        var newEntry = {
          v: 1, salt: entry.salt, hash: entry.hash,
          iter: entry.iter || PBKDF2_ITERATIONS, pub: entry.pub,
          created: entry.created || Date.now(),
          feat: FEAT, movedFrom: me
        };
        if (entry.name) newEntry.name = entry.name;
        if (entry.avatar) newEntry.avatar = entry.avatar;
        await putJson('dir/' + newPseudo, newEntry);
        // Anti-course : relire et vérifier que c'est bien mon
        // entrée (même modèle que register, MantleDB n'a pas de
        // création conditionnelle).
        var check = await getJson('dir/' + newPseudo);
        if (check == null || check.pub !== identity().pub
            || check.hash !== entry.hash
            || normalizePseudo(check.movedFrom || '') !== me) {
          throw WifiError('Le pseudo @' + newPseudo + ' vient d\'être pris par quelqu\'un d\'autre. Choisis-en un autre.');
        }
      }
      var newBox = await getJson('inbox/' + newPseudo);
      if (newBox == null) {
        await putJson('inbox/' + newPseudo, { v: 1, msgs: [] });
      }
      var myAck = await getJson('ack/' + me);
      await putJson('ack/' + newPseudo,
        { ids: (myAck && myAck.ids) || [] });
      await putJson('dir/' + me, {
        v: 1, movedTo: newPseudo, feat: FEAT, movedAt: Date.now()
      });
      var pair = { pub: identity().pub, priv: identity().priv };
      saveIdentity(newPseudo, pair);
      rememberOldPseudo(me);
      saveAlias(me, newPseudo);
      await pinKey(newPseudo, pair.pub);
      return newPseudo;
    }

    // Déconnexion locale : efface pseudo, clés, nom/avatar
    // propres et ancien pseudo. Préserve l'historique
    // (pm_convs, pm_thread_*), les épinglages et les profils des
    // contacts. Reconnexion possible avec @ + code secret (les
    // non-lus chiffrés pour l'ancienne clé seront illisibles,
    // comme toute reconnexion).
    function logout() {
      var me = myPseudo();
      clearKey('pm_identity');
      clearKey('pm_my_profile');
      clearKey('pm_old_pseudo');
      clearKey('pm_old_pseudos');
      clearKey('pm_dir_refresh');
      if (me) {
        clearKey('pm_pub_' + me);
        var pins = loadJson('pm_pins', {});
        if (pins[me]) {
          delete pins[me];
          saveJson('pm_pins', pins);
        }
      }
    }

    async function lookupPublicKey(pseudo, forcePin) {
      var resolved = await resolveDestination(pseudo);
      if (resolved.entry == null) return null;
      return acceptResolvedKey(pseudo, resolved, forcePin);
    }

    // Rafraîchit nom/avatar/feat d'un contact (GET dir, suit
    // movedTo), throttlé : sans force, un cache de moins
    // d'1 minute est rendu tel quel. Clé changée non acceptée :
    // même erreur keyChanged que lookupPublicKey, et le profil
    // n'est pas mis en cache. Le profil rendu porte pseudo =
    // destination réelle (différent si le contact a changé de @).
    async function refreshContactProfile(pseudo, force) {
      var cached = contactProfile(pseudo);
      if (!force && cached.at
          && Date.now() - cached.at < PROFILE_REFRESH_MS) {
        cached.pseudo = resolveLocalAlias(pseudo);
        return cached;
      }
      var resolved = await resolveDestination(pseudo);
      if (resolved.entry == null) {
        cached.pseudo = resolved.pseudo;
        return cached;
      }
      await acceptResolvedKey(pseudo, resolved, false);
      var profile = contactProfile(pseudo);
      profile.pseudo = resolved.pseudo;
      return profile;
    }

    // Au lancement avec une identité déjà présente : synchroniser
    // name/avatar locaux depuis le serveur et s'assurer que
    // dir/<moi> a feat:3 (seulement si la clé publique du serveur
    // est bien la mienne). Best effort, ne bloque pas l'appli.
    async function syncMyProfileOnLaunch() {
      try {
        var me = myPseudo();
        if (!me) return null;
        var gen = profileWriteGen;
        var entry = await getJson('dir/' + me);
        if (entry == null) return null;
        if (!identity() || identity().pub !== entry.pub) return null;
        if (gen !== profileWriteGen) return myProfile();
        var profile = profileFromEntry(entry);
        saveMyProfile(profile.name, profile.avatar);
        if (!(parseInt(entry.feat, 10) >= FEAT)) {
          entry.feat = FEAT;
          await putJson('dir/' + me, entry);
        }
        publishSearchIndex(false);
        return myProfile();
      } catch (e) { return null; }
    }

    // Modifie mon entrée d'annuaire : GET, vérifie que pub est ma
    // clé locale, applique mutate(entry), feat:3, PUT, cache local.
    async function updateMyDirectory(mutate) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var entry = await getJson('dir/' + me);
      if (entry == null) {
        throw WifiError('Ton pseudo @' + me + ' est introuvable sur le serveur. Reconnecte-toi avec ton code secret.');
      }
      if (entry.movedTo) {
        throw WifiError('Ton pseudo a changé pour @'
          + normalizePseudo(entry.movedTo)
          + ' (autre appareil ?). Reconnecte-toi ici avec ce pseudo et ton code secret.');
      }
      if (!identity() || entry.pub !== identity().pub) {
        throw WifiError('La clé de @' + me + ' sur le serveur n\'est plus celle de ce téléphone (connexion sur un autre appareil ?). Reconnecte-toi ici avec ton code secret pour reprendre la main.');
      }
      mutate(entry);
      entry.feat = FEAT;
      profileWriteGen++;
      await putJson('dir/' + me, entry);
      var profile = profileFromEntry(entry);
      saveMyProfile(profile.name, profile.avatar);
      return myProfile();
    }
    async function setDisplayName(name) {
      var clean = cleanDisplayName(name);
      var profile = await updateMyDirectory(function (entry) {
        if (clean) entry.name = clean; else delete entry.name;
      });
      publishSearchIndex(true);
      return profile;
    }
    // avatarB64 : JPEG base64 sans préfixe data:, 20000 car. max.
    async function setAvatar(avatarB64) {
      var clean = cleanAvatar(avatarB64);
      if (!clean) {
        throw WifiError('Photo de profil trop lourde ou illisible (vignette JPEG de 20 000 caractères base64 maximum).');
      }
      return updateMyDirectory(function (entry) {
        entry.avatar = clean;
      });
    }
    async function removeAvatar() {
      return updateMyDirectory(function (entry) {
        delete entry.avatar;
      });
    }

    async function refreshDirectoryIfNeeded() {
      try {
        var me = myPseudo();
        if (!me) return;
        var last = parseInt(storage.get('pm_dir_refresh') || '0', 10);
        if (Date.now() - last < 24 * 60 * 60 * 1000) return;
        var entry = await getJson('dir/' + me);
        if (entry == null) return;
        if (identity().pub !== entry.pub) return;
        entry.feat = FEAT; // ne jamais réécrire une entrée sans feat:3
        await putJson('dir/' + me, entry);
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
    // Média local : body = aperçu liste, media = data URL du fichier
    // réassemblé (photo JPEG ou vocal), dur = secondes (vocal).
    // Attention quota localStorage (~5 Mo) : une photo compressée
    // (~200 Ko, ~270 Ko en base64) tient, des dizaines non.
    function addLocalMedia(pseudo, id, kind, dataUrl, dur, date, mine, pending) {
      var msgs = loadThread(pseudo);
      for (var i = 0; i < msgs.length; i++) {
        if (msgs[i].id === id) return msgs[i];
      }
      var m = {
        id: id, body: mediaPreview(kind), date: date, mine: mine,
        pending: pending, kind: kind, media: dataUrl, dur: dur || 0
      };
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
    // Accusés persistés dans l'historique local : delivered (Reçu,
    // via ack/<contact>), seen (Vu, via SEEN1). Vu implique Reçu.
    function markDelivered(pseudo, ids) {
      if (!ids || !ids.length) return false;
      var set = {};
      ids.forEach(function (x) { set[x] = true; });
      var msgs = loadThread(pseudo), changed = false;
      msgs.forEach(function (m) {
        if (m.mine && set[m.id] && !m.delivered) {
          m.delivered = true;
          m.pending = false;
          changed = true;
        }
      });
      if (changed) saveJson('pm_thread_' + pseudo, msgs);
      return changed;
    }
    function markSeenUpTo(pseudo, dateMs) {
      var msgs = loadThread(pseudo), changed = false;
      msgs.forEach(function (m) {
        if (m.mine && m.date <= dateMs && !m.seen) {
          m.seen = true;
          m.delivered = true;
          m.pending = false;
          changed = true;
        }
      });
      if (changed) saveJson('pm_thread_' + pseudo, msgs);
      return changed;
    }
    // Vérifie ack/<destination réelle du contact> (suit movedTo)
    // et marque mes messages reçus dans le fil local pseudo.
    // Retourne true si un statut a changé (à réafficher).
    async function checkAcks(pseudo) {
      var resolved = await resolveDestination(pseudo);
      var ack = await getJson('ack/' + resolved.pseudo);
      if (!ack || !ack.ids) return false;
      return markDelivered(pseudo, ack.ids);
    }
    // Pseudos dont un accusé Vu vient d'être reçu (à vider par
    // l'interface pour réafficher la discussion ouverte, sans
    // notification : ce n'est pas un nouveau message).
    function drainReceiptUpdates() {
      var out = receiptUpdates;
      receiptUpdates = [];
      return out;
    }
    // Textes en attente uniquement : un média en attente se renvoie
    // par sendMedia (morceaux + manifeste), jamais comme texte.
    function pendingMessages() {
      var out = [];
      loadConvs().forEach(function (c) {
        loadThread(c.pseudo).forEach(function (m) {
          if (m.mine && m.pending && !m.kind) {
            out.push({ pseudo: c.pseudo, msg: m });
          }
        });
      });
      return out;
    }
    function pendingMediaMessages() {
      var out = [];
      loadConvs().forEach(function (c) {
        loadThread(c.pseudo).forEach(function (m) {
          if (m.mine && m.pending && m.kind && m.media) {
            out.push({ pseudo: c.pseudo, msg: m });
          }
        });
      });
      return out;
    }

    // ---------- Envoi / réception ----------
    // Destination réelle + clé d'un contact (suit movedTo,
    // épinglage vérifié). Erreur claire si le pseudo n'existe pas.
    async function resolveRecipient(to) {
      var resolved = await resolveDestination(to);
      var pub = resolved.entry == null ? null
        : await acceptResolvedKey(to, resolved, false);
      if (pub == null) {
        throw WifiError('Le pseudo @' + to + ' n\'existe pas encore. Demande-lui d\'ouvrir Pixel Messages et de créer son pseudo.');
      }
      return { dest: resolved.pseudo, pub: pub };
    }
    // to = pseudo du fil local ; si le contact a changé de @,
    // inbox/AAD/ack visent la destination réelle.
    async function sendMessage(to, id, text, date, control) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      await assertOwnIdentityCurrent();
      var recipient = await resolveRecipient(to);
      var dest = recipient.dest;
      var sealed = await seal(text, recipient.pub, identity().priv,
        aad(me, dest, id, date));
      var msg = {
        id: id, from: me, to: dest, date: date,
        wk: sealed.wk, iv: sealed.iv, ct: sealed.ct,
        mac: sealed.mac, sig: sealed.sig
      };
      // Marqueur en clair (contenu toujours chiffré) : un accusé
      // illisible est jeté en silence, jamais affiché.
      if (control) msg.ctl = 'seen';
      for (var attempt = 0; attempt < 3; attempt++) {
        var box = await getJson('inbox/' + dest);
        var msgs = (box && box.msgs) || [];
        var acked = {};
        try {
          var ack = await getJson('ack/' + dest);
          if (ack && ack.ids) {
            ack.ids.forEach(function (x) { acked[x] = true; });
            markDelivered(to, ack.ids); // accusé Reçu au passage
          }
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
        await putJson('inbox/' + dest, newBox);
        var verifyBox = await getJson('inbox/' + dest);
        var present = verifyBox && (verifyBox.msgs || []).some(function (m) {
          return m && m.id === id;
        });
        if (present) return;
      }
      throw WifiError('Envoi impossible pour le moment, réessaie.');
    }

    // Accusé Vu SEEN1, chiffré comme un texte normal, id propre
    // aléatoire. Envoyé seulement si le contact comprend le
    // protocole 2.0 (dir feat >= 2, vérifié via lookup/dir et mis
    // en cache) : un ancien client afficherait le texte de
    // contrôle comme un message. Retourne true si envoyé, false
    // si le contact est trop ancien (pas de Vu, seulement
    // Envoyé/Reçu de son côté).
    async function sendSeen(to, lastSeenId, lastSeenDate) {
      var profile = contactProfile(to);
      if (!profile.at
          || Date.now() - profile.at >= PROFILE_REFRESH_MS) {
        profile = await refreshContactProfile(to, false);
      }
      if (!(profile.feat >= 2)) return false; // SEEN1 : feat>=2, inchangé
      var controlId = (typeof crypto !== 'undefined'
          && crypto.randomUUID)
        ? crypto.randomUUID()
        : 'seen-' + Date.now() + '-'
          + Math.random().toString(36).slice(2)
          + Math.random().toString(36).slice(2);
      var body = '\u0001SEEN1|' + lastSeenId + '|' + lastSeenDate;
      await sendMessage(to, controlId, body, Date.now(), true);
      return true;
    }

    // ---------- Médias chiffrés MEDIA1 (miroir de Wifi.java) ----------

    // Envoie un média (octets déjà compressés) : morceaux chiffrés
    // d'abord, manifeste ensuite via la boîte normale. Même id et
    // même date pour les morceaux et le manifeste, comme Android.
    // onProgress(faits, total) optionnel, appelé après chaque morceau.
    async function sendMedia(to, id, kind, data, dur, date, onProgress) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      if (kind !== 'photo' && kind !== 'voice') {
        throw WifiError('Type de média inconnu.');
      }
      if (!data || data.length < 1 || data.length > MEDIA_MAX_BYTES) {
        throw WifiError('Fichier trop gros pour la messagerie Wi-Fi (240 Ko max après compression).');
      }
      await assertOwnIdentityCurrent();
      var recipient = await resolveRecipient(to);
      var dest = recipient.dest;
      var encoded = b64(data);
      var chunks = Math.ceil(encoded.length / MEDIA_CHUNK_CHARS);
      if (chunks > MEDIA_MAX_CHUNKS) {
        throw WifiError('Fichier trop gros pour la messagerie Wi-Fi (240 Ko max après compression).');
      }
      for (var i = 0; i < chunks; i++) {
        var part = encoded.substring(i * MEDIA_CHUNK_CHARS,
          Math.min(encoded.length, (i + 1) * MEDIA_CHUNK_CHARS));
        var chunkId = id + '-' + i;
        var sealed = await seal(part, recipient.pub, identity().priv,
          aad(me, dest, chunkId, date));
        await putJson('media/' + dest + '/' + id + '/' + i, {
          id: chunkId, from: me, to: dest, date: date,
          wk: sealed.wk, iv: sealed.iv, ct: sealed.ct,
          mac: sealed.mac, sig: sealed.sig
        });
        if (onProgress) onProgress(i + 1, chunks);
      }
      var manifest = '\u0001MEDIA1|' + kind + '|' + id + '|' + chunks
        + '|' + data.length + '|' + (dur || 0);
      await sendMessage(to, id, manifest, date);
    }

    // Télécharge, déchiffre et réassemble un média reçu, puis
    // supprime les morceaux sur le serveur (DELETE, best effort).
    // Morceau absent / réseau : WifiError (on réessaiera, le
    // manifeste n'est pas marqué vu). Signature/MAC/taille faux :
    // erreur simple (message illisible, pas de boucle).
    // dest = boîte où le manifeste est arrivé (mon pseudo actuel
    // ou un ancien pseudo drainé) : media/<dest>/... et AAD to=dest.
    async function fetchMedia(from, kind, id, chunks, expectedBytes, date, dest) {
      var me = dest || myPseudo();
      var senderPub = storage.get('pm_pub_' + from) || '';
      if (!senderPub) senderPub = await lookupPublicKey(from, false);
      if (senderPub == null) throw WifiError('Expéditeur inconnu.');
      var encoded = '';
      for (var i = 0; i < chunks; i++) {
        var entry = await getJson('media/' + me + '/' + id + '/' + i);
        if (entry == null) throw WifiError('Morceau de média manquant.');
        encoded += await open(entry, identity().priv, senderPub,
          aad(from, me, id + '-' + i, date));
      }
      var data = unb64(encoded);
      // Réception complète : les morceaux ne servent plus.
      for (var j = 0; j < chunks; j++) {
        try { await request('DELETE', 'media/' + me + '/' + id + '/' + j, null); }
        catch (e) { /* nettoyage best effort, comme Android */ }
      }
      if (expectedBytes && data.length !== expectedBytes) {
        throw new Error('taille de média incohérente');
      }
      return data;
    }

    // Relève inbox/<moi> et inbox/<anciens pseudos à moi>
    // (messages d'anciennes applis écrivant encore à l'ancien @ :
    // AAD to = boîte d'arrivée, média sous media/<boîte>/...).
    // Un expéditeur ayant changé de @ rejoint son fil existant
    // si l'alias inverse est connu (ou appris via movedFrom).
    async function receiveMessages(openPseudo) {
      var changed = [];
      var me = myPseudo();
      if (!me) return changed;
      await assertOwnIdentityCurrent();
      cleanupUnreadablePlaceholders().forEach(function (pseudo) {
        if (changed.indexOf(pseudo) < 0) changed.push(pseudo);
      });
      var boxes = [me].concat(myOldPseudos());
      var seen = loadJson('pm_seen', []);
      var seenSet = {};
      seen.forEach(function (x) { seenSet[x] = true; });
      var seenChanged = false;
      for (var b = 0; b < boxes.length; b++) {
        var boxPseudo = boxes[b];
        var box = await getJson('inbox/' + boxPseudo);
        if (box == null || !box.msgs) continue;
        for (var i = 0; i < box.msgs.length; i++) {
          var m = box.msgs[i];
          if (!m || !m.id || !m.from) continue;
          if (seenSet[m.id]) continue;
          if (boxes.indexOf(m.from) >= 0) {
            seenSet[m.id] = true; seenChanged = true; continue;
          }
          var isControl = m.ctl === 'seen';
          var threadPseudo = threadPseudoFor(m.from);
          // Dedup par id dans l'historique local aussi.
          if (loadThread(threadPseudo).some(function (lm) {
            return lm.id === m.id;
          })) {
            seenSet[m.id] = true; seenChanged = true; continue;
          }
          var processed = true;
          try {
            var senderPub = storage.get('pm_pub_' + m.from) || '';
            var knownThread = loadConvs().some(function (c) {
              return c.pseudo === m.from;
            }) || loadThread(m.from).length > 0;
            if (!senderPub || !knownThread) {
              var lookedUp = await lookupPublicKey(m.from, false);
              if (lookedUp) senderPub = lookedUp;
            }
            if (!senderPub) {
              processed = false;
            } else {
              threadPseudo = threadPseudoFor(m.from);
              var text;
              try {
                text = await open(m, identity().priv, senderPub,
                  aad(m.from, boxPseudo, m.id, m.date));
              } catch (eOpen) {
                var fresh = await lookupPublicKey(m.from, false);
                if (!fresh || fresh === senderPub) throw eOpen;
                text = await open(m, identity().priv, fresh,
                  aad(m.from, boxPseudo, m.id, m.date));
              }
              var isOpen = threadPseudo === openPseudo;
              var seenReceipt = parseSeen(text);
              if (seenReceipt) {
                if (!seenReceipt.invalid
                    && markSeenUpTo(threadPseudo, seenReceipt.date)
                    && receiptUpdates.indexOf(threadPseudo) < 0) {
                  receiptUpdates.push(threadPseudo);
                }
              } else {
                var manifest = parseMediaManifest(text);
                if (manifest && !manifest.invalid) {
                  var data;
                  try {
                    data = await fetchMedia(m.from, manifest.kind,
                      m.id, manifest.chunks, manifest.bytes, m.date,
                      boxPseudo);
                  } catch (eMedia) {
                    if (eMedia.name === 'WifiError') {
                      processed = false;
                      data = null;
                    } else {
                      throw eMedia;
                    }
                  }
                  if (data != null) {
                    addLocalMedia(threadPseudo, m.id, manifest.kind,
                      mediaDataUrl(manifest.kind, data),
                      manifest.dur, m.date, false, false);
                    touchConv(threadPseudo,
                      mediaPreview(manifest.kind), m.date,
                      isOpen ? 0 : 1, isOpen);
                    if (changed.indexOf(threadPseudo) < 0) {
                      changed.push(threadPseudo);
                    }
                  }
                } else if (manifest) {
                  throw new Error('manifeste média invalide');
                } else if (typeof text === 'string'
                    && text.charCodeAt(0) === 1) {
                  // Contrôle inconnu : jamais affiché.
                } else {
                  addLocalMessage(threadPseudo, m.id, text, m.date,
                    false, false);
                  touchConv(threadPseudo, text, m.date,
                    isOpen ? 0 : 1, isOpen);
                  if (changed.indexOf(threadPseudo) < 0) {
                    changed.push(threadPseudo);
                  }
                }
              }
            }
          } catch (e) {
            if (e.keyChanged) {
              // Vrai message gardé en attente sans bloquer les
              // suivants ; accusé de contrôle jeté et acquitté.
              queueKeyChangedPrompt(e.keyChanged);
              var kcIds = loadJson('pm_unreadable_kc', []);
              if (kcIds.indexOf(m.id) < 0) {
                kcIds.push(m.id);
                saveJson('pm_unreadable_kc', kcIds.slice(-100));
              }
              processed = isControl;
            } else if (e.name === 'WifiError') {
              processed = false; // réseau/annuaire : réessai
            } else if (isControl) {
              // Accuse illisible : jete et acquitte en silence,
              // jamais de bulle ni de reponse (anti-boucle 2.9).
              processed = true;
            } else {
              // Vrai message illisible : GARDE en attente, jamais
              // acquitte ni jete en silence, interface prevenu.
              // Exception : deja vu en attente de changement de
              // cle puis toujours illisible apres acceptation =
              // definitivement illisible, acquitte (avec alerte,
              // pas en silence) pour ne pas bloquer la boite.
              queueUnreadablePrompt(m.from);
              var kcSeen = loadJson('pm_unreadable_kc', []);
              processed = kcSeen.indexOf(m.id) >= 0;
            }
          }
          if (processed) {
            seenSet[m.id] = true;
            seenChanged = true;
          }
        }
      }
      if (seenChanged) {
        var ids = Object.keys(seenSet).slice(-500);
        saveJson('pm_seen', ids);
        for (var a = 0; a < boxes.length; a++) {
          try {
            await putJson('ack/' + boxes[a], { ids: ids.slice(-100) });
          } catch (e) {}
        }
      }
      return changed;
    }

    // ---------- Amis (feat=4, miroir de Wifi.java 2.8) ----------
    // Demandes dans friends/<destinataire> : enveloppes chiffrees
    // et signees (seal, AAD id prefixe "friend-"), clair JSON
    // {v,type,from,to,date,name}. Types friend_request /
    // friend_accept / friend_refuse. Anti-spam : boite 20 max, une
    // demande en attente par expediteur, expiration 30 jours,
    // signatures invalides jetees, refus = silence 30 jours,
    // envoi 10 demandes/jour max et 24 h de pause apres un refus.
    // Recherche par nom : index find/index {users:[{p,n,at}]}
    // (pseudo + nom, deja publics dans dir), 200 profils max,
    // chaque resultat reverifie dans l'annuaire.
    function friendsState() {
      var state = loadJson('pm_friends', {}) || {};
      var me = myPseudo();
      var owner = state.owner || '';
      if (!me || (owner && owner !== me
          && resolveLocalAlias(owner) !== me)) {
        return { owner: me || '' };
      }
      state.owner = me;
      return state;
    }
    function saveFriendsState(state) {
      state.owner = myPseudo();
      saveJson('pm_friends', state);
    }
    function friendSection(state, key) {
      if (!state[key] || typeof state[key] !== 'object') state[key] = {};
      return state[key];
    }
    function friendList(sectionKey, stateName) {
      var section = friendSection(friendsState(), sectionKey);
      return Object.keys(section).map(function (pseudo) {
        var o = section[pseudo] || {};
        var name = cleanDisplayName(o.name)
          || contactProfile(pseudo).name;
        return {
          pseudo: pseudo, name: name,
          date: o.date || 0, state: stateName
        };
      }).sort(function (a, b) {
        return (a.name || a.pseudo).localeCompare(b.name || b.pseudo);
      });
    }
    function friends() { return friendList('friends', 'friend'); }
    function incomingFriendRequests() {
      return friendList('incoming', 'incoming');
    }
    function outgoingFriendRequests() {
      return friendList('outgoing', 'outgoing');
    }
    function pendingFriendCount() {
      return incomingFriendRequests().length;
    }
    function friendStateFor(pseudo) {
      var state = friendsState();
      if (friendSection(state, 'friends')[pseudo]) return 'friend';
      if (friendSection(state, 'incoming')[pseudo]) return 'incoming';
      if (friendSection(state, 'outgoing')[pseudo]) return 'outgoing';
      return '';
    }
    function normalizeSearch(raw) {
      return String(raw || '').trim().toLowerCase()
        .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
        .replace(/\s+/g, ' ');
    }
    async function publishSearchIndex(force) {
      try {
        var me = myPseudo();
        if (!me) return;
        var last = parseInt(storage.get('pm_find_index_at') || '0', 10);
        if (!force && Date.now() - last < 24 * 60 * 60 * 1000) return;
        for (var attempt = 0; attempt < 3; attempt++) {
          var index = await getJson('find/index');
          var users = (index && index.users) || [];
          var byPseudo = {};
          var cutoff = Date.now() - 180 * 24 * 60 * 60 * 1000;
          users.forEach(function (u) {
            if (!u) return;
            var p = normalizePseudo(u.p || '');
            if (!p || p === me || (u.at || 0) < cutoff) return;
            byPseudo[p] = u;
          });
          byPseudo[me] = {
            p: me, n: myProfile().name, at: Date.now()
          };
          var list = Object.keys(byPseudo).map(function (p) {
            return byPseudo[p];
          }).sort(function (a, b) { return (b.at || 0) - (a.at || 0); })
            .slice(0, 200);
          await putJson('find/index', { v: 1, users: list });
          var verify = await getJson('find/index');
          var present = verify && (verify.users || []).some(function (u) {
            return u && u.p === me;
          });
          if (present) {
            storage.set('pm_find_index_at', String(Date.now()));
            return;
          }
        }
      } catch (e) {}
    }
    async function searchProfiles(rawQuery) {
      var query = String(rawQuery || '').trim();
      var needle = normalizeSearch(query.replace(/@/g, ''));
      if (needle.length < 2) return [];
      var me = myPseudo();
      var candidates = [];
      var addCandidate = function (p) {
        if (p && candidates.indexOf(p) < 0) candidates.push(p);
      };
      var exact = normalizePseudo(query);
      if (!validatePseudo(exact)) addCandidate(exact);
      try {
        var index = await getJson('find/index');
        ((index && index.users) || []).forEach(function (u) {
          if (!u) return;
          var p = normalizePseudo(u.p || '');
          if (p && (p.indexOf(needle) >= 0
              || normalizeSearch(u.n).indexOf(needle) >= 0)) {
            addCandidate(p);
          }
        });
      } catch (e) {}
      loadConvs().forEach(function (c) {
        if (c.pseudo.indexOf(needle) >= 0
            || normalizeSearch(contactProfile(c.pseudo).name)
              .indexOf(needle) >= 0) {
          addCandidate(c.pseudo);
        }
      });
      friends().forEach(function (f) {
        if (f.pseudo.indexOf(needle) >= 0
            || normalizeSearch(f.name).indexOf(needle) >= 0) {
          addCandidate(f.pseudo);
        }
      });
      var out = [], done = {};
      for (var i = 0; i < candidates.length && out.length < 20; i++) {
        var candidate = candidates[i];
        var resolved;
        try {
          resolved = await resolveDestination(candidate);
        } catch (e) { continue; }
        if (!resolved.entry) continue;
        var real = resolved.pseudo;
        if (real === me || done[real]) continue;
        var name = cleanDisplayName(resolved.entry.name);
        var matches = real.indexOf(needle) >= 0
          || candidate.indexOf(needle) >= 0
          || normalizeSearch(name).indexOf(needle) >= 0
          || exact === candidate;
        if (!matches) continue;
        cacheContactProfile(real, resolved.entry);
        done[real] = true;
        out.push({
          pseudo: real, name: name, date: 0,
          state: friendStateFor(real)
        });
      }
      return out;
    }
    async function sendFriendEnvelope(to, type) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      await assertOwnIdentityCurrent();
      var resolved = await resolveDestination(to);
      if (!resolved.entry) {
        throw WifiError('Le pseudo @' + to + ' n\'existe pas encore. '
          + 'Demande-lui d\'ouvrir Pixel Messages et de créer son pseudo.');
      }
      var real = resolved.pseudo;
      var pub = resolved.entry.pub || '';
      if (!pub) {
        throw WifiError('Le profil de @' + to
          + ' est incomplet sur le serveur.');
      }
      cacheContactProfile(real, resolved.entry);
      var id = (typeof crypto !== 'undefined' && crypto.randomUUID)
        ? crypto.randomUUID()
        : 'friend-' + Date.now() + '-'
          + Math.random().toString(36).slice(2);
      var date = Date.now();
      var plain = JSON.stringify({
        v: 1, type: type, from: me, to: real, date: date,
        name: myProfile().name
      });
      var sealed = await seal(plain, pub, identity().priv,
        aad(me, real, 'friend-' + id, date));
      var envelope = {
        id: id, from: me, to: real, date: date,
        wk: sealed.wk, iv: sealed.iv, ct: sealed.ct,
        mac: sealed.mac, sig: sealed.sig
      };
      for (var attempt = 0; attempt < 3; attempt++) {
        var box = await getJson('friends/' + real);
        var reqs = (box && box.reqs) || [];
        var cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
        var alreadyThere = false;
        var kept = reqs.filter(function (e) {
          if (!e) return false;
          if (e.id === id) alreadyThere = true;
          if ((e.date || 0) < cutoff) return false;
          if (type === 'friend_request' && e.from === me) return false;
          return true;
        });
        if (!alreadyThere) {
          if (kept.length >= 20) {
            throw WifiError('@' + real + ' a déjà beaucoup de '
              + 'demandes en attente. Réessaie plus tard.');
          }
          kept.push(envelope);
        }
        await putJson('friends/' + real, { v: 1, reqs: kept });
        var verify = await getJson('friends/' + real);
        var present = verify && (verify.reqs || []).some(function (e) {
          return e && e.id === id;
        });
        if (present) return;
      }
      throw WifiError('Demande impossible pour le moment, réessaie.');
    }
    async function sendFriendRequest(rawTo) {
      var to = normalizePseudo(rawTo);
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      if (to === me) {
        throw WifiError('Tu ne peux pas t\'ajouter toi-même.');
      }
      var state = friendsState();
      if (friendSection(state, 'friends')[to]) {
        throw WifiError('@' + to + ' est déjà ton ami.');
      }
      if (friendSection(state, 'incoming')[to]) {
        await respondFriendRequest(to, true);
        return;
      }
      if (friendSection(state, 'outgoing')[to]) {
        throw WifiError('Demande déjà envoyée à @' + to + '.');
      }
      var refusedAt = friendSection(state, 'refusedBy')[to] || 0;
      if (refusedAt && Date.now() - refusedAt < 24 * 60 * 60 * 1000) {
        throw WifiError('@' + to + ' a refusé ta demande récemment. '
          + 'Attends demain pour réessayer.');
      }
      var day = new Date().toISOString().slice(0, 10);
      var sentToday = storage.get('pm_friend_day') === day
        ? parseInt(storage.get('pm_friend_count') || '0', 10) : 0;
      if (sentToday >= 10) {
        throw WifiError('Maximum 10 demandes d\'ami par jour, pour '
          + 'éviter le spam. Réessaie demain.');
      }
      await sendFriendEnvelope(to, 'friend_request');
      var real = resolveLocalAlias(to);
      friendSection(state, 'outgoing')[real] = {
        date: Date.now(), name: contactProfile(real).name
      };
      saveFriendsState(state);
      storage.set('pm_friend_day', day);
      storage.set('pm_friend_count', String(sentToday + 1));
    }
    async function respondFriendRequest(pseudo, accept) {
      await sendFriendEnvelope(pseudo,
        accept ? 'friend_accept' : 'friend_refuse');
      var state = friendsState();
      var incoming = friendSection(state, 'incoming')[pseudo] || {};
      delete friendSection(state, 'incoming')[pseudo];
      if (accept) {
        friendSection(state, 'friends')[pseudo] = {
          date: Date.now(), name: incoming.name || ''
        };
        delete friendSection(state, 'outgoing')[pseudo];
      } else {
        friendSection(state, 'refused')[pseudo] = Date.now();
      }
      saveFriendsState(state);
    }
    async function fetchFriendRequests() {
      var me = myPseudo();
      if (!me) return false;
      await assertOwnIdentityCurrent();
      var changed = false;
      var boxes = [me].concat(myOldPseudos());
      for (var b = 0; b < boxes.length; b++) {
        var boxPseudo = boxes[b];
        try {
          var box = await getJson('friends/' + boxPseudo);
          var reqs = (box && box.reqs) || [];
          if (!reqs.length) continue;
          var kept = [];
          var state = friendsState();
          var now = Date.now();
          for (var i = 0; i < reqs.length; i++) {
            var e = reqs[i];
            if (!e) continue;
            var id = e.id || '';
            var from = normalizePseudo(e.from || '');
            var to = normalizePseudo(e.to || '');
            var date = e.date || 0;
            if (!id || !from || from === me
                || (to !== me && to !== boxPseudo)
                || date < now - 30 * 24 * 60 * 60 * 1000
                || date > now + 24 * 60 * 60 * 1000) {
              continue;
            }
            var plain;
            try {
              var sender = await resolveDestination(from);
              if (!sender.entry) { kept.push(e); continue; }
              var senderPub = sender.entry.pub || '';
              if (!senderPub) continue;
              var text = await open(
                { wk: e.wk, iv: e.iv, ct: e.ct, mac: e.mac, sig: e.sig },
                identity().priv, senderPub,
                aad(from, to, 'friend-' + id, date));
              plain = JSON.parse(text);
            } catch (invalid) {
              // Illisible (expediteur perime...) : enveloppe
              // GARDEE, jamais purgee en silence.
              queueUnreadablePrompt(from);
              kept.push(e);
              continue;
            }
            if (plain.from !== from || plain.to !== to) continue;
            var name = cleanDisplayName(plain.name);
            if (plain.type === 'friend_request') {
              var refusedAt = friendSection(state, 'refused')[from] || 0;
              var silenced = refusedAt
                && now - refusedAt < 30 * 24 * 60 * 60 * 1000;
              if (!silenced
                  && !friendSection(state, 'friends')[from]
                  && !friendSection(state, 'incoming')[from]) {
                friendSection(state, 'incoming')[from] = {
                  id: id, date: date, name: name
                };
                changed = true;
              }
            } else if (plain.type === 'friend_accept') {
              if (!friendSection(state, 'friends')[from]) {
                friendSection(state, 'friends')[from] = {
                  date: date, name: name
                };
                changed = true;
              }
              if (friendSection(state, 'outgoing')[from]) {
                delete friendSection(state, 'outgoing')[from];
                changed = true;
              }
              delete friendSection(state, 'incoming')[from];
            } else if (plain.type === 'friend_refuse') {
              if (friendSection(state, 'outgoing')[from]) {
                delete friendSection(state, 'outgoing')[from];
                friendSection(state, 'refusedBy')[from] = now;
                changed = true;
              }
            }
          }
          saveFriendsState(state);
          if (kept.length !== reqs.length) {
            try {
              await putJson('friends/' + boxPseudo,
                { v: 1, reqs: kept });
            } catch (ignored) {}
          }
        } catch (ignored) {}
      }
      return changed;
    }

    return {
      myPseudo: myPseudo,
      hasIdentity: function () { return !!myPseudo(); },
      register: register,
      login: login,
      changePseudo: changePseudo,
      changeCode: changeCode,
      logout: logout,
      oldPseudo: function () { return storage.get('pm_old_pseudo') || null; },
      localAlias: resolveLocalAlias,
      resolvePseudo: async function (pseudo) {
        var resolved = await resolveDestination(pseudo);
        return resolved.entry == null ? null : resolved.pseudo;
      },
      lookupPublicKey: lookupPublicKey,
      pseudoExists: async function (pseudo) {
        return (await getJson('dir/' + pseudo)) != null;
      },
      myProfile: myProfile,
      contactProfile: contactProfile,
      refreshContactProfile: refreshContactProfile,
      syncMyProfileOnLaunch: syncMyProfileOnLaunch,
      setDisplayName: setDisplayName,
      setAvatar: setAvatar,
      removeAvatar: removeAvatar,
      checkAcks: checkAcks,
      sendSeen: sendSeen,
      drainReceiptUpdates: drainReceiptUpdates,
      drainKeyChangedPrompts: drainKeyChangedPrompts,
      drainUnreadablePrompts: drainUnreadablePrompts,
      assertOwnIdentityCurrent: assertOwnIdentityCurrent,
      cleanupUnreadablePlaceholders: cleanupUnreadablePlaceholders,
      refreshDirectoryIfNeeded: refreshDirectoryIfNeeded,
      loadConvs: loadConvs,
      touchConv: touchConv,
      loadThread: loadThread,
      addLocalMessage: addLocalMessage,
      addLocalMedia: addLocalMedia,
      markSent: markSent,
      pendingMessages: pendingMessages,
      pendingMediaMessages: pendingMediaMessages,
      sendMessage: sendMessage,
      sendMedia: sendMedia,
      fetchMedia: fetchMedia,
      receiveMessages: receiveMessages,
      friends: friends,
      incomingFriendRequests: incomingFriendRequests,
      outgoingFriendRequests: outgoingFriendRequests,
      pendingFriendCount: pendingFriendCount,
      friendStateFor: friendStateFor,
      searchProfiles: searchProfiles,
      sendFriendRequest: sendFriendRequest,
      respondFriendRequest: respondFriendRequest,
      fetchFriendRequests: fetchFriendRequests,
      publishSearchIndex: publishSearchIndex
    };
  }

  var api = {
    WifiError: WifiError,
    normalizePseudo: normalizePseudo,
    validatePseudo: validatePseudo,
    validateCode: validateCode,
    createClient: createClient,
    MAX_TEXT_LENGTH: MAX_TEXT_LENGTH,
    MEDIA_CHUNK_CHARS: MEDIA_CHUNK_CHARS,
    MEDIA_MAX_CHUNKS: MEDIA_MAX_CHUNKS,
    MEDIA_MAX_BYTES: MEDIA_MAX_BYTES,
    parseMediaManifest: parseMediaManifest,
    parseSeen: parseSeen,
    cleanDisplayName: cleanDisplayName,
    cleanAvatar: cleanAvatar,
    FEAT: FEAT,
    DISPLAY_NAME_MAX: DISPLAY_NAME_MAX,
    AVATAR_MAX_B64: AVATAR_MAX_B64,
    mediaPreview: mediaPreview,
    mediaDataUrl: mediaDataUrl,
    dataUrlBytes: dataUrlBytes,
    _crypto: {
      generateKeyPair: generateKeyPair, seal: seal, open: open,
      aad: aad, pbkdf2: pbkdf2, b64: b64, unb64: unb64
    }
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.PixelMessagesWifi = api;
})(typeof window !== 'undefined' ? window : globalThis);
