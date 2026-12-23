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
//   inbox/<pseudo>  boîte {v,msgs:[{id,from,to,date,dev?,fromDev?,
//                     ctl?,wk,iv,ct,mac,sig}]} (feat:5 multi-appareils :
//                     une copie par appareil destinataire, dev =
//                     appareil destinataire, fromDev = expéditeur ;
//                     sans dev = appareil principal historique ;
//                     ctl:sync = copie de synchro vers mes autres
//                     appareils, SYNC1/FRIENDSYNC1 en clair chiffré)
//   ack/<pseudo>    {ids:["<id>@<deviceId>", ...]} (accusé Reçu)
//   media/<dest>/<id>/<deviceId>/<i>  morceaux MEDIA1 chiffrés
//                     (chemin legacy media/<dest>/<id>/<i> pour
//                     l'appareil principal)
//   dir/<numero>    alias {aliasTo:<pseudo>} si numéro lié ;
//                     identifiant téléphone = chiffres internationaux
//                     sans + ; phone en clair seulement si phoneShow
//   stories/<owner> index {v:1,items:[{id,kind,mime,date,exp,
//                     chunks,bytes,dur,keys}]} (feat:6, 24 h,
//                     5 actives max/auteur, 720 Ko max, vidéo
//                     30 s max ; keys[destinataire] = une clé de
//                     session scellée par appareil feat>=6)
//   storymedia/<owner>/<id>/<i> morceau chiffré {v:1,id,from,
//                     date,iv,ct,mac,sig} (session 64 octets,
//                     AES-128-CBC + HMAC + signature auteur,
//                     AAD owner|story|id|i|date)
// Demandes de messages (feat:6, état LOCAL pm_msg_requests,
// aucun changement filaire pour l'expéditeur) : un inconnu
// (ni ami, ni contact/conversation déjà acceptée, ni personne
// à qui j'ai écrit) n'ouvre pas de discussion normale. Ses
// 10 premiers messages max vont dans « Demandes de message »
// (Amis) ; au-delà, contenu jeté sans stockage (accusé
// technique seulement, pour purger la boîte, jamais de Vu).
// Accepter déplace l'historique en discussion normale,
// Ignorer supprime + silence 30 jours, Bloquer supprime et
// empêche durablement messages/demandes d'ami/stories.
// Acceptation/refus/blocage sont synchronisés à mes autres
// appareils par copie ctl:sync \u0001MSGSYNC1|{...}.
// Appels audio WebRTC (feat:7) : chaque appareil de
// dir/<pseudo>.devices[] publie calls (bool), platform
// ("ios"/"web" ici, "android" côté Android), sdk (0 web) et
// os (résumé userAgent/platform). Signalisation chiffrée de
// bout en bout dans la boîte normale, jamais affichée :
//   \u0001CALL1|{v:1,id,kind:"offer|answer|decline|end|busy",
//   sdp?,ts,fromDev?} (ctl:"call", une copie par appareil
//   destinataire feat>=7 compatible appels, ou l'appareil
//   fromDev pour answer/decline/end/busy ; offre expirée
//   après 60 s ignorée). SDP non-trickle (ICE complet,
//   STUN stun:stun.cloudflare.com:3478, pas de TURN : certains
//   réseaux NAT symétriques ne connecteront pas).
// Appels audio natifs-relais (feat:9, CALL2) : pour les
// appareils sans WebRTC (Android 4.4.4/5 natif) ou sans
// WebRTC côté web. devices[] publie en plus acalls (bool :
// capable relais). Si les deux côtés ont WebRTC, CALL1
// inchangé ; sinon, si le contact a un appareil acalls
// feat>=9, signalisation E2E dans la boîte normale, jamais
// affichée : \u0001CALL2|{v:2,id,kind:"offer|answer|decline|
// end|busy",ts,fromDev,media:"audio",key,relay} (key =
// base64 32 octets et relay = 32 hex, seulement dans
// l'offer, offre expirée après 60 s). Média chiffré
// AES-256-CTR déposé dans le même namespace, Cloudflare
// primaire seulement (pas de miroir Mantle) :
// call/<relay>/a (appelant) et call/<relay>/b (appelé),
// POST {seq,chunks:[{s,d base64}]} fenêtre des ~10 derniers
// chunks de 100 ms mu-law G.711 8 kHz mono (800 octets),
// GET du côté opposé, DELETE de son côté en fin d'appel.
// IV CTR : seq uint64 BE sur 8 octets + 8 octets dont le
// dernier vaut 0 côté a, 1 côté b. Vidéo : WebRTC seulement.
// Manifeste média (texte chiffré, boîte normale) :
//   \u0001MEDIA1|<photo|voice>|<id>|<morceaux>|<octets>|<durée s>
// Accusé Vu (texte chiffré, boîte normale, id propre aléatoire) :
//   \u0001SEEN1|<id du dernier message vu>|<date ms du message vu>
//   Envoyé seulement si dir/<contact>.feat >= 2, sinon l'ancienne
//   version afficherait le texte de contrôle comme un message.
// Chiffrement : RSA 2048, clé de session 64 octets chiffrée en
// RSA PKCS#1 v1.5, AES-128-CBC, HMAC-SHA256, signature SHA256withRSA,
// mot de passe en PBKDF2-HMAC-SHA256 (60 000 itérations).
// WebCrypto ne sait pas chiffrer en RSA PKCS#1 v1.5 (OAEP seulement) :
// cette partie est faite ici en JS pur (BigInt + parsing DER), le
// reste passe par WebCrypto. Aucune librairie externe, aucun CDN.
// L'identifiant du bucket est embarqué comme dans l'APK Android :
// limite assumée et documentée (le contenu reste chiffré).
(function (global) {
  'use strict';

  var BASE = 'https://prototype-alex.contact-alexlebg.workers.dev/v2/pixel-messages-93bf60873222edb8175d2c52f1dd19c5/';
  var LEGACY_BASE = 'https://mantledb.sh/v2/pixel-messages-93bf60873222edb8175d2c52f1dd19c5/';
  var MAX_BOX_MESSAGES = 12;
  var MAX_BOX_BYTES = 48000;
  var MAX_TEXT_LENGTH = 1000;
  var PBKDF2_ITERATIONS = 60000;
  // Protocole MEDIA1 (identique à Wifi.java) : fichier encodé base64,
  // découpé en segments de 40 000 caractères, chaque segment chiffré
  // par seal() avec AAD from|to|<id>-<i>|date, déposé dans
  // media/<destinataire>/<id>/<i>. Max 8 morceaux (~240 Ko).
  var MEDIA_CHUNK_CHARS = 40000;
  var MEDIA_MAX_CHUNKS = 8;
  var MEDIA_MAX_BYTES = 240 * 1024;
  // feat:6 = stories 24 h + demandes de messages des inconnus.
  // feat:7 = appels audio WebRTC (CALL1 + capacités par
  // appareil dans devices[]). feat:8 = groupes côté Android
  // (pas ici). feat:9 = appels audio natifs-relais CALL2
  // (acalls dans devices[]). SEEN1 inchangé : envoyé dès que
  // le contact a feat >= 2 ; stories toujours scellées pour
  // les appareils feat>=6 (STORY_FEAT), pas seulement feat:9.
  var FEAT = 9;
  var STORY_FEAT = 6;
  var CALL_FEAT = 7;
  var ACALL_FEAT = 9; // appels audio relais CALL2 / acalls
  var CALL_OFFER_TTL_MS = 60000; // offre plus vieille : ignorée
  var CALL_SDP_MAX = 30000;
  // Stories (protocole commun Android/PWA, exact) : fichier
  // 720*1024 octets max, base64 découpé en segments de
  // 40 000 caractères, 24 morceaux max (donc ~720 000 octets
  // utiles), vidéo 30 s max, 5 stories actives max par auteur,
  // expiration date + 24 h.
  var STORY_MAX_BYTES = 720 * 1024;
  var STORY_CHUNK_CHARS = 40000;
  var STORY_MAX_CHUNKS = 24;
  var STORY_MAX_ACTIVE = 5;
  var STORY_TTL_MS = 24 * 60 * 60 * 1000;
  var STORY_VIDEO_MAX_SEC = 30;
  // Demandes de messages : 10 messages max par expéditeur
  // inconnu avant acceptation ; ignorer = silence 30 jours.
  var MSG_REQUEST_MAX = 10;
  var MSG_REFUSE_SILENCE_MS = 30 * 24 * 60 * 60 * 1000;
  var MAX_DEVICES = 5;
  var MAX_REDIRECTS = 3; // sauts movedTo suivis au maximum
  var DISPLAY_NAME_MAX = 40;
  var AVATAR_MAX_B64 = 20000;
  var PROFILE_REFRESH_MS = 300000; // throttle GET dir/<contact>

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
    if (/^[0-9]/.test(pseudo)) {
      return 'Le pseudo ne peut pas commencer par un chiffre '
        + '(réservé aux numéros de téléphone).';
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
  // ---------- Numéro de téléphone comme identifiant ----------
  // Identifiant téléphone = chiffres internationaux sans +
  // (ex. 33612345678). Un pseudo ne commence jamais par un
  // chiffre : aucune ambiguïté entre les deux.
  function isPhoneId(id) {
    return typeof id === 'string' && /^[1-9][0-9]{7,14}$/.test(id);
  }
  function normalizePhone(raw) {
    if (raw == null) return '';
    var t = String(raw).trim();
    var plus = t.charAt(0) === '+';
    var digits = t.replace(/[^0-9]/g, '');
    if (digits.indexOf('00') === 0) digits = digits.substring(2);
    else if (!plus && digits.charAt(0) === '0' && digits.length === 10) {
      digits = '33' + digits.substring(1); // numéro français
    }
    return isPhoneId(digits) ? digits : '';
  }
  function looksLikePhone(raw) {
    if (raw == null) return false;
    var t = String(raw).trim();
    if (t.charAt(0) === '@') return false;
    if (!/^[+0-9][0-9 .()\-]*$/.test(t)) return false;
    return normalizePhone(t).length > 0;
  }
  function normalizeIdentifier(raw) {
    if (looksLikePhone(raw)) return normalizePhone(raw);
    return normalizePseudo(raw);
  }
  function formatPhone(id) {
    if (!isPhoneId(id)) return '@' + id;
    if (id.indexOf('33') === 0 && id.length === 11) {
      return '+33 ' + id.substring(2, 3) + ' ' + id.substring(3, 5)
        + ' ' + id.substring(5, 7) + ' ' + id.substring(7, 9)
        + ' ' + id.substring(9, 11);
    }
    return '+' + id;
  }
  function displayId(id) {
    return isPhoneId(id) ? formatPhone(id) : '@' + id;
  }
  function validateIdentifier(id) {
    if (isPhoneId(id)) return null;
    return validatePseudo(id);
  }
  // Mot de passe Messages (création / changement) : lettres,
  // chiffres et symboles, 8 caractères minimum. Les anciens
  // comptes à code numérique gardent leur code actuel comme mot
  // de passe à la connexion (même hash PBKDF2, aucun contrôle de
  // format au login).
  function validatePassword(password) {
    if (!password || password.length < 8) {
      return 'Le mot de passe doit faire au moins 8 caractères '
        + '(lettres, chiffres et symboles acceptés).';
    }
    if (password.length > 128) {
      return 'Le mot de passe doit faire 128 caractères maximum.';
    }
    return null;
  }
  // Ancien code numérique : conservé pour compatibilité des
  // appels existants, plus utilisé par l'UI.
  function validateCode(code) {
    if (!code || code.length < 4 || code.length > 12) {
      return 'L\'ancien code secret doit faire entre 4 et 12 chiffres (6 ou plus, c\'est mieux).';
    }
    if (!/^[0-9]+$/.test(code)) return 'L\'ancien code secret : chiffres uniquement.';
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
      feat: (feat > 0) ? feat : 0,
      // Numéro en clair seulement si affichage explicite choisi.
      phone: (entry.phoneShow && isPhoneId(entry.phone || ''))
        ? entry.phone : ''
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
  // ---------- Appels audio/video WebRTC (feat:7) ----------
  // Video = capacite separee devices[].video + media:"video"
  // dans CALL1 (absent = audio, compat anciennes versions),
  // pas un nouveau feat (feat:8 = groupes cote Android).
  // Capacités de CET appareil, publiées dans devices[] :
  // calls=true si RTCPeerConnection + getUserMedia sont là
  // (ils n'existent qu'en contexte sécurisé : https, ou le
  // schéma custom localhost de l'appli iOS native ; un http
  // non sécurisé explicite force calls=false), platform
  // "ios" si iOS sinon "web", sdk=0, os = résumé court du
  // userAgent/platform. env injectable pour les tests.
  function detectCallCaps(env) {
    env = env || {};
    var nav = env.navigator
      || (typeof global !== 'undefined' ? global.navigator : null)
      || {};
    var ua = String(nav.userAgent || '');
    var isIos = /iPhone|iPad|iPod/.test(ua)
      || (nav.platform === 'MacIntel' && nav.maxTouchPoints > 1);
    var rtc = ('RTCPeerConnection' in env) ? env.RTCPeerConnection
      : (typeof global !== 'undefined'
        ? global.RTCPeerConnection : undefined);
    var secure = ('isSecureContext' in env) ? env.isSecureContext
      : (typeof global !== 'undefined'
        ? global.isSecureContext : undefined);
    var protocol = env.locationProtocol
      || (typeof global !== 'undefined' && global.location
        ? global.location.protocol : '');
    var mic = !!(nav.mediaDevices
      && typeof nav.mediaDevices.getUserMedia === 'function');
    var insecureHttp = secure === false && protocol === 'http:';
    var calls = !!rtc && mic && !insecureHttp;
    // Relais CALL2 (feat:9) : pas besoin de WebRTC, il faut
    // micro + AudioContext (capture/lecture mu-law) +
    // WebCrypto AES-CTR. Web/iPhone/PC le publient donc
    // acalls=true même si RTCPeerConnection est absent.
    var audioCtx = ('AudioContext' in env) ? env.AudioContext
      : (typeof global !== 'undefined'
        ? (global.AudioContext || global.webkitAudioContext)
        : undefined);
    var subtle = ('subtle' in env) ? env.subtle
      : (typeof global !== 'undefined' && global.crypto
        ? global.crypto.subtle : undefined);
    var acalls = mic && !!audioCtx && !!subtle && !insecureHttp;
    var os = '';
    var m;
    if (isIos) {
      m = ua.match(/OS (\d+)[_.](\d+)/);
      os = 'iOS' + (m ? ' ' + m[1] + '.' + m[2] : '');
    } else if ((m = ua.match(/Android (\d+(?:\.\d+)?)/))) {
      os = 'Android ' + m[1];
    } else if ((m = ua.match(/Mac OS X (\d+)[_.](\d+)/))) {
      os = 'macOS ' + m[1] + '.' + m[2];
    } else if (/Windows/.test(ua)) {
      os = 'Windows';
    } else if (/Linux/.test(ua)) {
      os = 'Linux';
    }
    var browser = /Edg\//.test(ua) ? 'Edge'
      : /CriOS|Chrome\//.test(ua) ? 'Chrome'
      : /FxiOS|Firefox\//.test(ua) ? 'Firefox'
      : /Safari\//.test(ua) ? 'Safari' : '';
    os = (os + (browser ? ' ' + browser : '')).trim()
      || String(nav.platform || 'web');
    return {
      calls: calls,
      // Camera presente impossible a savoir sans permission :
      // video suit calls, un refus/absence de camera a
      // l'appel retombe en audio signale (answer media audio).
      video: calls,
      acalls: acalls,
      platform: isIos ? 'ios' : 'web',
      sdk: 0,
      os: os.replace(/[\u0000-\u001f\u007f]/g, ' ').substring(0, 60)
    };
  }
  // Capacités relues d'un appareil d'annuaire (champs bornés,
  // un ancien appareil sans ces champs donne calls=false).
  function cleanCallCaps(d) {
    d = d || {};
    var platform = String(d.platform || '').toLowerCase();
    if (!/^[a-z0-9_-]{1,16}$/.test(platform)) platform = '';
    var sdk = parseInt(d.sdk, 10);
    return {
      calls: d.calls === true,
      video: d.video === true,
      acalls: d.acalls === true,
      platform: platform,
      sdk: (sdk > 0 && sdk < 10000) ? sdk : 0,
      os: (typeof d.os === 'string')
        ? d.os.replace(/[\u0000-\u001f\u007f]/g, ' ')
          .trim().substring(0, 60)
        : ''
    };
  }
  // Un contact peut-il recevoir un appel ? canCall si au moins
  // un appareil feat>=7 publie calls=true. androidTooOld =
  // premier appareil Android < 6 (sdk < 23, ou os "Android
  // 4.4"…) : il ne pourra jamais appeler, même à jour.
  function callSupportForDevices(devices) {
    var list = (devices || []).map(function (d) {
      var caps = cleanCallCaps(d);
      return {
        id: d && d.id ? String(d.id) : '',
        feat: parseInt(d && d.feat, 10) || 0,
        calls: caps.calls, video: caps.video,
        acalls: caps.acalls,
        platform: caps.platform,
        sdk: caps.sdk, os: caps.os,
        name: (d && d.name) || ''
      };
    });
    var callDevices = list.filter(function (d) {
      return d.feat >= CALL_FEAT && d.calls;
    });
    var videoCallDevices = list.filter(function (d) {
      return d.feat >= CALL_FEAT && d.calls && d.video;
    });
    // Appareils joignables en audio relais CALL2 (feat>=9 +
    // acalls), y compris Android 4.4.4/5 natif sans WebRTC.
    var relayCallDevices = list.filter(function (d) {
      return d.feat >= ACALL_FEAT && d.acalls;
    });
    var androidTooOld = null;
    list.forEach(function (d) {
      if (androidTooOld || d.platform !== 'android') return;
      var m = /android\s+(\d+(?:\.\d+)?)/i.exec(d.os || '');
      var version = m ? parseFloat(m[1]) : 0;
      if ((d.sdk > 0 && d.sdk < 23)
          || (version > 0 && version < 6)) {
        androidTooOld = d;
      }
    });
    return {
      canCall: callDevices.length > 0,
      canVideoCall: videoCallDevices.length > 0,
      canRelayCall: relayCallDevices.length > 0,
      canAudioCall: callDevices.length > 0
        || relayCallDevices.length > 0,
      callDevices: callDevices,
      videoCallDevices: videoCallDevices,
      relayCallDevices: relayCallDevices,
      devices: list,
      androidTooOld: androidTooOld,
      hasAndroid: list.some(function (d) {
        return d.platform === 'android';
      }),
      hasIosOrWeb: list.some(function (d) {
        return d.platform === 'ios' || d.platform === 'web';
      }),
      maxFeat: list.reduce(function (a, d) {
        return Math.max(a, d.feat);
      }, 0)
    };
  }
  var CALL_KINDS = ['offer', 'answer', 'decline', 'end', 'busy'];
  // Signalisation d'appel : null si ce n'est pas un CALL1,
  // {invalid:true} si la forme est mauvaise (jamais affiché
  // dans les deux cas, comme tout texte commençant par \u0001).
  function parseCallSignal(text) {
    if (typeof text !== 'string'
        || text.indexOf('\u0001CALL1|') !== 0) {
      return null;
    }
    var obj;
    try { obj = JSON.parse(text.substring(7)); }
    catch (e) { return { invalid: true }; }
    if (!obj || obj.v !== 1
        || typeof obj.id !== 'string' || !obj.id
        || obj.id.length > 128
        || /[\u0000-\u001f\u007f]/.test(obj.id)
        || CALL_KINDS.indexOf(obj.kind) < 0
        || !(typeof obj.ts === 'number' && isFinite(obj.ts)
          && obj.ts > 0)) {
      return { invalid: true };
    }
    if (obj.media != null && obj.media !== 'audio'
        && obj.media !== 'video') {
      return { invalid: true };
    }
    var out = { v: 1, id: obj.id, kind: obj.kind, ts: obj.ts,
      media: obj.media === 'video' ? 'video' : 'audio' };
    if (obj.kind === 'offer' || obj.kind === 'answer') {
      if (typeof obj.sdp !== 'string' || !obj.sdp
          || obj.sdp.length > CALL_SDP_MAX) {
        return { invalid: true };
      }
      out.sdp = obj.sdp;
    }
    if (obj.fromDev != null) {
      if (typeof obj.fromDev !== 'string'
          || obj.fromDev.length > 128) {
        return { invalid: true };
      }
      if (obj.fromDev) out.fromDev = obj.fromDev;
    }
    return out;
  }
  function buildCallSignal(signal) {
    signal = signal || {};
    var obj = { v: 1, id: signal.id, kind: signal.kind };
    if (signal.sdp) obj.sdp = signal.sdp;
    obj.ts = signal.ts || Date.now();
    if (signal.fromDev) obj.fromDev = signal.fromDev;
    if (signal.media === 'video') obj.media = 'video';
    var text = '\u0001CALL1|' + JSON.stringify(obj);
    var parsed = parseCallSignal(text);
    if (!parsed || parsed.invalid) {
      throw WifiError('Signal d\'appel invalide.');
    }
    return text;
  }

  // ---------- Appels audio natifs-relais CALL2 (feat:9) ----------
  // Même règles que CALL1 (ami/contact accepté seulement,
  // bloqué/inconnu = silence, offre 60 s), transport média
  // différent : chunks mu-law chiffrés AES-256-CTR déposés
  // sur call/<relay>/a|b (voir en-tête du fichier).
  function parseCall2Signal(text) {
    if (typeof text !== 'string'
        || text.indexOf('\u0001CALL2|') !== 0) {
      return null;
    }
    var obj;
    try { obj = JSON.parse(text.substring(7)); }
    catch (e) { return { invalid: true }; }
    if (!obj || obj.v !== 2
        || typeof obj.id !== 'string' || !obj.id
        || obj.id.length > 128
        || /[\u0000-\u001f\u007f]/.test(obj.id)
        || CALL_KINDS.indexOf(obj.kind) < 0
        || !(typeof obj.ts === 'number' && isFinite(obj.ts)
          && obj.ts > 0)
        || (obj.media != null && obj.media !== 'audio')) {
      return { invalid: true };
    }
    var out = { v: 2, transport: 'relay', id: obj.id,
      kind: obj.kind, ts: obj.ts, media: 'audio' };
    if (obj.kind === 'offer') {
      // key (32 octets base64) + relay (32 hex) : offer seule.
      if (typeof obj.key !== 'string'
          || typeof obj.relay !== 'string'
          || !/^[0-9a-fA-F]{32}$/.test(obj.relay)) {
        return { invalid: true };
      }
      var keyBytes;
      try { keyBytes = unb64(obj.key); }
      catch (e2) { return { invalid: true }; }
      if (keyBytes.length !== 32) return { invalid: true };
      out.key = obj.key;
      out.relay = obj.relay.toLowerCase();
    } else if (obj.key != null || obj.relay != null) {
      return { invalid: true }; // jamais hors offer
    }
    if (obj.fromDev != null) {
      if (typeof obj.fromDev !== 'string'
          || obj.fromDev.length > 128) {
        return { invalid: true };
      }
      if (obj.fromDev) out.fromDev = obj.fromDev;
    }
    return out;
  }
  function buildCall2Signal(signal) {
    signal = signal || {};
    var obj = { v: 2, id: signal.id, kind: signal.kind,
      ts: signal.ts || Date.now(), media: 'audio' };
    if (signal.fromDev) obj.fromDev = signal.fromDev;
    if (signal.kind === 'offer') {
      obj.key = signal.key;
      obj.relay = signal.relay;
    }
    var text = '\u0001CALL2|' + JSON.stringify(obj);
    var parsed = parseCall2Signal(text);
    if (!parsed || parsed.invalid) {
      throw WifiError('Signal d\'appel relais invalide.');
    }
    return text;
  }
  // Secrets d'un appel relais sortant : clé AES-256 (base64,
  // envoyée seulement dans l'offer E2E) + id de relais
  // (32 hex, chemin call/<relay>/a|b).
  function newRelaySecrets() {
    var relayBytes = randomBytes(16);
    var relay = '';
    for (var i = 0; i < relayBytes.length; i++) {
      relay += ('0' + relayBytes[i].toString(16)).slice(-2);
    }
    return { key: b64(randomBytes(32)), relay: relay };
  }
  // Mu-law G.711 (algorithme classique, biais 0x84) :
  // encode PCM 16 bits -> octet, decode octet -> PCM 16
  // bits. Silence = 0xFF. Fonctions pures, testées contre
  // les vecteurs G.711 (tests/test-relay-calls.js).
  function muLawEncodeSample(pcm) {
    var sign = 0;
    if (pcm < 0) { sign = 0x80; pcm = -pcm; }
    if (pcm > 32635) pcm = 32635;
    pcm += 0x84;
    var v = pcm >> 7, exponent = 0;
    while (v > 1) { v >>= 1; exponent++; }
    if (exponent > 7) exponent = 7;
    var mantissa = (pcm >> (exponent + 3)) & 0x0f;
    return (~(sign | (exponent << 4) | mantissa)) & 0xff;
  }
  function muLawDecodeSample(code) {
    var u = (~code) & 0xff;
    var sign = u & 0x80;
    var exponent = (u >> 4) & 0x07;
    var mantissa = u & 0x0f;
    var t = ((mantissa << 3) + 0x84) << exponent;
    return sign ? (0x84 - t) : (t - 0x84);
  }
  // Float [-1,1] -> mu-law (800 échantillons = chunk 100 ms
  // à 8 kHz) et inverse (échelle /32768).
  function muLawEncode(samples) {
    var out = new Uint8Array(samples.length);
    for (var i = 0; i < samples.length; i++) {
      var v = samples[i];
      if (!(v >= -1)) v = -1;
      if (v > 1) v = 1;
      out[i] = muLawEncodeSample(Math.round(v * 32767));
    }
    return out;
  }
  function muLawDecode(bytes) {
    var out = new Float32Array(bytes.length);
    for (var i = 0; i < bytes.length; i++) {
      out[i] = muLawDecodeSample(bytes[i]) / 32768;
    }
    return out;
  }
  // IV AES-CTR d'un chunk : seq uint64 BE (8 octets) + 7
  // octets zéro + dernier octet 0 (côté a, appelant) ou 1
  // (côté b, appelé). Compteur 128 bits : les chunks de
  // 800 octets (50 blocs) ne se recouvrent jamais, seq
  // incrémente les 64 bits de poids fort.
  function relayIv(seq, side) {
    if (!(typeof seq === 'number' && isFinite(seq)
        && Math.floor(seq) === seq && seq >= 0)
        || (side !== 'a' && side !== 'b')) {
      throw WifiError('Chunk relais invalide.');
    }
    var iv = new Uint8Array(16);
    var n = seq;
    for (var i = 7; i >= 0; i--) {
      iv[i] = n % 256;
      n = Math.floor(n / 256);
    }
    iv[15] = side === 'b' ? 1 : 0;
    return iv;
  }
  var relayKeyCache = { bytes: null, key: null };
  // AES-256-CTR (chiffrement = déchiffrement), compatible
  // Java Cipher "AES/CTR/NoPadding" + IvParameterSpec(relayIv).
  async function relayCrypt(keyBytes, seq, side, bytes) {
    if (!keyBytes || keyBytes.length !== 32) {
      throw WifiError('Clé d\'appel relais invalide.');
    }
    if (relayKeyCache.bytes !== keyBytes || !relayKeyCache.key) {
      relayKeyCache = { bytes: keyBytes,
        key: await crypto.subtle.importKey('raw', keyBytes,
          { name: 'AES-CTR' }, false, ['encrypt', 'decrypt']) };
    }
    var out = await crypto.subtle.encrypt(
      { name: 'AES-CTR', counter: relayIv(seq, side),
        length: 128 },
      relayKeyCache.key, bytes);
    return new Uint8Array(out);
  }
  // Fenêtre d'envoi : ~10 derniers chunks, triés par seq,
  // doublons écrasés par le plus récent.
  function relayWindow(chunks, max) {
    var bySeq = {}, order = [];
    (chunks || []).forEach(function (c) {
      if (!c || !(typeof c.s === 'number' && c.s >= 0)
          || typeof c.d !== 'string') return;
      if (!(c.s in bySeq)) order.push(c.s);
      bySeq[c.s] = c.d;
    });
    order.sort(function (a, b) { return a - b; });
    var kept = order.slice(-(max || 10));
    return kept.map(function (seq) {
      return { s: seq, d: bySeq[seq] };
    });
  }
  function relayPayload(chunks, max) {
    var window = relayWindow(chunks, max);
    return { seq: window.length
        ? window[window.length - 1].s : -1,
      chunks: window };
  }
  // Chunks reçus à partir de nextSeq (inclus), triés,
  // dédoublonnés ; forme invalide = liste vide.
  function relayChunksFrom(payload, nextSeq) {
    if (!payload || !Array.isArray(payload.chunks)) return [];
    return relayWindow(payload.chunks.filter(function (c) {
      return c && c.s >= nextSeq;
    }), 1000);
  }

  // Type MIME deviné depuis l'en-tête du fichier réassemblé : le
  // manifeste MEDIA1 ne transporte pas le format. Photo Android =
  // JPEG, vocal Android = AMR ; vocal iPhone (MediaRecorder) =
  // MP4/AAC le plus souvent. Safari iPhone ne lit pas l'AMR
  // nativement : app.js décode les anciens vocaux AMR avec le
  // décodeur vendoré amr/ (import dynamique à la lecture).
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
    // AAC brut ADTS (vocaux transcodes web/PC) AVANT le test MP3 :
    // sync 0xFFF et couche 00, sinon confondu avec du MP3.
    if (isAdtsHeader(bytes)) return 'audio/aac';
    if (starts('ID3') || (bytes.length > 1 && bytes[0] === 0xff
        && (bytes[1] & 0xe0) === 0xe0)) return 'audio/mpeg';
    if (starts('RIFF') && starts('WAVE', 8)) return 'audio/wav';
    return kind === 'photo' ? 'image/jpeg' : 'audio/mp4';
  }

  // ---------- Vocal universel (AAC) ----------
  // Format d'emission commun web/PC/iOS/Android : AAC-LC. Safari
  // enregistre deja en MP4/AAC (garde tel quel) ; Chrome/Electron
  // enregistrent en WebM/Opus, illisible par MediaPlayer Android
  // (4.4.4 comme 17) : app.js transcode alors en AAC-ADTS (.aac)
  // via WebCodecs, repli WAV 8 bits, repli original en dernier
  // recours. Fonctions pures ici, testees par
  // tests/test-voice-universal.js.
  var AAC_SAMPLE_RATES = [96000, 88200, 64000, 48000, 44100, 32000,
    24000, 22050, 16000, 12000, 11025, 8000, 7350];
  function adtsSampleRateIndex(sampleRate) {
    return AAC_SAMPLE_RATES.indexOf(sampleRate);
  }
  // En-tete ADTS plausible : sync 12 bits, couche toujours 00,
  // index de frequence valide (0-12), longueur de trame >= 7.
  function isAdtsHeader(bytes) {
    if (!bytes || bytes.length < 7) return false;
    if (bytes[0] !== 0xff || (bytes[1] & 0xf0) !== 0xf0) return false;
    if (((bytes[1] >> 1) & 0x03) !== 0) return false; // couche != 00 = MP3
    var sfIndex = (bytes[2] >> 2) & 0x0f;
    if (sfIndex >= AAC_SAMPLE_RATES.length) return false;
    var frameLength = ((bytes[3] & 0x03) << 11) | (bytes[4] << 3)
      | ((bytes[5] >> 5) & 0x07);
    return frameLength >= 7;
  }
  // Format vocal devine depuis l'en-tete : 'aac' (ADTS), 'mp4'
  // (conteneur ftyp, AAC Safari/Android), 'webm', 'ogg', 'amr',
  // 'wav', 'mp3' ou 'unknown'.
  function sniffVoiceFormat(bytes) {
    if (!bytes || !bytes.length) return 'unknown';
    function starts(sig, off) {
      off = off || 0;
      for (var i = 0; i < sig.length; i++) {
        if (bytes[off + i] !== sig.charCodeAt(i)) return false;
      }
      return true;
    }
    if (starts('#!AMR')) return 'amr';
    if (starts('ftyp', 4)) return 'mp4';
    if (bytes.length > 3 && bytes[0] === 0x1a && bytes[1] === 0x45
        && bytes[2] === 0xdf && bytes[3] === 0xa3) return 'webm';
    if (starts('OggS')) return 'ogg';
    if (starts('RIFF') && starts('WAVE', 8)) return 'wav';
    if (isAdtsHeader(bytes)) return 'aac';
    if (starts('ID3') || (bytes.length > 1 && bytes[0] === 0xff
        && (bytes[1] & 0xe0) === 0xe0)) return 'mp3';
    return 'unknown';
  }
  // Deja universel (AAC en conteneur MP4 ou brut ADTS) : ne pas
  // transcoder. Tout le reste (WebM/Opus, Ogg/Opus, AMR, WAV,
  // MP3, inconnu) doit etre transcode en AAC avant envoi.
  function needsVoiceTranscode(bytes) {
    var fmt = sniffVoiceFormat(bytes);
    return fmt !== 'mp4' && fmt !== 'aac';
  }
  // Encapsule une trame AAC-LC brute (sortie WebCodecs
  // 'mp4a.40.2') en trame ADTS de 7 octets d'en-tete : sync,
  // profil LC (AudioObjectType 2 -> champ 1), index frequence,
  // canaux, longueur totale, buffer fullness 0x7FF (VBR).
  function adtsFrame(frame, sampleRate, channels) {
    var sfIndex = adtsSampleRateIndex(sampleRate);
    if (sfIndex < 0) throw new Error('frequence AAC non supportee: '
      + sampleRate);
    if (!(channels >= 1 && channels <= 7)) {
      throw new Error('canaux AAC invalides: ' + channels);
    }
    var frameLength = 7 + frame.length;
    if (frameLength > 0x1fff) throw new Error('trame AAC trop longue');
    var out = new Uint8Array(frameLength);
    out[0] = 0xff;
    out[1] = 0xf1; // sync + MPEG-4 + couche 00 + pas de CRC
    out[2] = (1 << 6) | (sfIndex << 2) | ((channels >> 2) & 0x01);
    out[3] = ((channels & 0x03) << 6) | ((frameLength >> 11) & 0x03);
    out[4] = (frameLength >> 3) & 0xff;
    out[5] = ((frameLength & 0x07) << 5) | 0x1f;
    out[6] = 0xfc; // fullness VBR (suite) + 0 bloc brut supplementaire
    out.set(frame, 7);
    return out;
  }
  // Repli sans WebCodecs : WAV PCM 8 bits mono (lu par Android
  // 4.4.4/17, Safari, Chrome). samples = flottants -1..1.
  function encodeWav8(samples, sampleRate) {
    var out = new Uint8Array(44 + samples.length);
    var view = new DataView(out.buffer);
    function writeStr(off, str) {
      for (var i = 0; i < str.length; i++) {
        view.setUint8(off + i, str.charCodeAt(i));
      }
    }
    writeStr(0, 'RIFF');
    view.setUint32(4, 36 + samples.length, true);
    writeStr(8, 'WAVE');
    writeStr(12, 'fmt ');
    view.setUint32(16, 16, true);
    view.setUint16(20, 1, true); // PCM
    view.setUint16(22, 1, true); // mono
    view.setUint32(24, sampleRate, true);
    view.setUint32(28, sampleRate, true); // octets/s (8 bits mono)
    view.setUint16(32, 1, true); // bloc alignement
    view.setUint16(34, 8, true); // bits par echantillon
    writeStr(36, 'data');
    view.setUint32(40, samples.length, true);
    for (var j = 0; j < samples.length; j++) {
      var v = Math.max(-1, Math.min(1, samples[j] || 0));
      out[44 + j] = Math.round(128 + v * 127);
    }
    return out;
  }
  // Frequence WAV 8 bits la plus haute tenant dans maxBytes pour
  // durationSec secondes (16000/11025/8000), 0 si impossible
  // (a 8000 Hz, 240 Ko ~= 30 s max : au-dela, garder l'original).
  function wav8SampleRateFor(durationSec, maxBytes) {
    if (!(durationSec > 0) || !(maxBytes > 44)) return 0;
    var rates = [16000, 11025, 8000];
    for (var i = 0; i < rates.length; i++) {
      if (44 + Math.ceil(durationSec * rates[i]) <= maxBytes) {
        return rates[i];
      }
    }
    return 0;
  }
  // Reechantillonnage mono par interpolation lineaire (repli si
  // OfflineAudioContext indisponible, et tests).
  function resampleMono(samples, fromRate, toRate) {
    if (fromRate === toRate) return Float32Array.from(samples);
    var outLen = Math.max(1,
      Math.round(samples.length * toRate / fromRate));
    var out = new Float32Array(outLen);
    var ratio = fromRate / toRate;
    for (var i = 0; i < outLen; i++) {
      var pos = i * ratio;
      var i0 = Math.floor(pos);
      var i1 = Math.min(samples.length - 1, i0 + 1);
      var frac = pos - i0;
      out[i] = samples[i0] * (1 - frac) + samples[i1] * frac;
    }
    return out;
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
  function createClient(storage, fetchFn, base, legacyBase, options) {
    options = options || {};
    // Capacités d'appel de cet appareil : détection navigateur
    // par défaut, injectables (objet ou fonction) pour les tests.
    function myCallCaps() {
      var c = (typeof options.callCaps === 'function')
        ? options.callCaps() : options.callCaps;
      if (!c) return detectCallCaps();
      var clean = cleanCallCaps(c);
      // Caps injectées anciennes (tests) sans acalls : un
      // appareil capable WebRTC/micro est capable relais.
      if (!('acalls' in c)) clean.acalls = clean.calls;
      if (!clean.platform) clean.platform = 'web';
      return clean;
    }
    var customBase = !!base;
    base = base || BASE;
    legacyBase = legacyBase || (customBase ? null : LEGACY_BASE);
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

    // ---------- Priorité / quota (3.10) ----------
    var priorityActive = 0;
    var cooldownUntil = 0;
    var last429At = 0;
    var consecutive429 = 0;
    var requestTimes = [];
    var jsonCache = {};
    function cooldownRemainingMs() {
      return Math.max(0, cooldownUntil - Date.now());
    }
    function nonEssentialPaused() {
      return priorityActive > 0 || cooldownRemainingMs() > 0;
    }
    function rateError(retryMs) {
      var e = WifiError('Serveur momentanément limité. Ton envoi '
        + 'reste en file et repartira tout seul dans environ '
        + Math.max(1, Math.ceil(retryMs / 1000)) + ' s.');
      e.rateLimited = true;
      e.retryAfterMs = Math.max(1000, retryMs);
      return e;
    }
    var legacyPausedUntil = 0;
    var legacyCheckedAt = {};
    function note429(resp) {
      consecutive429++;
      var retryMs = Math.min(30000,
        5000 * Math.pow(2, Math.min(3, consecutive429 - 1)));
      last429At = Date.now();
      // Polling non essentiel pause 30 s, mais la file prioritaire
      // reessaie des 5 s puis 10/20/30 s max (jamais 240 s).
      cooldownUntil = last429At + 30000;
      return retryMs;
    }
    function cloneJson(v) {
      return v == null ? null : JSON.parse(JSON.stringify(v));
    }
    function cacheJson(key, value) {
      if (value == null) delete jsonCache[key];
      else jsonCache[key] = { at: Date.now(), value: cloneJson(value) };
    }
    async function getJsonCached(key, ttlMs, priority) {
      var hit = jsonCache[key];
      if (hit && Date.now() - hit.at <= ttlMs) {
        return cloneJson(hit.value);
      }
      try {
        var fresh = await getJson(key, priority);
        cacheJson(key, fresh);
        return cloneJson(fresh);
      } catch (e) {
        if (e.rateLimited && hit) return cloneJson(hit.value);
        throw e;
      }
    }
    function quotaDiagnostic() {
      var now = Date.now();
      requestTimes = requestTimes.filter(function (t) {
        return now - t <= 60000;
      });
      return {
        requestsLastMinute: requestTimes.length,
        last429At: last429At || null,
        cooldownMs: cooldownRemainingMs(),
        priorityActive: priorityActive > 0,
        pendingMessages: pendingMessages().length
          + pendingMediaMessages().length,
        pendingAvatar: hasPendingAvatar()
      };
    }
    async function withPriority(fn) {
      priorityActive++;
      try { return await fn(); }
      finally { priorityActive--; }
    }

    function mergeLegacy(key, primary, legacy) {
      if (!legacy) return primary;
      if (!primary) return legacy;
      try {
        var a = JSON.parse(primary), b = JSON.parse(legacy);
        function union(field, idFn) {
          var seen = {}, out = [];
          (a[field] || []).concat(b[field] || []).forEach(function (x) {
            var id = idFn(x);
            if (!seen[id]) { seen[id] = true; out.push(x); }
          });
          a[field] = out;
        }
        if (key.indexOf('inbox/') === 0) union('msgs', function (m) {
          return (m.id || '') + '@' + (m.dev || ''); });
        else if (key.indexOf('friends/') === 0) union('reqs', function (m) {
          return (m.id || '') + '@' + (m.dev || ''); });
        else if (key.indexOf('ack/') === 0) union('ids', function (x) { return x; });
        else if (key === 'find/index') union('users', function (u) {
          return u.p || u.pseudo || u.id || JSON.stringify(u); });
        else if (key.indexOf('dir/') === 0) {
          if ((b.movedTo || b.aliasTo) && !a.movedTo && !a.aliasTo) return legacy;
          // Creation faite pendant que l'ancien serveur etait
          // sature (Cloudflare seul, jamais ecrit sur Mantle) :
          // si un vrai compte ancien reapparait, il reprend le
          // dessus, la creation provisoire ne l'ecrase jamais.
          if (a.createdDuringMigration && b.hash
              && (!b.created || !a.created || b.created < a.created
                || (a.test && !b.test))) return legacy;
          ['name','avatar','phone','phoneHash','phoneShow','salt','hash','iter','created','pub','test','testExpiresAt','movedFrom','pixelAccount','pixelAccountPseudo'].forEach(function (f) {
            if (a[f] == null && b[f] != null) a[f] = b[f];
          });
          var devs = {}, merged = [];
          (a.devices || []).concat(b.devices || []).forEach(function (d) {
            if (!d || !d.id) return;
            if (!(d.id in devs)) {
              devs[d.id] = merged.length; merged.push(d);
            } else if ((parseInt(d.feat, 10) || 0)
                > (parseInt(merged[devs[d.id]].feat, 10) || 0)) {
              // Même appareil plus récent côté legacy : garder
              // son entrée (feat + capacités d'appel).
              merged[devs[d.id]] = d;
            }
          });
          if (merged.length) a.devices = merged;
          a.feat = Math.max(a.feat || 0, b.feat || 0);
        } else return primary;
        return JSON.stringify(a);
      } catch (e) { return primary; }
    }
    async function rawRequest(baseUrl, method, key, body, isLegacy) {
      requestTimes.push(Date.now());
      var opts = { method: method, headers: { 'Accept': 'application/json' } };
      if (body != null) {
        opts.headers['Content-Type'] = 'application/json; charset=utf-8';
        opts.body = body;
      }
      var resp;
      try { resp = await fetchFn(baseUrl + key, opts); }
      catch (e) {
        throw WifiError('Pas de connexion au service de messagerie. Vérifie ton Wi-Fi ou ta 4G, puis réessaie.');
      }
      var text = await resp.text();
      if (resp.status === 404) return null;
      if (resp.status === 429) {
        if (isLegacy) {
          legacyPausedUntil = Date.now() + 600000; // 429 Mantle: pause 10 min, sinon on entretient le quota
          var le = WifiError('Ancien serveur limité.'); le.rateLimited = true; le.retryAfterMs = 5000; throw le;
        }
        throw rateError(note429(resp));
      }
      if (resp.status === 403 || resp.status === 413) {
        throw WifiError('Le serveur de messagerie refuse l\'écriture (espace plein ou entrée trop grosse). Réessaie plus tard.');
      }
      if (resp.status < 200 || resp.status >= 300) {
        throw WifiError('Le service a répondu une erreur ' + resp.status + '. Réessaie dans un moment.');
      }
      if (!isLegacy) { consecutive429 = 0; cooldownUntil = 0; }
      return text;
    }
    // opts.primaryOnly (signal d'appel uniquement) : serveur
    // principal seul, aucun miroir ni fusion avec l'ancien
    // serveur en séquentiel (latence de sonnerie/raccroché).
    // Les messages gardent le comportement complet.
    async function request(method, key, body, priority, opts) {
      if (!priority && nonEssentialPaused()) {
        throw rateError(Math.max(1000, cooldownRemainingMs()));
      }
      if (opts && opts.primaryOnly) {
        return rawRequest(base, method, key, body, false);
      }
      if (!legacyBase) return rawRequest(base, method, key, body, false);
      if (method === 'GET') {
        var primary = null, primaryErr = null;
        try { primary = await rawRequest(base, method, key, body, false); }
        catch (e) { primaryErr = e; }
        var mergeable = /^(inbox|friends|ack)\//.test(key);
        var provisional = false;
        if (primary && key.indexOf('dir/') === 0) {
          try { var pj = JSON.parse(primary); provisional = !!((pj.migratedPending && !pj.hash) || pj.createdDuringMigration); } catch (eP) {}
        }
        // Entree Cloudflare complete : aucun appel Mantle (quota 10k/24h).
        // Fusion legacy seulement si absente/provisoire, ou boites (5 min).
        var dueLegacy = !primary || primaryErr || provisional
          || (mergeable && Date.now() - (legacyCheckedAt[key] || 0) > 300000);
        if (!dueLegacy || Date.now() < legacyPausedUntil) {
          if (primaryErr) throw primaryErr;
          // 3.12 : Cloudflare 404 + ancien serveur inconnu (pause
          // apres 429) ne veut PAS dire « n'existe pas ». Pour
          // l'annuaire et l'index, on refuse de conclure : sinon
          // un vrai compte en migration parait inexistant et on
          // pourrait recreer le meme pseudo par-dessus.
          if (!primary && legacyBase
              && (key.indexOf('dir/') === 0 || key === 'find/index')) {
            throw migrationUnknownError();
          }
          return primary;
        }
        legacyCheckedAt[key] = Date.now();
        try {
          var legacy = await rawRequest(legacyBase, method, key, body, true);
          if (!legacy) {
            if (primaryErr) throw primaryErr;
            return primary;
          }
          var merged = mergeLegacy(key, primary, legacy);
          if (merged !== primary) {
            try { await rawRequest(base, 'POST', key, merged, false); } catch (e2) {}
          }
          return merged;
        } catch (e3) {
          if (primary) return primary;
          if (primaryErr) throw primaryErr;
          if (key.indexOf('dir/') === 0 || key === 'find/index') {
            throw migrationUnknownError();
          }
          return primary; // boites/amis : vide temporaire, fusion plus tard
        }
      }
      if (method === 'DELETE') {
        var delErr = null;
        try { await rawRequest(base, method, key, body, false); }
        catch (e4) { delErr = e4; }
        if (Date.now() >= legacyPausedUntil) {
          try { await rawRequest(legacyBase, method, key, body, true); } catch (e5) {}
        }
        if (delErr) throw delErr;
        return null;
      }
      // POST : Cloudflare d'abord, miroir MantleDB best-effort
      // pour les anciennes versions, sans jamais bloquer sur son 429.
      try {
        var out = await rawRequest(base, method, key, body, false);
        // Miroir Mantle reduit a l'essentiel (pas media/stories/ack).
        if (Date.now() >= legacyPausedUntil
            && /^(dir|inbox|friends)\//.test(key)) {
          try { await rawRequest(legacyBase, method, key, body, true); } catch (e6) {}
        }
        return out;
      } catch (primaryPostErr) {
        try {
          return await rawRequest(legacyBase, method, key, body, true);
        } catch (e7) { throw primaryPostErr; }
      }
    }
    async function getJson(key, priority, opts) {
      var body = await request('GET', key, null, priority, opts);
      if (body == null || body.trim().length === 0) return null;
      return JSON.parse(body);
    }
    async function putJson(key, value, priority, opts) {
      await request('POST', key, JSON.stringify(value), priority, opts);
    }
    function migrationUnknownError() {
      var e = WifiError('Migration du serveur en cours : impossible '
        + 'de verifier ce compte pour le moment, mais il n\'est pas '
        + 'supprime. Reessaie dans une minute, ou ouvre Pixel '
        + 'Messages sur un appareil deja connecte a ce compte.');
      e.migrationUnknown = true;
      e.rateLimited = true;
      e.retryAfterMs = 60000;
      return e;
    }
    // Lecture/ecriture Cloudflare uniquement, sans miroir ancien
    // serveur : une entree provisoire ne doit JAMAIS ecraser
    // l'entree complete (sel/hash du code) encore sur MantleDB.
    async function getPrimaryJson(key) {
      var body = await rawRequest(base, 'GET', key, null, false);
      return body ? JSON.parse(body) : null;
    }
    async function putPrimaryJson(key, value) {
      await rawRequest(base, 'POST', key, JSON.stringify(value), false);
    }
    function isProvisionalEntry(entry) {
      return !!(entry && entry.migratedPending && !entry.hash);
    }
    // 3.12 : si mon annuaire n'est pas encore sur Cloudflare et
    // que l'ancien serveur est injoignable (quota), je republie
    // une entree provisoire depuis cet appareil deja connecte :
    // cle publique, appareils, nom/photo, alias numero. Sans
    // sel/hash (inconnus localement) : la connexion par code sur
    // un nouvel appareil attend la fusion avec l'ancienne entree,
    // mais les autres peuvent enfin me trouver et m'ecrire.
    async function republishOwnDirectoryIfMissing() {
      var me = myPseudo();
      var id = identity();
      if (!me || !id || !id.pub) return null;
      var testExp = parseInt(storage.get('pm_test_expires_at') || '0', 10) || 0;
      if (testExp > 0 && Date.now() >= testExp) return null;
      var existing = await getPrimaryJson('dir/' + me);
      if (existing) return existing;
      var profile = myProfile();
      var entry = {
        v: 1,
        pub: storage.get('pm_primary_pub') || id.pub,
        feat: FEAT,
        migratedPending: true,
        migratedAt: Date.now()
      };
      if (profile.name) entry.name = profile.name;
      if (profile.avatar) entry.avatar = profile.avatar;
      if (storage.get('pm_pixel_account') === '1') {
        entry.pixelAccount = true;
      }
      if (testExp > Date.now()) {
        entry.test = true;
        entry.testExpiresAt = testExp;
      }
      var phone = myPhone();
      if (isPhoneId(me)) {
        entry.phoneHash = await sha256Hex(me);
        entry.phoneShow = myPhoneShown();
        if (entry.phoneShow) entry.phone = me;
      } else if (phone) {
        entry.phoneHash = await sha256Hex(phone);
        entry.phoneShow = myPhoneShown();
        if (entry.phoneShow) entry.phone = phone;
      }
      putDevices(entry, [myDevice(id.pub)]);
      await putPrimaryJson('dir/' + me, entry);
      if (phone && phone !== me) {
        var alias = await getPrimaryJson('dir/' + phone);
        if (!alias) {
          var aliasEntry = { v: 1, aliasTo: me, feat: FEAT,
            migratedPending: true };
          if (testExp > Date.now()) {
            aliasEntry.test = true;
            aliasEntry.testExpiresAt = testExp;
          }
          await putPrimaryJson('dir/' + phone, aliasEntry);
        }
      }
      return entry;
    }


    function myPseudo() {
      var id = loadJson('pm_identity', null);
      return id ? id.pseudo : null;
    }
function identity() { return loadJson('pm_identity', null); }
    // ---------- Multi-appareils (feat=5) ----------
    function deviceId() {
      var id = storage.get('pm_device_id') || '';
      if (!id) {
        id = (typeof crypto !== 'undefined' && crypto.randomUUID)
          ? crypto.randomUUID()
          : 'dev-' + Date.now() + '-' + Math.random().toString(36).slice(2)
            + Math.random().toString(36).slice(2);
        storage.set('pm_device_id', id);
      }
      return id;
    }
    function devicesFromEntry(entry) {
      var out = [];
      if (!entry) return out;
      (entry.devices || []).forEach(function (d) {
        if (d && d.id && d.pub) {
          var caps = cleanCallCaps(d);
          out.push({
            id: d.id, pub: d.pub, feat: parseInt(d.feat, 10) || 0,
            name: d.name || '', added: d.added || 0, seen: d.seen || 0,
            calls: caps.calls, video: caps.video,
            acalls: caps.acalls,
            platform: caps.platform,
            sdk: caps.sdk, os: caps.os
          });
        }
      });
      if (!out.length && entry.pub) out.push({
        id: 'legacy', pub: entry.pub,
        feat: parseInt(entry.feat, 10) || 0, name: 'Ancien appareil',
        added: 0, seen: 0, calls: false, video: false,
        acalls: false,
        platform: '', sdk: 0, os: ''
      });
      return out;
    }
    function putDevices(entry, devices) {
      var feat = parseInt(entry.feat, 10) || 0;
      entry.devices = devices.map(function (d) {
        feat = Math.max(feat, d.feat || 0);
        var o = { id: d.id, pub: d.pub, feat: d.feat || 0 };
        if (d.name) o.name = d.name;
        if (d.added) o.added = d.added;
        if (d.seen) o.seen = d.seen;
        // Capacités d'appel (feat:7) : conservées telles quelles
        // pour les autres appareils, jamais inventées.
        if (typeof d.calls === 'boolean') o.calls = d.calls;
        if (typeof d.video === 'boolean') o.video = d.video;
        if (typeof d.acalls === 'boolean') o.acalls = d.acalls;
        if (d.platform) o.platform = d.platform;
        if (typeof d.sdk === 'number') o.sdk = d.sdk;
        if (d.os) o.os = d.os;
        return o;
      });
      entry.feat = Math.max(feat, FEAT);
      return entry;
    }
    function myDevice(pub) {
      var now = Date.now();
      var caps = myCallCaps();
      return { id: deviceId(), pub: pub, feat: FEAT,
        name: caps.platform === 'ios' ? 'iPhone web' : 'Web',
        added: now, seen: now,
        calls: caps.calls, video: caps.video,
        acalls: caps.acalls,
        platform: caps.platform,
        sdk: caps.sdk, os: caps.os };
    }
    // Ré-annonce feat + capacités d'appel de cet appareil dans
    // son entrée devices[] ; retourne true si quelque chose a
    // changé (donc à réécrire dans dir/<moi>).
    function refreshMyDeviceCaps(mine) {
      if (!mine) return false;
      var caps = myCallCaps();
      var changed = mine.feat < FEAT
        || mine.calls !== caps.calls
        || mine.video !== caps.video
        || mine.acalls !== caps.acalls
        || (mine.platform || '') !== caps.platform
        || (mine.sdk || 0) !== caps.sdk
        || (mine.os || '') !== caps.os;
      mine.feat = FEAT;
      mine.calls = caps.calls;
      mine.video = caps.video;
      mine.acalls = caps.acalls;
      mine.platform = caps.platform;
      mine.sdk = caps.sdk;
      mine.os = caps.os;
      return changed;
    }
    function findDevice(devices, id, pub) {
      var found = null;
      devices.forEach(function (d) { if (!found && id && d.id === id) found = d; });
      if (found) return found;
      devices.forEach(function (d) { if (!found && pub && d.pub === pub) found = d; });
      return found;
    }
    function cacheDevices(pseudo, devices) {
      saveJson('pm_devices_' + pseudo, devices);
    }
    function cachedDevices(pseudo) {
      var list = loadJson('pm_devices_' + pseudo, []) || [];
      list = list.filter(function (d) { return d && d.id && d.pub; });
      if (!list.length) {
        var pub = storage.get('pm_pub_' + pseudo) || '';
        if (pub) list = [{ id: 'legacy', pub: pub,
          feat: contactProfile(pseudo).feat, name: '',
          calls: false, video: false, acalls: false,
          platform: '', sdk: 0, os: '' }];
      }
      return list;
    }
    function addOrReplaceDevice(devices, mine) {
      var same = findDevice(devices, mine.id, null);
      if (same) {
        same.pub = mine.pub; same.feat = FEAT; same.name = mine.name;
        same.calls = mine.calls; same.video = mine.video;
        same.acalls = mine.acalls;
        same.platform = mine.platform;
        same.sdk = mine.sdk; same.os = mine.os;
        same.seen = Date.now();
        if (!same.added) same.added = same.seen;
        return devices;
      }
      var cutoff = Date.now() - 180 * 24 * 60 * 60 * 1000;
      var kept = devices.filter(function (d) {
        return devices.length < MAX_DEVICES || !d.seen
          || d.seen >= cutoff || d.id === 'legacy';
      });
      if (kept.length >= MAX_DEVICES) {
        throw WifiError('Ce pseudo est déjà connecté sur ' + MAX_DEVICES
          + ' appareils. Déconnecte un ancien appareil, puis réessaie.');
      }
      kept.push(mine);
      return kept;
    }
    // Preuve locale qu'un mot de passe (Pixel si lié) vient
    // d'être vérifié pour CETTE clé sur CET appareil. Sert à
    // ré-ajouter automatiquement l'appareil si un autre
    // téléphone écrase dir/<moi> juste après la connexion
    // (course d'écriture : l'iPhone paraissait connecté mais
    // absent de devices[]). Jamais le mot de passe lui-même.
    var DEVICE_AUTH_TTL = 30 * 24 * 60 * 60 * 1000;
    function rememberDeviceAuth(pseudo, pub) {
      saveJson('pm_device_auth', { pseudo: pseudo, pub: pub,
        id: deviceId(), at: Date.now() });
    }
    function hasFreshDeviceAuth(pseudo, pub) {
      var a = loadJson('pm_device_auth', null);
      return !!(a && a.pseudo === pseudo && a.pub === pub
        && a.id === deviceId()
        && Date.now() - (a.at || 0) <= DEVICE_AUTH_TTL);
    }
    // Publie cet appareil dans dir/<pseudo> en relisant
    // l'entrée la plus récente à chaque essai et en fusionnant
    // devices[] : si un autre appareil écrit entre-temps et
    // écrase notre ajout, on réessaie sur son entrée au lieu
    // de perdre l'appareil ou d'écraser ses champs.
    async function publishOwnDevice(pseudo, pub, seedEntry, pixelLinked, opts) {
      var entry = seedEntry;
      for (var attempt = 0; attempt < 4; attempt++) {
        if (attempt > 0 || !entry) {
          entry = await getJson('dir/' + pseudo, true, opts);
          if (!entry || entry.removed || entry.movedTo) {
            throw WifiError('La connexion de cet appareil n\'a pas pu '
              + 'être vérifiée. Réessaie.');
          }
        }
        if (pixelLinked) entry.pixelAccount = true;
        var devices = addOrReplaceDevice(
          devicesFromEntry(entry), myDevice(pub));
        if (!entry.pub) entry.pub = pub;
        entry.rotated = Date.now();
        putDevices(entry, devices);
        await (isProvisionalEntry(entry)
          ? putPrimaryJson('dir/' + pseudo, entry)
          : putJson('dir/' + pseudo, entry, true, opts));
        var check = await getJson('dir/' + pseudo, true, opts);
        var mine = check && findDevice(
          devicesFromEntry(check), deviceId(), pub);
        if (mine && mine.pub === pub) {
          cacheJson('dir/' + pseudo, check);
          return check;
        }
        entry = null; // écrasé par un autre appareil : réessayer
      }
      throw WifiError('La connexion de cet appareil n\'a pas pu '
        + 'être vérifiée. Réessaie.');
    }
    // 3.0 cause racine des pertes silencieuses : se reconnecter
    // avec le meme pseudo sur un autre appareil fait tourner la
    // cle dans l'annuaire. L'ancien appareil garde une identite
    // perimee : ses envois sont signes avec l'ancienne cle
    // (rejetes en silence chez l'autre) et il ne peut pas lire
    // ce qui est chiffre pour la nouvelle cle (jete+acquitte).
    // On verifie donc AVANT envoi/reception/amis : identite
    // perimee = erreur claire, rien n'est envoye, rien n'est
    // acquitte ni purge, le message reste en attente.
    async function assertOwnIdentityCurrent(priority, opts) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var entry;
      try {
        entry = priority ? await getJson('dir/' + me, true, opts) : await getJsonCached('dir/' + me, 120000, false);
      } catch (eMig) {
        if (!eMig.migrationUnknown) throw eMig;
        entry = await republishOwnDirectoryIfMissing();
        if (!entry) throw eMig;
      }
      if (priority) cacheJson('dir/' + me, entry);
      if (entry == null) return null;
      var movedTo = typeof entry.movedTo === 'string'
        ? normalizePseudo(entry.movedTo) : '';
      if (movedTo && movedTo !== me) {
        var e1 = WifiError('Ton pseudo a changé pour @' + movedTo
          + '. Déconnecte-toi puis reconnecte-toi ici avec @'
          + movedTo + ' et ton mot de passe : rien n\'a été envoyé.');
        e1.identityStale = true;
        throw e1;
      }
      rememberPixelAccount(!!entry.pixelAccount);
      var devices = devicesFromEntry(entry);
      var mine = identity() && findDevice(devices, deviceId(), identity().pub);
      if (mine && identity().pub === mine.pub) {
        if (deviceId() !== mine.id) storage.set('pm_device_id', mine.id);
        // Mise à jour feat:7 : annoncer cet appareil dès le
        // premier usage (stories feat>=6, appels feat>=7 +
        // capacités calls/platform/sdk/os), une seule écriture.
        if (refreshMyDeviceCaps(mine)
            || (parseInt(entry.feat, 10) || 0) < FEAT) {
          mine.seen = Date.now();
          putDevices(entry, devices);
          await (isProvisionalEntry(entry) ? putPrimaryJson('dir/' + me, entry) : putJson('dir/' + me, entry, priority, opts));
        }
      } else if (identity() && (entry.pub === identity().pub
          || hasFreshDeviceAuth(me, identity().pub))) {
        // Clé principale, ou mot de passe vérifié récemment sur
        // cet appareil mais ajout écrasé par un autre téléphone :
        // ré-ajouter automatiquement, sans déconnexion.
        entry = await publishOwnDevice(me, identity().pub, entry,
          !!entry.pixelAccount, opts);
      } else {
        var e2 = WifiError('Cet appareil n\'est pas encore connecté à @'
          + me + '. Déconnecte-toi puis reconnecte-toi ici avec ton '
          + 'mot de passe : cet appareil sera ajouté, les autres '
          + 'resteront connectés. Rien n\'a été envoyé, tes messages '
          + 'restent en attente.');
        e2.identityStale = true;
        throw e2;
      }
      storage.set('pm_primary_pub', entry.pub || '');
      cacheDevices(me, devicesFromEntry(entry));
      return entry;
    }

    // ---------- Profils (cache local) ----------
    // Mon profil : pm_my_profile {name, avatar}. Contact :
    // pm_profile_<pseudo> {name, avatar, feat, at} (at = dernier
    // GET dir, pour le throttle de rafraîchissement).
    var profileWriteGen = 0; // évite qu'une synchro lente écrase un choix frais
    var receiptUpdates = []; // pseudos dont un Vu vient d'arriver
    var callSignals = []; // signaux CALL1 reçus, à traiter par l'UI
    function drainCallSignals() {
      var out = callSignals;
      callSignals = [];
      return out;
    }
    var keyChangedPrompts = []; // 2.9 : cles changees a proposer
    var unreadablePrompts = []; // 3.0 : illisibles gardes en attente
    var newFriendPrompts = [];
    function queueUnreadablePrompt(pseudo) {
      if (pseudo && unreadablePrompts.indexOf(pseudo) < 0) {
        unreadablePrompts.push(pseudo);
      }
    }
function queueNewFriendPrompt(pseudo) {
      if (pseudo && newFriendPrompts.indexOf(pseudo) < 0) {
        newFriendPrompts.push(pseudo);
      }
    }
    function drainNewFriendPrompts() {
      var out = newFriendPrompts;
      newFriendPrompts = [];
      return out;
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
    // Nom personnalise juste pour moi, sur cet appareil
    // seulement : jamais envoye au serveur.
    function customNameFor(pseudo) {
      return cleanDisplayName(storage.get('pm_custom_name_' + pseudo));
    }
    function setCustomName(pseudo, raw) {
      var name = cleanDisplayName(raw);
      if (name) storage.set('pm_custom_name_' + pseudo, name);
      else clearKey('pm_custom_name_' + pseudo);
      return name;
    }
    function contactProfile(pseudo) {
      var p = loadJson('pm_profile_' + pseudo, null);
      if (!p) return { name: '', avatar: '', feat: 0, at: 0, phone: '' };
      return {
        name: cleanDisplayName(p.name),
        avatar: cleanAvatar(p.avatar),
        feat: (parseInt(p.feat, 10) > 0) ? parseInt(p.feat, 10) : 0,
        at: parseInt(p.at, 10) || 0,
        phone: isPhoneId(p.phone || '') ? p.phone : ''
      };
    }
    function cacheContactProfile(pseudo, entry) {
      var profile = profileFromEntry(entry);
      profile.at = Date.now();
      saveJson('pm_profile_' + pseudo, profile);
      if (profile.phone) storage.set('pm_phone_shown_' + pseudo, profile.phone);
      else clearKey('pm_phone_shown_' + pseudo);
      return profile;
    }

    async function pinValue(devices) {
      var fps = [];
      for (var i = 0; i < devices.length; i++) {
        var fp = await sha256Hex(devices[i].pub);
        if (fps.indexOf(fp) < 0) fps.push(fp);
      }
      fps.sort();
      return 'v5:' + fps.join(',');
    }
    async function pinDevices(pseudo, devices) {
      var pins = loadJson('pm_pins', {});
      pins[pseudo] = await pinValue(devices);
      saveJson('pm_pins', pins);
      if (devices.length) storage.set('pm_pub_' + pseudo, devices[0].pub);
      cacheDevices(pseudo, devices);
    }
    async function pinKey(pseudo, pub) {
      var devices = cachedDevices(pseudo);
      if (!findDevice(devices, null, pub)) {
        devices.push({ id: 'legacy', pub: pub, feat: 0, name: '',
          calls: false, video: false, acalls: false,
          platform: '', sdk: 0, os: '' });
      }
      await pinDevices(pseudo, devices);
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
    async function resolveDestination(pseudo, priority, forceFresh, opts) {
      pseudo = normalizeIdentifier(pseudo);
      // Un numéro n'est jamais résolu par l'alias local : il peut
      // être délié, seul dir/<numero>.aliasTo fait foi.
      var current = isPhoneId(pseudo) ? pseudo : resolveLocalAlias(pseudo);
      var chain = [pseudo];
      if (current !== pseudo) chain.push(current);
      for (var hop = 0; hop <= MAX_REDIRECTS; hop++) {
        var entry = await getJson('dir/' + current, priority, opts);
        cacheJson('dir/' + current, entry);
        if (entry == null || entry.removed) {
          return { pseudo: current, entry: null };
        }
        if (entry.movedFrom) saveAlias(entry.movedFrom, current);
        var movedTo = typeof entry.movedTo === 'string'
          ? normalizePseudo(entry.movedTo) : '';
        if (!movedTo && typeof entry.aliasTo === 'string'
            && entry.aliasTo && entry.aliasTo !== current) {
          movedTo = normalizePseudo(entry.aliasTo);
        }
        if (!movedTo || movedTo === current) {
          chain.forEach(function (p) {
            if (!isPhoneId(p)) saveAlias(p, current);
          });
          return { pseudo: current, entry: entry };
        }
        if (hop === MAX_REDIRECTS) break;
        if (!isPhoneId(current)) saveAlias(current, movedTo);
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
      var devices = devicesFromEntry(entry);
      if (!devices.length) return null;
      var pins = loadJson('pm_pins', {});
      var current = [];
      for (var i = 0; i < devices.length; i++) {
        current.push(await sha256Hex(devices[i].pub));
      }
      var pinnedValues = [pins[resolved.pseudo] || '', pins[requested] || ''];
      for (var k = 0; k < pinnedValues.length; k++) {
        var pinned = pinnedValues[k];
        if (!pinned || forcePin) continue;
        var old = pinned.indexOf('v5:') === 0
          ? pinned.slice(3).split(',').filter(Boolean) : [pinned];
var missing = old.some(function (fp) {
          return current.indexOf(fp) < 0;
        });
        // Retrait d'un appareil (déconnexion) : accepté si les
        // appareils restants étaient déjà épinglés.
        var onlyRemoved = current.length > 0 && current.every(
          function (fp) { return old.indexOf(fp) >= 0; });
        if (missing && !onlyRemoved) {
          var err = WifiError('La clé de sécurité de @' + requested
            + ' a changé (nouveau téléphone ou réinstallation ?). '
            + 'Vérifie avec la personne avant de continuer.');
          err.keyChanged = requested;
          throw err;
        }
      }
      await pinDevices(resolved.pseudo, devices);
      if (requested !== resolved.pseudo) {
        await pinDevices(requested, devices);
      }
      cacheContactProfile(resolved.pseudo, entry);
      if (requested !== resolved.pseudo) {
        cacheContactProfile(requested, entry);
      }
      return entry.pub || devices[0].pub;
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

    // ---------- Compte Pixel lié (pixelAccount) ----------
    // dir/<pseudo>.pixelAccount === true (champ public) : le
    // compte Messages est lié au compte Pixel, la connexion et
    // les vérifications demandent le mot de passe du compte
    // Pixel, jamais le mot de passe Messages. Sans le flag :
    // mot de passe Messages (ancien code numérique accepté tel
    // quel), avec repli sur le mot de passe Pixel si le mot de
    // passe Messages échoue ou si le hash est absent (compte
    // lié pas encore flagué) ; succès = pose du flag.
    // pixelAccountPseudo : pseudo du compte Pixel si le pseudo
    // Messages a changé après la liaison (le namespace du
    // compte Pixel reste dérivé de l'ancien pseudo).
    function rememberPixelAccount(linked) {
      if (linked) storage.set('pm_pixel_account', '1');
      else clearKey('pm_pixel_account');
    }
    function pixelPasswordIncorrect() {
      var e = WifiError('Mot de passe du compte Pixel incorrect.');
      e.pixelPasswordIncorrect = true;
      return e;
    }
    // Vérifie le mot de passe du compte Pixel @pseudo : namespace
    // Mantle dérivé pseudo+mot de passe, check chiffré de
    // l'entrée account (PBKDF2 120k, AES-CBC + HMAC, comme
    // l'ancien adminVerify généralisé). Retourne true, ou lève
    // pixelPasswordIncorrect / une erreur serveur distincte.
    async function verifyPixelAccountPassword(pseudo, password) {
      pseudo = normalizeIdentifier(pseudo);
      if (!password) throw pixelPasswordIncorrect();
      var nsHash = await sha256Hex('pixel-account-v1\n'
        + pseudo + '\n' + password);
      var ns = 'pixel-account-' + nsHash.slice(0, 32);
      var resp;
      try {
        resp = await fetchFn('https://mantledb.sh/v2/' + ns + '/account',
          { method: 'GET', headers: { 'Accept': 'application/json' } });
      } catch (e) {
        throw WifiError('Vérification impossible : serveur du compte Pixel injoignable. Réessaie.');
      }
      if (resp.status === 404) throw pixelPasswordIncorrect();
      if (resp.status < 200 || resp.status >= 300) {
        throw WifiError('Vérification impossible pour le moment. Réessaie.');
      }
      var entry = null;
      try { entry = JSON.parse(await resp.text()); } catch (e2) {}
      if (!entry || !entry.salt || !entry.check) {
        throw pixelPasswordIncorrect();
      }
      var derived = await pbkdf2(password, unb64(entry.salt), 120000);
      var blob = unb64(entry.check);
      if (blob.length < 48) throw pixelPasswordIncorrect();
      var iv = blob.subarray(0, 16);
      var ct = blob.subarray(16, blob.length - 32);
      var tag = blob.subarray(blob.length - 32);
      var expected = await hmac(derived.subarray(16, 32),
        concat([iv, ct]));
      if (!constantTimeEquals(expected, tag)) {
        throw pixelPasswordIncorrect();
      }
      var plain = await aesCbc(false, derived.subarray(0, 16), iv, ct);
      if (fromUtf8(plain) !== 'pixel-account-v1') {
        throw pixelPasswordIncorrect();
      }
      return true;
    }
    // true si le mot de passe Pixel est bon, false s'il est
    // incorrect, lève si le serveur Pixel est injoignable (à ne
    // pas confondre avec un mot de passe faux).
    async function tryPixelAccountPassword(pseudo, password) {
      try {
        await verifyPixelAccountPassword(pseudo, password);
        return true;
      } catch (e) {
        if (e && e.pixelPasswordIncorrect) return false;
        throw e;
      }
    }
    // Type de connexion pour l'UI : 'pixel' si le flag public est
    // posé, 'code' si compte Messages seul, 'unknown' si le
    // pseudo est introuvable ou la lecture échoue.
    async function loginKind(identifier) {
      try {
        var id = normalizeIdentifier(identifier);
        if (!id || validateIdentifier(id)) return 'unknown';
        var resolved = await resolveDestination(id);
        if (!resolved.entry || resolved.entry.removed) {
          return 'unknown';
        }
        return resolved.entry.pixelAccount ? 'pixel' : 'code';
      } catch (e) { return 'unknown'; }
    }

    // displayName optionnel (40 car. max) ; feat:3 toujours écrit.
    // pseudo = @pseudo OU numéro (normalisé en chiffres
    // internationaux). options.showPhone : afficher le numéro
    // en clair sur le profil (choix explicite, défaut non).
    // Sans ce choix, seul phoneHash figure dans l'annuaire.
    async function register(pseudo, code, displayName, options) {
      pseudo = normalizeIdentifier(pseudo);
      var idErr = validateIdentifier(pseudo);
      if (idErr) throw WifiError(idErr);
      var showPhone = !!(options && options.showPhone);
      var existing = null, migrationUnknown = false;
      try {
        existing = await getJson('dir/' + pseudo);
      } catch (e) {
        if (!e.migrationUnknown) throw e;
        // Cloudflare dit 404, ancien serveur sature : creation
        // possible sur Cloudflare seul, sans jamais ecrire sur
        // l'ancien serveur. Un compte connu sur Cloudflare
        // reste une collision franche.
        migrationUnknown = true;
        existing = await getPrimaryJson('dir/' + pseudo);
      }
      if (existing != null && !existing.removed) {
        if (existing.movedTo) {
          throw WifiError('Le pseudo @' + pseudo + ' est l\'ancien pseudo de @'
            + normalizePseudo(existing.movedTo)
            + ' : il ne peut pas être réutilisé. Choisis-en un autre.');
        }
        if (existing.aliasTo) {
          throw WifiError('Ce numéro est déjà lié au pseudo @'
            + normalizePseudo(existing.aliasTo)
            + '. Connecte-toi avec ce pseudo ou ce numéro et ton mot de passe.');
        }
        throw WifiError((isPhoneId(pseudo)
          ? 'Ce numéro est déjà utilisé. Connecte-toi avec ce numéro et ton mot de passe si c\'est le tien.'
          : 'Le pseudo @' + pseudo + ' est déjà pris. Choisis-en un autre, ou connecte-toi avec ton mot de passe si c\'est le tien.'));
      }
      var pwErr = validatePassword(code);
      if (pwErr) throw WifiError(pwErr);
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
      if (isPhoneId(pseudo)) {
        entry.phoneHash = await sha256Hex(pseudo);
        entry.phoneShow = showPhone;
        if (showPhone) entry.phone = pseudo;
      }
      if (migrationUnknown) entry.createdDuringMigration = true;
      var devices = [myDevice(pair.pub)];
      putDevices(entry, devices);
      if (migrationUnknown) await putPrimaryJson('dir/' + pseudo, entry);
      else await putJson('dir/' + pseudo, entry);
      var check = migrationUnknown
        ? await getPrimaryJson('dir/' + pseudo)
        : await getJson('dir/' + pseudo);
      if (check == null || check.pub !== pair.pub) {
        throw WifiError('Le pseudo @' + pseudo + ' vient d\'être pris par quelqu\'un d\'autre. Choisis-en un autre.');
      }
      try {
        if (migrationUnknown) {
          await putPrimaryJson('inbox/' + pseudo, { v: 1, msgs: [] });
        } else {
          await putJson('inbox/' + pseudo, { v: 1, msgs: [] });
        }
      } catch (e) {}
      clearKey('pm_old_pseudo');
      clearKey('pm_old_pseudos');
      rememberPixelAccount(false);
      saveIdentity(pseudo, pair);
      rememberDeviceAuth(pseudo, pair.pub);
      saveMyProfile(name, '');
      storage.set('pm_primary_pub', pair.pub);
      if (isPhoneId(pseudo)) {
        storage.set('pm_phone', pseudo);
        storage.set('pm_phone_show', showPhone ? '1' : '0');
      } else {
        clearKey('pm_phone');
        clearKey('pm_phone_show');
      }
      await pinDevices(pseudo, devices);
      return pseudo;
    }

        async function login(pseudo, code) {
      pseudo = normalizeIdentifier(pseudo);
      var requestedId = pseudo;
      var first = await getJson('dir/' + pseudo);
      if (first != null && first.aliasTo) {
        pseudo = normalizePseudo(first.aliasTo);
      }
      var entry = pseudo === requestedId ? first
        : await getJson('dir/' + pseudo);
      if (entry == null || entry.removed) {
        throw WifiError('Le pseudo @' + pseudo + ' n\'existe pas encore. Vérifie l\'orthographe, ou crée-le.');
      }
      if (entry.movedTo) {
        var resolved = await resolveDestination(pseudo);
        throw WifiError('Le pseudo @' + pseudo + ' a changé : connecte-toi '
          + 'avec @' + resolved.pseudo + ' et ton mot de passe.');
      }
      if (!code) {
        throw WifiError(entry.pixelAccount
          ? 'Entre le mot de passe de ton compte Pixel.'
          : 'Entre ton mot de passe.');
      }
      var pixelLinked = !!entry.pixelAccount;
      if (pixelLinked) {
        // Compte lié : mot de passe du compte Pixel uniquement,
        // le mot de passe Messages (ancien code) est refusé.
        try {
          await verifyPixelAccountPassword(
            entry.pixelAccountPseudo || pseudo, code);
        } catch (ePix) {
          if (ePix && ePix.pixelPasswordIncorrect) {
            throw WifiError('Mot de passe du compte Pixel incorrect pour @'
              + pseudo + '. Ce compte est lié à un compte Pixel : '
              + 'connecte-toi avec le mot de passe de ton compte '
              + 'Pixel, pas avec un ancien mot de passe Messages.');
          }
          throw ePix;
        }
      } else {
        // Compte Messages seul : mot de passe Messages (ancien
        // code numérique accepté tel quel). Si le hash est
        // absent ou le mot de passe faux, repli sur le mot de
        // passe Pixel (compte lié pas encore flagué) ; succès =
        // connexion + pose du flag public pixelAccount.
        var messagesOk = false;
        if (entry.hash && entry.salt) {
          var actual = await pbkdf2(code, unb64(entry.salt),
            entry.iter || PBKDF2_ITERATIONS);
          messagesOk = constantTimeEquals(unb64(entry.hash), actual);
        }
        if (!messagesOk) {
          var pixelOk = false, pixelErr = null;
          try {
            pixelOk = await tryPixelAccountPassword(pseudo, code);
          } catch (ePix2) { pixelErr = ePix2; }
          if (pixelOk) {
            entry.pixelAccount = true;
            pixelLinked = true;
          } else if (!entry.hash || !entry.salt) {
            throw WifiError('Le compte @' + pseudo + ' est en cours de '
              + 'migration vers le nouveau serveur : il n\'est pas '
              + 'supprime. Sur un appareil deja connecte a ce compte, '
              + 'ouvre Parametres > Changer mon mot de passe (meme mot '
              + 'de passe accepte) pour reparer, puis reessaie ici.'
              + (pixelErr
                ? ' Si ce compte est lie a un compte Pixel, la '
                  + 'verification du mot de passe Pixel est impossible '
                  + 'pour le moment (serveur injoignable) : reessaie.'
                : ' Si ce compte est lie a un compte Pixel, entre le '
                  + 'mot de passe de ton compte Pixel.'));
          } else if (pixelErr) {
            throw WifiError('Mot de passe incorrect pour @' + pseudo
              + '. Si ton compte est lié à un compte Pixel, la '
              + 'vérification de son mot de passe est impossible pour '
              + 'le moment (serveur injoignable) : réessaie.');
          } else {
            throw WifiError('Mot de passe incorrect pour @' + pseudo
              + ' : ni le mot de passe Messages ni le mot de passe '
              + 'du compte Pixel ne correspondent.');
          }
        }
      }
      rememberPixelAccount(pixelLinked);
      // Reconnexion sur un appareil qui a déjà une clé pour ce
      // pseudo : la réutiliser (les non-lus chiffrés pour elle
      // restent lisibles) et simplement ré-ajouter l'appareil.
      var existingId = identity();
      var pair = (existingId && existingId.pseudo === pseudo
          && existingId.pub && existingId.priv
          && !findDevice(devicesFromEntry(entry),
            deviceId(), existingId.pub))
        ? { pub: existingId.pub, priv: existingId.priv }
        : await generateKeyPair();
      if (entry.adminCreated) {
        // Compte cree par l'admin : cle provisoire remplacee.
        delete entry.adminCreated;
        entry.pub = pair.pub;
        entry.rotated = Date.now();
        putDevices(entry, [myDevice(pair.pub)]);
        await putJson('dir/' + pseudo, entry, true);
        saveIdentity(pseudo, pair);
        rememberDeviceAuth(pseudo, pair.pub);
        storage.set('pm_primary_pub', pair.pub);
        var aprofile = profileFromEntry(entry);
        saveMyProfile(aprofile.name, aprofile.avatar);
        await pinDevices(pseudo, devicesFromEntry(entry));
        return pseudo;
      }

      // Ajout de l'appareil résistant aux écritures concurrentes
      // des autres téléphones (relecture + fusion + réessais).
      entry = await publishOwnDevice(pseudo, pair.pub, entry,
        pixelLinked);
      var devices = devicesFromEntry(entry);
      saveIdentity(pseudo, pair);
      rememberDeviceAuth(pseudo, pair.pub);
      storage.set('pm_primary_pub', entry.pub || '');
      // Nom/avatar déjà sur le serveur : gardés en local.
      var profile = profileFromEntry(entry);
      saveMyProfile(profile.name, profile.avatar);
      // Pseudo issu d'un changement : continuer à drainer
      // l'ancienne boîte (messages d'anciennes applis).
      if (entry.movedFrom) {
        saveAlias(entry.movedFrom, pseudo);
        rememberOldPseudo(normalizePseudo(entry.movedFrom));
      }
await pinDevices(pseudo, devices);
      if (isPhoneId(requestedId)) {
        storage.set('pm_phone', requestedId);
        storage.set('pm_phone_show', entry.phoneShow ? '1' : '0');
      } else if (isPhoneId(pseudo)) {
        storage.set('pm_phone', pseudo);
        storage.set('pm_phone_show', entry.phoneShow ? '1' : '0');
      } else if (entry.phone && entry.phoneShow) {
        storage.set('pm_phone', entry.phone);
        storage.set('pm_phone_show', '1');
      }
      return pseudo;
    }

    // Vérifie le mot de passe actuel (compte Pixel si lié, sinon
    // mot de passe Messages avec repli Pixel + pose du flag) +
    // que la clé locale est bien celle publiée pour mon pseudo.
    // Retourne mon entrée dir.
    async function verifyMyCode(code) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var entry = await getJson('dir/' + me);
      if (entry == null || entry.movedTo) {
        throw WifiError('Ton pseudo @' + me + ' est introuvable sur le serveur'
          + (entry && entry.movedTo
            ? ' (il a changé pour @' + normalizePseudo(entry.movedTo) + ')'
            : '')
          + '. Reconnecte-toi avec ton mot de passe.');
      }
var mine = identity() && findDevice(
        devicesFromEntry(entry), deviceId(), identity().pub);
      if (!mine || identity().pub !== mine.pub) {
        if (identity() && entry.pub === identity().pub) {
          var devices = addOrReplaceDevice(
            devicesFromEntry(entry), myDevice(identity().pub));
          putDevices(entry, devices);
          await (isProvisionalEntry(entry) ? putPrimaryJson('dir/' + me, entry) : putJson('dir/' + me, entry));
        } else {
          throw WifiError('Cet appareil n\'est pas connecté à @' + me
            + '. Reconnecte-toi ici avec ton mot de passe pour '
            + 'ajouter cet appareil.');
        }
      }
      if (!code) {
        throw WifiError(entry.pixelAccount
          ? 'Entre le mot de passe de ton compte Pixel.'
          : 'Entre ton mot de passe actuel.');
      }
      if (entry.pixelAccount) {
        // Compte lié : mot de passe Pixel uniquement.
        try {
          await verifyPixelAccountPassword(
            entry.pixelAccountPseudo || me, code);
        } catch (ePix) {
          if (ePix && ePix.pixelPasswordIncorrect) {
            throw WifiError('Mot de passe du compte Pixel incorrect pour @'
              + me + '. Ce compte est lié à un compte Pixel : entre '
              + 'le mot de passe de ton compte Pixel, pas un ancien '
              + 'mot de passe Messages.');
          }
          throw ePix;
        }
        rememberPixelAccount(true);
        return entry;
      }
      if (!entry.hash || !entry.salt) {
        // Compte lié pas encore flagué ? Le mot de passe Pixel
        // pose le flag sans créer de hash Messages.
        var pixelOkNoHash = false;
        try {
          pixelOkNoHash = await tryPixelAccountPassword(me, code);
        } catch (ePix2) { /* serveur Pixel injoignable : réparation ci-dessous */ }
        if (pixelOkNoHash) {
          entry.pixelAccount = true;
          rememberPixelAccount(true);
          await putPrimaryJson('dir/' + me, entry);
          return entry;
        }
        // Entree provisoire (migration, hash encore sur Mantle sature) :
        // cet appareil est deja connecte (cle locale = appareil publie),
        // le mot de passe saisi devient celui verifie sur Cloudflare.
        var rsalt = randomBytes(16);
        entry.salt = b64(rsalt);
        entry.hash = b64(await pbkdf2(code, rsalt, PBKDF2_ITERATIONS));
        entry.iter = PBKDF2_ITERATIONS;
        delete entry.migratedPending;
        await putPrimaryJson('dir/' + me, entry);
        return entry;
      }
      var actual = await pbkdf2(code, unb64(entry.salt),
        entry.iter || PBKDF2_ITERATIONS);
      if (!constantTimeEquals(unb64(entry.hash), actual)) {
        // Repli compte Pixel pas encore flagué : succès = flag posé.
        var pixelOk = false, pixelErr = null;
        try {
          pixelOk = await tryPixelAccountPassword(me, code);
        } catch (ePix3) { pixelErr = ePix3; }
        if (pixelOk) {
          entry.pixelAccount = true;
          rememberPixelAccount(true);
          await putJson('dir/' + me, entry);
          return entry;
        }
        throw WifiError('Mot de passe actuel incorrect pour @' + me
          + (pixelErr
            ? '. Si ton compte est lié à un compte Pixel, la '
              + 'vérification de son mot de passe est impossible pour '
              + 'le moment (serveur injoignable) : réessaie.'
            : ' : ni le mot de passe Messages ni le mot de passe '
              + 'du compte Pixel ne correspondent.'));
      }
      rememberPixelAccount(false);
      return entry;
    }

    // Change le mot de passe Messages : ancien vérifié, nouveau
    // sel + hash, clés/nom/avatar inchangés, feat:3. Compte lié
    // à un compte Pixel : refusé, le mot de passe se change dans
    // le compte Pixel.
    async function changeCode(currentCode, newCode) {
      var err = validatePassword(newCode);
      if (err) throw WifiError(err);
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var current = await getJson('dir/' + me);
      if (current && current.pixelAccount) {
        throw WifiError('Ce compte est lié à un compte Pixel : le '
          + 'mot de passe se change dans ton compte Pixel, pas ici.');
      }
      var entry = await verifyMyCode(currentCode);
      if (entry.pixelAccount) {
        // Liaison découverte par le repli Pixel de verifyMyCode.
        throw WifiError('Ce compte est lié à un compte Pixel : le '
          + 'mot de passe se change dans ton compte Pixel, pas ici.');
      }
      var salt = randomBytes(16);
      entry.salt = b64(salt);
      entry.hash = b64(await pbkdf2(newCode, salt, PBKDF2_ITERATIONS));
      entry.iter = PBKDF2_ITERATIONS;
      entry.feat = FEAT;
      delete entry.migratedPending;
      await putJson('dir/' + myPseudo(), entry);
      var check = await getJson('dir/' + myPseudo());
if (!check || check.hash !== entry.hash) {
        throw WifiError('Le changement de mot de passe n\'a pas pu être confirmé sur le serveur. Réessaie.');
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
      var existingMine = existing && findDevice(devicesFromEntry(existing), deviceId(), identity().pub);
      var resume = existing != null && existingMine && existingMine.pub === identity().pub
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
putDevices(newEntry, devicesFromEntry(entry));
        if (entry.pixelAccount) {
          newEntry.pixelAccount = true;
          // Le compte Pixel garde son pseudo d'origine : son
          // namespace reste dérivé de celui-ci.
          newEntry.pixelAccountPseudo =
            entry.pixelAccountPseudo || me;
        }
        if (entry.name) newEntry.name = entry.name;
        if (entry.avatar) newEntry.avatar = entry.avatar;
        if (entry.phoneHash) newEntry.phoneHash = entry.phoneHash;
        if (typeof entry.phoneShow === 'boolean') {
          newEntry.phoneShow = entry.phoneShow;
        }
        if (entry.phone) newEntry.phone = entry.phone;
        if (!newEntry.phoneHash && isPhoneId(me)) {
          newEntry.phoneHash = await sha256Hex(me);
          newEntry.phoneShow = myPhoneShown();
          if (newEntry.phoneShow) newEntry.phone = me;
        }
        await putJson('dir/' + newPseudo, newEntry);
        // Anti-course : relire et vérifier que c'est bien mon
        // entrée (même modèle que register, MantleDB n'a pas de
        // création conditionnelle).
        var check = await getJson('dir/' + newPseudo);
        var checkMine = check && findDevice(devicesFromEntry(check), deviceId(), identity().pub);
        if (check == null || !checkMine || checkMine.pub !== identity().pub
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
      // L'alias numéro suit le nouveau pseudo.
      var linkedPhone = myPhone() || (isPhoneId(me) ? me : '');
      if (linkedPhone) {
        try {
          await putJson('dir/' + linkedPhone,
            { v: 1, aliasTo: newPseudo, feat: FEAT });
          storage.set('pm_phone', linkedPhone);
        } catch (e) { /* réparable via Paramètres > Mon numéro */ }
      }
      rememberOldPseudo(me);
saveAlias(me, newPseudo);
      await pinDevices(newPseudo, devicesFromEntry(entry));
      return newPseudo;
    }

    // Déconnexion locale : efface pseudo, clés, nom/avatar
    // propres et ancien pseudo. Préserve l'historique
    // (pm_convs, pm_thread_*), les épinglages et les profils des
    // contacts. Reconnexion possible avec @ + mot de passe (les
    // non-lus chiffrés pour l'ancienne clé seront illisibles,
    // comme toute reconnexion).
function logout() {
      var me = myPseudo();
      var myId = deviceId();
      var myPub = identity() ? identity().pub : '';
      var logoutAt = Date.now();
      if (me && myPub) {
        (async function () {
          try {
            var entry = await getJson('dir/' + me);
            if (!entry || entry.movedTo) return;
            var devices = devicesFromEntry(entry);
            var kept = devices.filter(function (d) {
              return !(d.id === myId && d.pub === myPub
                && (d.seen || 0) <= logoutAt);
            });
            if (kept.length === devices.length) return;
            if (!kept.length) {
              delete entry.devices;
              entry.feat = FEAT;
            } else {
              putDevices(entry, kept);
              if (!kept.some(function (d) { return d.pub === entry.pub; })) {
                entry.pub = kept[0].pub;
              }
            }
            await (isProvisionalEntry(entry) ? putPrimaryJson('dir/' + me, entry) : putJson('dir/' + me, entry));
          } catch (e) {}
        })();
      }
      clearKey('pm_identity');
      clearKey('pm_device_auth');
      clearKey('pm_pixel_account');
      clearKey('pm_my_profile');
      clearKey('pm_phone');
      clearKey('pm_phone_show');
      clearKey('pm_primary_pub');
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

    // ---------- Mon numéro en plus du pseudo ----------
    function myPhone() {
      var p = storage.get('pm_phone') || '';
      if (isPhoneId(p)) return p;
      var me = myPseudo();
      return isPhoneId(me || '') ? me : '';
    }
    function myPhoneShown() {
      return storage.get('pm_phone_show') === '1';
    }
    // Numéro affiché d'un contact : seulement s'il a choisi
    // explicitement de le montrer (phone en clair + phoneShow).
    function shownPhoneFor(pseudo) {
      var p = storage.get('pm_phone_shown_' + pseudo) || '';
      if (isPhoneId(p)) return p;
      return contactProfile(pseudo).phone || '';
    }
    // Lie mon numéro à mon pseudo : alias dir/<numero> =
    // {aliasTo: pseudo}. Le numéro n'est en clair dans mon
    // entrée que si show (choix explicite) ; sinon phoneHash
    // seul, jamais affiché. Attention : toute personne qui
    // connaît le numéro peut alors me trouver et m'écrire.
    async function linkPhone(rawPhone, show) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var phone = normalizePhone(rawPhone);
      if (!phone) {
        throw WifiError('Numéro invalide. Exemple : 06 12 34 56 78 '
          + 'ou +33 6 12 34 56 78.');
      }
      show = !!show;
      var entry = await assertOwnIdentityCurrent(true);
      if (entry == null) entry = await getJson('dir/' + me, true);
      if (entry == null) {
        throw WifiError('Ton pseudo @' + me + ' est introuvable sur le serveur. Reconnecte-toi avec ton mot de passe.');
      }
      if (isPhoneId(me)) {
        if (phone !== me) {
          throw WifiError('Ton identifiant est déjà ton numéro '
            + formatPhone(me) + '.');
        }
        // Identifiant = numéro : seul le choix d'affichage change.
        entry.phoneHash = await sha256Hex(phone);
        entry.phoneShow = show;
        if (show) entry.phone = phone; else delete entry.phone;
        entry.feat = FEAT;
        await (isProvisionalEntry(entry) ? putPrimaryJson('dir/' + me, entry) : putJson('dir/' + me, entry));
        storage.set('pm_phone', phone);
        storage.set('pm_phone_show', show ? '1' : '0');
        return phone;
      }
      var existing = await getJson('dir/' + phone);
      if (existing != null && !existing.removed
          && existing.aliasTo && existing.aliasTo !== me) {
        throw WifiError('Ce numéro est déjà lié à un autre pseudo.');
      }
      if (existing != null && !existing.removed && !existing.aliasTo
          && existing.pub) {
        throw WifiError('Ce numéro est déjà utilisé par un autre compte.');
      }
      // Ancien numéro différent : retirer son alias d'abord.
      var oldPhone = myPhone();
      if (oldPhone && oldPhone !== phone) {
        try {
          await putJson('dir/' + oldPhone,
            { v: 1, removed: true, feat: FEAT });
        } catch (e) {}
      }
      await putJson('dir/' + phone,
        { v: 1, aliasTo: me, feat: FEAT });
      entry.phoneHash = await sha256Hex(phone);
      entry.phoneShow = show;
      if (show) entry.phone = phone; else delete entry.phone;
      entry.feat = FEAT;
      await (isProvisionalEntry(entry) ? putPrimaryJson('dir/' + me, entry) : putJson('dir/' + me, entry));
      storage.set('pm_phone', phone);
      storage.set('pm_phone_show', show ? '1' : '0');
      return phone;
    }
    async function unlinkPhone() {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      if (isPhoneId(me)) {
        throw WifiError('Ton identifiant est ton numéro : il ne peut '
          + 'pas être retiré. Tu peux seulement choisir de ne pas '
          + 'l\'afficher sur ton profil.');
      }
      var phone = myPhone();
      if (!phone) return;
      await putJson('dir/' + phone,
        { v: 1, removed: true, feat: FEAT });
      var entry = await assertOwnIdentityCurrent(true);
      if (entry != null) {
        delete entry.phone;
        delete entry.phoneHash;
        delete entry.phoneShow;
        entry.feat = FEAT;
        await (isProvisionalEntry(entry) ? putPrimaryJson('dir/' + me, entry) : putJson('dir/' + me, entry));
      }
      clearKey('pm_phone');
      clearKey('pm_phone_show');
    }

    async function lookupPublicKey(pseudo, forcePin, priority) {
      var resolved = await resolveDestination(pseudo, priority, forcePin);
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
      var resolved = await resolveDestination(pseudo, false, force);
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
        var entry;
        try { entry = await getJson('dir/' + me); }
        catch (eMig) {
          if (!eMig.migrationUnknown) throw eMig;
          entry = await republishOwnDirectoryIfMissing();
        }
        if (entry == null) return null;
var devices = devicesFromEntry(entry);
        var mine = identity() && findDevice(devices, deviceId(), identity().pub);
        if (!mine || identity().pub !== mine.pub) {
          if (!identity() || identity().pub !== entry.pub) return null;
          devices = addOrReplaceDevice(devices, myDevice(identity().pub));
          mine = findDevice(devices, deviceId(), identity().pub);
        }
        storage.set('pm_primary_pub', entry.pub || '');
        cacheDevices(me, devices);
        if (entry.phone && entry.phoneShow) {
          storage.set('pm_phone', entry.phone);
          storage.set('pm_phone_show', '1');
        } else if (!entry.phoneHash && !isPhoneId(me)) {
          clearKey('pm_phone');
          clearKey('pm_phone_show');
        } else if (typeof entry.phoneShow === 'boolean'
            && myPhone()) {
          storage.set('pm_phone_show', entry.phoneShow ? '1' : '0');
        }
        if (gen !== profileWriteGen) return myProfile();
        var profile = profileFromEntry(entry);
        saveMyProfile(profile.name, profile.avatar);
if (!(parseInt(entry.feat, 10) >= FEAT)
            || refreshMyDeviceCaps(mine) || !entry.devices
            || Date.now() - (mine.seen || 0) > 24 * 60 * 60 * 1000) {
          mine.seen = Date.now();
          putDevices(entry, devices);
          await (isProvisionalEntry(entry) ? putPrimaryJson('dir/' + me, entry) : putJson('dir/' + me, entry));
        }
        publishSearchIndex(false);
        return myProfile();
      } catch (e) { return null; }
    }

    // Modifie mon entrée d'annuaire : GET, vérifie que pub est ma
    // clé locale, applique mutate(entry), feat:3, PUT, cache local.
    async function updateMyDirectory(mutate, priority) {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var entry;
      try { entry = await getJson('dir/' + me, priority); }
      catch (eMig) {
        if (!eMig.migrationUnknown) throw eMig;
        entry = await republishOwnDirectoryIfMissing();
        if (!entry) throw eMig;
      }
      cacheJson('dir/' + me, entry);
      if (entry == null) {
        throw WifiError('Ton pseudo @' + me + ' est introuvable sur le serveur. Reconnecte-toi avec ton mot de passe.');
      }
      if (entry.movedTo) {
        throw WifiError('Ton pseudo a changé pour @'
          + normalizePseudo(entry.movedTo)
          + ' (autre appareil ?). Reconnecte-toi ici avec ce pseudo et ton mot de passe.');
      }
var devices = devicesFromEntry(entry);
      var mine = identity() && findDevice(devices, deviceId(), identity().pub);
      if (!mine || identity().pub !== mine.pub) {
        if (identity() && entry.pub === identity().pub) {
          devices = addOrReplaceDevice(devices, myDevice(identity().pub));
          putDevices(entry, devices);
        } else {
          throw WifiError('Cet appareil n\'est pas connecté à @' + me
            + '. Reconnecte-toi ici avec ton mot de passe pour '
            + 'ajouter cet appareil.');
        }
      }
      mutate(entry);
      entry.feat = FEAT;
      // Photo/nom : annoncer aussi feat:7 + capacités d'appel
      // sur CET appareil (devices[]), sinon les stories et les
      // appels des autres ne seront pas chiffrés pour lui.
      var myDev = findDevice(devices, deviceId(), identity().pub);
      if (myDev) { refreshMyDeviceCaps(myDev); myDev.seen = Date.now(); }
      putDevices(entry, devices);
      cacheDevices(me, devices);
      profileWriteGen++;
      await (isProvisionalEntry(entry) ? putPrimaryJson('dir/' + me, entry) : putJson('dir/' + me, entry, priority));
      var profile = profileFromEntry(entry);
      saveMyProfile(profile.name, profile.avatar);
      return myProfile();
    }
    async function setDisplayName(name) {
      var clean = cleanDisplayName(name);
      var profile = await withPriority(function () {
        return updateMyDirectory(function (entry) {
          if (clean) entry.name = clean; else delete entry.name;
        }, true);
      });
      publishSearchIndex(true);
      return profile;
    }
    // avatarB64 : JPEG base64 sans préfixe data:, 20000 car. max.
    // File persistante : un 429 ne fait jamais perdre la photo.
    function queueAvatar(avatarB64) {
      saveJson('pm_pending_avatar', {
        avatar: avatarB64 || '', retryAt: 0, attempts: 0
      });
      var profile = myProfile();
      saveMyProfile(profile.name, avatarB64 || '');
    }
    function hasPendingAvatar() {
      return !!loadJson('pm_pending_avatar', null);
    }
    async function processPendingAvatar() {
      var pending = loadJson('pm_pending_avatar', null);
      if (!pending || !myPseudo()) return true;
      if (Date.now() < (pending.retryAt || 0)) return false;
      try {
        await withPriority(function () {
          return updateMyDirectory(function (entry) {
            if (pending.avatar) entry.avatar = pending.avatar;
            else delete entry.avatar;
          }, true);
        });
        clearKey('pm_pending_avatar');
        return true;
      } catch (e) {
        pending.attempts = (pending.attempts || 0) + 1;
        pending.retryAt = Date.now() + (e.rateLimited
          ? Math.min(30000, e.retryAfterMs || 5000)
          : Math.min(30000, 5000 * Math.pow(2,
              Math.min(3, pending.attempts))));
        saveJson('pm_pending_avatar', pending);
        throw e;
      }
    }
    async function setAvatar(avatarB64) {
      var clean = cleanAvatar(avatarB64);
      if (!clean) {
        throw WifiError('Photo de profil trop lourde ou illisible (vignette JPEG de 20 000 caractères base64 maximum).');
      }
      queueAvatar(clean);
      await processPendingAvatar();
      return myProfile();
    }
    async function removeAvatar() {
      queueAvatar('');
      await processPendingAvatar();
      return myProfile();
    }

    async function refreshDirectoryIfNeeded() {
      try {
        var me = myPseudo();
        if (!me) return;
        var last = parseInt(storage.get('pm_dir_refresh') || '0', 10);
        if (Date.now() - last < 24 * 60 * 60 * 1000) return;
        var entry = await getJson('dir/' + me);
        if (entry == null) return;
var devices = devicesFromEntry(entry);
        var mine = findDevice(devices, deviceId(), identity().pub);
        if (!mine || identity().pub !== mine.pub) {
          if (identity().pub !== entry.pub) return;
          devices = addOrReplaceDevice(devices, myDevice(identity().pub));
          mine = findDevice(devices, deviceId(), identity().pub);
        }
        refreshMyDeviceCaps(mine);
        mine.seen = Date.now();
        putDevices(entry, devices);
        await (isProvisionalEntry(entry) ? putPrimaryJson('dir/' + me, entry) : putJson('dir/' + me, entry));
        cacheDevices(me, devices);
        storage.set('pm_dir_refresh', String(Date.now()));
      } catch (e) {}
    }

    // ---------- Stockage local ----------
    function loadConvs() { return loadJson('pm_convs', []); }
    function conversationDeletedAt(pseudo) {
      return loadJson('pm_deleted_convs', {})[pseudo] || 0;
    }
    function assertNotDeleted(pseudo, date) {
      if (conversationDeletedAt(pseudo) >= (date || 0) && date) {
        var e = WifiError('Envoi annulé : discussion supprimée.');
        e.cancelled = true; throw e;
      }
    }
    function deleteConversation(pseudo) {
      var convs = loadConvs().filter(function (c) {
        return c.pseudo !== pseudo;
      });
      saveJson('pm_convs', convs);
      if (storage.remove) storage.remove('pm_thread_' + pseudo); else storage.set('pm_thread_' + pseudo, '[]');
      var deleted = loadJson('pm_deleted_convs', {});
      deleted[pseudo] = Date.now();
      saveJson('pm_deleted_convs', deleted);
      // Discussion supprimée : sauf ami, un futur message de
      // cette personne repassera par Demandes de message.
      try {
        if (friendStateFor(pseudo) !== 'friend') {
          var state = msgReqState();
          var key = msgReqKey(state.accepted, pseudo);
          if (key) { delete state.accepted[key]; saveMsgReqState(state); }
        }
      } catch (e) {}
    }
    function touchConv(pseudo, lastBody, date, unreadDelta, resetUnread) {
      var deleted = loadJson('pm_deleted_convs', {});
      var deletedAt = deleted[pseudo] || 0;
      if (deletedAt) {
        if (!date || date <= deletedAt) return;
        delete deleted[pseudo];
        saveJson('pm_deleted_convs', deleted);
      }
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
      ids.forEach(function (x) {
        var ackId = String(x || '');
        var at = ackId.indexOf('@');
        set[at > 0 ? ackId.substring(0, at) : ackId] = true;
      });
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
      var ack = await getJson('ack/' + resolved.pseudo, false);
      if (ack == null && resolved.pseudo !== pseudo) {
        ack = await getJson('ack/' + pseudo, false);
      }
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
          if (m.mine && m.pending && !m.kind && conversationDeletedAt(c.pseudo) < m.date) {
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
          if (m.mine && m.pending && m.kind && m.media && conversationDeletedAt(c.pseudo) < m.date) {
            out.push({ pseudo: c.pseudo, msg: m });
          }
        });
      });
      return out;
    }

    // ---------- Envoi / réception ----------
    // Destination réelle + clé d'un contact (suit movedTo,
    // épinglage vérifié). Erreur claire si le pseudo n'existe pas.
    async function resolveRecipient(to, priority, opts) {
      to = normalizeIdentifier(to);
      var resolved = await resolveDestination(to, priority, false, opts);
      if (resolved.entry == null) {
        // Numéro délié/introuvable : jamais de repli cache, la
        // boîte inbox/<numero> n'est lue par personne. Signal
        // d'appel : jamais non plus le cache persistant
        // d'appareils (un appareil révoqué pourrait sonner).
        var cached = (isPhoneId(to) || (opts && opts.callSignal))
          ? [] : cachedDevices(to);
        if (cached.length) {
          return {
            dest: isPhoneId(to) ? to : resolveLocalAlias(to),
            pub: cached[0].pub, devices: cached
          };
        }
        throw WifiError('Le pseudo ' + displayId(to)
          + ' n\'existe pas encore. Demande-lui d\'ouvrir Pixel Messages et de créer son pseudo.');
      }
      var pub = await acceptResolvedKey(to, resolved, false);
      var devices = devicesFromEntry(resolved.entry);
      if (pub == null || !devices.length) {
        throw WifiError('Le pseudo ' + displayId(to)
          + ' n\'existe pas encore. Demande-lui d\'ouvrir Pixel Messages et de créer son pseudo.');
      }
      return { dest: resolved.pseudo, pub: pub, devices: devices };
    }
    function newEnvelopeId() {
      return (typeof crypto !== 'undefined' && crypto.randomUUID)
        ? crypto.randomUUID()
        : 'm-' + Date.now() + '-' + Math.random().toString(36).slice(2)
          + Math.random().toString(36).slice(2);
    }
    function envelope(id, from, to, date, dev, fromDev, ctl, sealed) {
      var msg = {
        id: id, from: from, to: to, date: date,
        wk: sealed.wk, iv: sealed.iv, ct: sealed.ct,
        mac: sealed.mac, sig: sealed.sig
      };
      if (dev) msg.dev = dev;
      if (fromDev) msg.fromDev = fromDev;
      if (ctl) msg.ctl = ctl;
      return msg;
    }
    // Fusionne des enveloppes (une par appareil destinataire)
    // dans inbox/<box> : fusion par id@dev, purge seulement les
    // copies acquittées (id@dev, ou id seul pour les anciennes
    // enveloppes sans dev), plafond 12 messages distincts
    // non-sync et MAX_BOX_BYTES. onAck(ids) optionnel.
    // opts.skipAck (signal d'appel) : pas de GET ack, il ne
    // sert qu'à purger les acquittés. Le GET de vérification
    // après POST est gardé (anti-écrasement concurrent).
    async function putEnvelopes(boxPseudo, envelopes, fullMessage, onAck, priority, verify, opts) {
      for (var attempt = 0; attempt < 3; attempt++) {
        var box = await getJson('inbox/' + boxPseudo, priority, opts);
        var msgs = (box && box.msgs) || [];
        var acked = {};
        try {
          var ack = (verify === false || (opts && opts.skipAck)
              || (msgs.length < 10
              && JSON.stringify(box || {}).length < 30000))
            ? null : await getJson('ack/' + boxPseudo, priority, opts);
          if (ack && ack.ids) {
            ack.ids.forEach(function (x) { acked[x] = true; });
            if (onAck) onAck(ack.ids);
          }
        } catch (e) {}
        var kept = [], presentKeys = {}, distinctIds = {};
        msgs.forEach(function (m) {
          if (!m || !m.id) return;
          var dev = m.dev || '';
          var key = m.id + '@' + dev;
          if (acked[key] || (!dev && acked[m.id])) return;
          kept.push(m);
          presentKeys[key] = true;
          if (m.ctl !== 'sync') distinctIds[m.id] = true;
        });
        var added = 0;
        for (var i = 0; i < envelopes.length; i++) {
          var e = envelopes[i];
          var ekey = e.id + '@' + (e.dev || '');
          if (presentKeys[ekey]) continue;
          if (e.ctl !== 'sync' && !distinctIds[e.id]
              && Object.keys(distinctIds).length >= MAX_BOX_MESSAGES) {
            throw WifiError(fullMessage);
          }
          kept.push(e);
          added++;
          presentKeys[ekey] = true;
          if (e.ctl !== 'sync') distinctIds[e.id] = true;
        }
        if (!added) return;
        var newBox = { v: 1, msgs: kept };
        if (JSON.stringify(newBox).length > MAX_BOX_BYTES) {
          throw WifiError(fullMessage);
        }
        await putJson('inbox/' + boxPseudo, newBox, priority, opts);
        if (verify === false) return;
        var verifyBox = await getJson('inbox/' + boxPseudo, priority, opts);
        var verifyKeys = {};
        ((verifyBox && verifyBox.msgs) || []).forEach(function (m) {
          if (m && m.id) verifyKeys[m.id + '@' + (m.dev || '')] = true;
        });
        var all = envelopes.every(function (e) {
          return verifyKeys[e.id + '@' + (e.dev || '')];
        });
        if (all) return;
      }
      throw WifiError('Envoi impossible pour le moment, réessaie.');
    }
    // Copie de synchro d'un événement amis vers mes autres
    // appareils (best effort, jamais bloquant) :
    // \u0001FRIENDSYNC1|{friendType,peer,name,date}, ctl:sync.
    async function sendFriendSync(type, peer, name) {
      try {
        var me = myPseudo();
        var ownEntry = await assertOwnIdentityCurrent(true);
        if (!me || ownEntry == null) return;
        var date = Date.now();
        var plain = '\u0001FRIENDSYNC1|' + JSON.stringify({
          friendType: type, peer: peer, name: name || '', date: date
        });
        var copies = [];
        var others = devicesFromEntry(ownEntry).filter(function (d) {
          return d.id !== deviceId();
        });
        for (var i = 0; i < others.length; i++) {
          var syncId = newEnvelopeId() + '-sync-' + others[i].id;
          var sealed = await seal(plain, others[i].pub,
            identity().priv, aad(me, me, syncId, date));
          copies.push(envelope(syncId, me, me, date, others[i].id,
            deviceId(), 'sync', sealed));
        }
        if (copies.length) {
          await putEnvelopes(me, copies, 'Boîte de synchronisation pleine.', null, false, false);
        }
      } catch (e) { /* bonus multi-appareils, jamais bloquant */ }
    }
    function applyFriendSync(sync) {
      try {
        var type = sync.friendType || '';
        var peer = normalizeIdentifier(sync.peer || '');
        var name = cleanDisplayName(sync.name);
        var date = sync.date || Date.now();
        if (!peer) return false;
        var state = friendsState();
        var changed = false;
        if (type === 'friend_request') {
          if (!friendSection(state, 'friends')[peer]
              && !friendSection(state, 'outgoing')[peer]) {
            friendSection(state, 'outgoing')[peer] =
              { date: date, name: name };
            changed = true;
          }
        } else if (type === 'friend_accept') {
          friendSection(state, 'friends')[peer] =
            { date: date, name: name };
          delete friendSection(state, 'removed')[peer];
          delete friendSection(state, 'incoming')[peer];
          delete friendSection(state, 'outgoing')[peer];
          changed = true;
        } else if (type === 'friend_refuse') {
          delete friendSection(state, 'incoming')[peer];
          friendSection(state, 'refused')[peer] = date;
          changed = true;
        } else if (type === 'friend_cancel') {
          if (friendSection(state, 'outgoing')[peer]) changed = true;
          delete friendSection(state, 'outgoing')[peer];
        } else if (type === 'friend_remove') {
          if (friendSection(state, 'friends')[peer]) changed = true;
          delete friendSection(state, 'friends')[peer];
          friendSection(state, 'removed')[peer] = date;
        }
        if (changed) saveFriendsState(state);
        return changed;
      } catch (e) { return false; }
    }
    // to = pseudo du fil local (ou numéro) ; si le contact a
    // changé de @, inbox/AAD/ack visent la destination réelle.
    // Une copie chiffrée par appareil destinataire (dev +
    // fromDev) ; accusé Vu seulement vers les appareils
    // feat>=2 ; copie de synchro vers mes autres appareils
    // (ctl:sync, \u0001SYNC1|{peer,msgId,date,text}).
    async function sendMessage(to, id, text, date, control) {
      if (control) {
        if (nonEssentialPaused()) {
          throw rateError(Math.max(1000, cooldownRemainingMs()));
        }
        return sendMessageInternal(to, id, text, date, true);
      }
      return withPriority(function () {
        return sendMessageInternal(to, id, text, date, false);
      });
    }
    async function sendMessageInternal(to, id, text, date, control) {
      if (!control) assertNotDeleted(to, date);
      var priority = !control;
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var ownEntry = await assertOwnIdentityCurrent(priority);
      var recipient = await resolveRecipient(to, priority);
      var dest = recipient.dest;
      if (dest === me && !control) return;
      if (!control && isBlocked(dest)) {
        throw WifiError('Tu as bloqué ' + displayId(dest)
          + '. Débloque cette personne dans Amis pour lui écrire.');
      }
      // Écrire à quelqu'un = contact accepté (sa réponse ne
      // passera pas par Demandes de message) ; une demande en
      // attente de cette personne rejoint la discussion.
      if (!control) acceptLocal(dest);
      var envelopes = [];
      for (var i = 0; i < recipient.devices.length; i++) {
        var d = recipient.devices[i];
        if (control && !(d.feat >= 2)) continue;
        var sealed = await seal(text, d.pub, identity().priv,
          aad(me, dest, id, date));
        envelopes.push(envelope(id, me, dest, date, d.id, deviceId(),
          control ? 'seen' : null, sealed));
      }
      if (!envelopes.length) {
        throw WifiError('Aucun appareil joignable pour '
          + displayId(to) + '.');
      }
      await putEnvelopes(dest, envelopes,
        'La boîte de ' + displayId(to) + ' est pleine de messages non lus. Demande-lui d\'ouvrir Pixel Messages, puis réessaie.',
        function (ackIds) { markDelivered(to, ackIds); },
        priority, true);
      if (!control && ownEntry != null) {
        try {
          var plain = '\u0001SYNC1|' + JSON.stringify({
            peer: dest, msgId: id, date: date, text: text
          });
          var copies = [];
          var others = devicesFromEntry(ownEntry).filter(function (d) {
            return d.id !== deviceId();
          });
          for (var j = 0; j < others.length; j++) {
            var syncId = id + '-sync-' + others[j].id;
            var syncSealed = await seal(plain, others[j].pub,
              identity().priv, aad(me, me, syncId, date));
            copies.push(envelope(syncId, me, me, date, others[j].id,
              deviceId(), 'sync', syncSealed));
          }
          if (copies.length) {
            await putEnvelopes(me, copies,
              'Boîte de synchronisation pleine.', null, true, false);
          }
        } catch (e) {
          // Synchro bonus : le message au destinataire est parti.
        }
      }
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

    // ---------- Appels audio WebRTC (feat:7) ----------
    // Appareils d'un contact (annuaire frais) + verdict appels,
    // pour le bouton appel : canCall, Android trop ancien…
    async function contactCallInfo(pseudo) {
      var resolved = await resolveDestination(pseudo, true);
      if (resolved.entry == null) {
        return { pseudo: resolved.pseudo, exists: false,
          devices: [], support: callSupportForDevices([]) };
      }
      await acceptResolvedKey(pseudo, resolved, false);
      var devices = devicesFromEntry(resolved.entry).map(function (d) {
        return { id: d.id, feat: d.feat, name: d.name || '',
          calls: d.calls === true, video: d.video === true,
          acalls: d.acalls === true,
          platform: d.platform || '',
          sdk: d.sdk || 0, os: d.os || '', seen: d.seen || 0 };
      });
      return { pseudo: resolved.pseudo, exists: true,
        devices: devices, support: callSupportForDevices(devices) };
    }
    // Signalisation d'appel chiffrée E2E dans inbox/<contact>
    // (texte \u0001CALL1|{...}, ctl:"call", jamais affiché, pas
    // de copie de synchro vers mes autres appareils).
    // Ciblage strict : offer -> appareils feat>=7 ET calls ;
    // answer/decline/end/busy -> l'appareil targetDev (celui
    // qui a envoyé l'offre / répondu) s'il est feat>=7, sinon
    // les appareils compatibles appels. Jamais d'envoi vers un
    // appareil feat<7 : il afficherait le texte de contrôle.
    // ---------- Chemin rapide du signal d'appel ----------
    // Offer/answer/end ne doivent pas payer 2 GET annuaire
    // frais + miroir ancien serveur avant de partir (3-5 s de
    // sonnerie/raccroché). Si dir/<moi> et dir/<dest> sont en
    // cache mémoire (jsonCache, jamais le stockage persistant)
    // depuis moins de 10 min et sans movedTo/aliasTo, on les
    // réutilise pour le signal uniquement ; les messages
    // gardent le chemin frais complet. Cache absent, périmé,
    // déplacé, identité/appareil incohérent ou clé changée :
    // chemin actuel complet, mais serveur principal seul
    // (aucun mirror/merge ancien serveur pendant le signal).
    var CALL_DIR_CACHE_MS = 10 * 60 * 1000;
    var CALL_SIGNAL_OPTS = { primaryOnly: true, skipAck: true,
      callSignal: true };
    function freshCachedDirEntry(pseudo) {
      var hit = jsonCache['dir/' + pseudo];
      if (!hit || Date.now() - hit.at > CALL_DIR_CACHE_MS) return null;
      var entry = cloneJson(hit.value);
      if (!entry || entry.removed || entry.movedTo
          || entry.aliasTo) return null;
      return entry;
    }
    async function assertOwnIdentityForCallSignal() {
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var entry = freshCachedDirEntry(me);
      if (entry && identity()) {
        var mine = findDevice(devicesFromEntry(entry),
          deviceId(), identity().pub);
        // Appareil présent, clé identique, capacités déjà
        // annoncées : rien à republier, aucun GET. Sinon le
        // chemin complet ré-annonce/ré-ajoute comme avant.
        if (mine && mine.id === deviceId()
            && mine.pub === identity().pub
            && !refreshMyDeviceCaps(mine)
            && (parseInt(entry.feat, 10) || 0) >= FEAT) {
          return entry;
        }
      }
      return assertOwnIdentityCurrent(true, CALL_SIGNAL_OPTS);
    }
    async function resolveRecipientForCallSignal(to) {
      var requested = normalizeIdentifier(to);
      // Un numéro n'est jamais résolu par l'alias local : son
      // entrée en cache porterait aliasTo et est rejetée
      // ci-dessus, donc chemin frais (principal seul).
      var dest = isPhoneId(requested) ? requested
        : resolveLocalAlias(requested);
      var entry = freshCachedDirEntry(dest);
      if (entry) {
        var devices = devicesFromEntry(entry);
        if (devices.length) {
          try {
            // Épinglage de clé vérifié comme sur le chemin
            // frais (local, aucun réseau) ; ciblage depuis
            // l'entrée mémoire, jamais le cache persistant.
            var pub = await acceptResolvedKey(requested,
              { pseudo: dest, entry: entry }, false);
            if (pub) {
              return { fromCache: true, recipient: {
                dest: dest, pub: pub, devices: devices } };
            }
          } catch (e) {
            if (!e.keyChanged) throw e;
            // Clé différente du cache : revérifier en frais
            // avant de conclure à un changement de clé.
          }
        }
      }
      return { fromCache: false,
        recipient: await resolveRecipient(to, true,
          CALL_SIGNAL_OPTS) };
    }
    async function sendCallSignal(to, signal, targetDev) {
      return withPriority(function () {
        return sendCallSignalInternal(to, signal, targetDev);
      });
    }
    async function sendCallSignalInternal(to, signal, targetDev) {
      signal = signal || {};
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      var ts = signal.ts || Date.now();
      var media = signal.media === 'video' ? 'video' : 'audio';
      // Relais CALL2 : signal.v===2 / transport:"relay" /
      // relay présent. Sinon CALL1 WebRTC inchangé.
      var relay = signal.v === 2
        || signal.transport === 'relay' || !!signal.relay;
      var text = relay ? buildCall2Signal({
        id: signal.id, kind: signal.kind, ts: ts,
        fromDev: deviceId(), key: signal.key,
        relay: signal.relay
      }) : buildCallSignal({
        id: signal.id, kind: signal.kind, sdp: signal.sdp,
        ts: ts, fromDev: deviceId(), media: media
      });
      await assertOwnIdentityForCallSignal();
      var resolvedCall = await resolveRecipientForCallSignal(to);
      var recipient = resolvedCall.recipient;
      function pickCallTargets(rec) {
        var picked = [];
        if (targetDev) {
          picked = rec.devices.filter(function (d) {
            return d.id === targetDev
              && d.feat >= (relay ? ACALL_FEAT : CALL_FEAT);
          });
        }
        if (!picked.length) {
          picked = rec.devices.filter(function (d) {
            return relay
              ? (d.feat >= ACALL_FEAT && d.acalls === true)
              : (d.feat >= CALL_FEAT && d.calls === true
                && (media !== 'video' || d.video === true));
          });
        }
        return picked;
      }
      var targets = pickCallTargets(recipient);
      var targetMissing = !!targetDev && !recipient.devices.some(
        function (d) { return d.id === targetDev; });
      if (resolvedCall.fromCache
          && (!targets.length || targetMissing)) {
        // Cache peut-être périmé (nouvel appareil, appareil
        // cible inconnu du cache) : une revérification fraîche
        // avant de refuser ou de sonner les mauvais appareils.
        recipient = await resolveRecipient(to, true,
          CALL_SIGNAL_OPTS);
        targets = pickCallTargets(recipient);
      }
      var dest = recipient.dest;
      if (dest === me) {
        throw WifiError('Tu ne peux pas t\'appeler toi-même.');
      }
      if (signal.kind === 'offer' && isBlocked(dest)) {
        throw WifiError('Tu as bloqué ' + displayId(dest)
          + '. Débloque cette personne dans Amis pour l\'appeler.');
      }
      if (!targets.length) {
        throw WifiError(displayId(to)
          + ' n\'a aucun appareil compatible avec les appels '
          + (relay ? 'audio relais.'
            : media === 'video' ? 'vidéo.' : 'audio.'));
      }
      var envelopes = [];
      for (var i = 0; i < targets.length; i++) {
        var envId = newEnvelopeId();
        var sealed = await seal(text, targets[i].pub,
          identity().priv, aad(me, dest, envId, ts));
        envelopes.push(envelope(envId, me, dest, ts, targets[i].id,
          deviceId(), 'call', sealed));
      }
      var fullBoxMessage = 'La boîte de ' + displayId(to)
        + ' est pleine de messages non lus. Demande-lui '
        + 'd\'ouvrir Pixel Messages, puis réessaie l\'appel.';
      try {
        await putEnvelopes(dest, envelopes, fullBoxMessage,
          null, true, true, CALL_SIGNAL_OPTS);
      } catch (eFull) {
        if (!eFull || eFull.message !== fullBoxMessage) throw eFull;
        // Boîte pleine peut-être d'acquittés non purgés (GET
        // ack sauté) : un seul réessai avec purge ack, toujours
        // serveur principal seul. Mêmes ids : aucun doublon.
        await putEnvelopes(dest, envelopes, fullBoxMessage,
          null, true, true,
          { primaryOnly: true, callSignal: true });
      }
      // Appeler quelqu'un = contact accepté (comme lui écrire).
      if (signal.kind === 'offer') acceptLocal(dest);
      return { dest: dest, transport: relay ? 'relay' : 'webrtc',
        devices: targets.map(function (d) { return d.id; }) };
    }

    // ---------- Média relais CALL2 : call/<relay>/a|b ----------
    // Même namespace que le reste, Cloudflare primaire
    // seulement (rawRequest sur base, jamais le miroir
    // Mantle : quota + latence). Chemin strictement borné :
    // relay 32 hex + côté a/b, rien d'autre n'est exposé.
    function callRelayPath(relay, side) {
      if (!/^[0-9a-fA-F]{32}$/.test(String(relay || ''))
          || (side !== 'a' && side !== 'b')) {
        throw WifiError('Relais d\'appel invalide.');
      }
      return 'call/' + String(relay).toLowerCase() + '/' + side;
    }
    async function callRelayRequest(method, relay, side, value) {
      var path = callRelayPath(relay, side);
      var body = value == null ? null : JSON.stringify(value);
      var text = await rawRequest(base, method, path, body, false);
      if (text == null || !String(text).trim()) return null;
      try { return JSON.parse(text); }
      catch (e) { return null; }
    }
    async function callRelayPost(relay, side, payload) {
      var chunks = relayWindow(payload && payload.chunks, 10);
      return callRelayRequest('POST', relay, side,
        { seq: chunks.length ? chunks[chunks.length - 1].s : -1,
          chunks: chunks });
    }
    async function callRelayGet(relay, side) {
      return callRelayRequest('GET', relay, side, null);
    }
    async function callRelayDelete(relay, side) {
      return callRelayRequest('DELETE', relay, side, null);
    }

    // ---------- Médias chiffrés MEDIA1 (miroir de Wifi.java) ----------

    // Envoie un média (octets déjà compressés) : morceaux chiffrés
    // d'abord, manifeste ensuite via la boîte normale. Même id et
    // même date pour les morceaux et le manifeste, comme Android.
    // onProgress(faits, total) optionnel, appelé après chaque morceau.
    async function sendMedia(to, id, kind, data, dur, date, onProgress) {
      return withPriority(function () {
        return sendMediaInternal(to, id, kind, data, dur, date,
          onProgress);
      });
    }
    async function sendMediaInternal(to, id, kind, data, dur, date,
        onProgress) {
      assertNotDeleted(to, date);
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      if (kind !== 'photo' && kind !== 'voice') {
        throw WifiError('Type de média inconnu.');
      }
      if (!data || data.length < 1 || data.length > MEDIA_MAX_BYTES) {
        throw WifiError('Fichier trop gros pour la messagerie Wi-Fi (240 Ko max après compression).');
      }
      var ownEntry = await assertOwnIdentityCurrent(true);
      var recipient = await resolveRecipient(to, true);
      var dest = recipient.dest;
      if (isBlocked(dest)) {
        throw WifiError('Tu as bloqué ' + displayId(dest)
          + '. Débloque cette personne dans Amis pour lui écrire.');
      }
      acceptLocal(dest);
      var encoded = b64(data);
      var chunks = Math.ceil(encoded.length / MEDIA_CHUNK_CHARS);
      if (chunks > MEDIA_MAX_CHUNKS) {
        throw WifiError('Fichier trop gros pour la messagerie Wi-Fi (240 Ko max après compression).');
      }
      // Morceaux chiffrés pour chaque appareil du destinataire
      // (media/<dest>/<id>/<deviceId>/<i>, chemin legacy sans
      // deviceId pour l'appareil principal historique) et pour
      // mes autres appareils (synchro de ma bulle média,
      // media/<moi>/...). Le manifeste part ensuite par
      // sendMessage : une copie par appareil + self-sync.
      var targets = recipient.devices.map(function (d) {
        return { device: d, box: dest };
      });
      if (ownEntry != null) {
        devicesFromEntry(ownEntry).forEach(function (d) {
          if (d.id !== deviceId()) targets.push({ device: d, box: me });
        });
      }
      var total = chunks * targets.length, done = 0;
      for (var t = 0; t < targets.length; t++) {
        var d = targets[t].device, box = targets[t].box;
        for (var i = 0; i < chunks; i++) {
          var part = encoded.substring(i * MEDIA_CHUNK_CHARS,
            Math.min(encoded.length, (i + 1) * MEDIA_CHUNK_CHARS));
          var chunkId = id + '-' + i;
          var sealed = await seal(part, d.pub, identity().priv,
            aad(me, box, chunkId, date));
          var path = d.id === 'legacy'
            ? 'media/' + box + '/' + id + '/' + i
            : 'media/' + box + '/' + id + '/' + d.id + '/' + i;
          await putJson(path, envelope(chunkId, me, box, date, d.id,
            deviceId(), null, sealed), true);
          done++;
          if (onProgress) onProgress(done, total);
        }
      }
      var manifest = '\u0001MEDIA1|' + kind + '|' + id + '|' + chunks
        + '|' + data.length + '|' + (dur || 0);
      await sendMessage(to, id, manifest, date);
    }

    // Ouvre en essayant les clés des appareils de l'expéditeur
    // (celui de fromDev d'abord). Échec : relecture annuaire ;
    // nouvel appareil ajouté = accepté ; clé épinglée disparue
    // = erreur keyChanged (message gardé en attente).
    async function openWithDevices(sealed, from, boxPseudo, id, date,
        fromDev, senderDevices) {
      var ordered = [];
      (senderDevices || []).forEach(function (d) {
        if (fromDev && d.id === fromDev) ordered.push(d);
      });
      (senderDevices || []).forEach(function (d) {
        if (ordered.indexOf(d) < 0) ordered.push(d);
      });
      var last = null;
      for (var i = 0; i < ordered.length; i++) {
        try {
          return await open(sealed, identity().priv, ordered[i].pub,
            aad(from, boxPseudo, id, date));
        } catch (e) { last = e; }
      }
      await lookupPublicKey(from, false);
      var fresh = cachedDevices(from);
      for (var j = 0; j < fresh.length; j++) {
        var tried = ordered.some(function (d) {
          return d.pub === fresh[j].pub;
        });
        if (tried) continue;
        try {
          return await open(sealed, identity().priv, fresh[j].pub,
            aad(from, boxPseudo, id, date));
        } catch (e2) { last = e2; }
      }
      if (last) throw last;
      throw WifiError('Expéditeur inconnu.');
    }

    // Télécharge, déchiffre et réassemble un média reçu, puis
    // supprime les morceaux sur le serveur (DELETE, best effort).
    // Essaie media/<dest>/<id>/<deviceId>/<i> puis le chemin
    // legacy media/<dest>/<id>/<i>. dest = boîte où le
    // manifeste est arrivé ; dev/fromDev = appareils de
    // l'enveloppe manifeste (optionnels, anciens appels).
    async function fetchMedia(from, kind, id, chunks, expectedBytes,
        date, dest, dev, fromDev) {
      var me = dest || myPseudo();
      var senderDevices = cachedDevices(from);
      if (!senderDevices.length) {
        await lookupPublicKey(from, false);
        senderDevices = cachedDevices(from);
      }
      if (!senderDevices.length) throw WifiError('Expéditeur inconnu.');
      var encoded = '', paths = [];
      for (var i = 0; i < chunks; i++) {
        var entry = null, path = null;
        if (dev && dev !== 'legacy') {
          path = 'media/' + me + '/' + id + '/' + dev + '/' + i;
          entry = await getJson(path);
        }
        if (entry == null) {
          path = 'media/' + me + '/' + id + '/' + i;
          entry = await getJson(path);
        }
        if (entry == null) throw WifiError('Morceau de média manquant.');
        paths.push(path);
        encoded += await openWithDevices(entry, from, me,
          id + '-' + i, date, fromDev || entry.fromDev, senderDevices);
      }
      var data = unb64(encoded);
      if (expectedBytes && data.length !== expectedBytes) {
        throw new Error('taille de média incohérente');
      }
      for (var j = 0; j < paths.length; j++) {
        try { await request('DELETE', paths[j], null); }
        catch (e) { /* nettoyage best effort, comme Android */ }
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
      var ownEntry = await assertOwnIdentityCurrent();
      cleanupUnreadablePlaceholders().forEach(function (pseudo) {
        if (changed.indexOf(pseudo) < 0) changed.push(pseudo);
      });
      var boxes = [me].concat(myOldPseudos());
      var myDev = deviceId();
      var primaryPub = storage.get('pm_primary_pub')
        || (ownEntry && ownEntry.pub) || '';
      var myPub = identity() ? identity().pub : '';
      var seen = loadJson('pm_seen', []);
      var seenSet = {};
      seen.forEach(function (x) { seenSet[x] = true; });
      for (var b = 0; b < boxes.length; b++) {
        var boxPseudo = boxes[b];
        var box = await getJson('inbox/' + boxPseudo);
        if (box == null || !box.msgs) continue;
        if (myDev !== 'legacy' && box.msgs.some(function (m) {
          return m && m.dev === 'legacy';
        })) {
          delete jsonCache['dir/' + me];
          ownEntry = await assertOwnIdentityCurrent(true);
          myDev = deviceId();
          primaryPub = storage.get('pm_primary_pub')
            || (ownEntry && ownEntry.pub) || '';
        }
        var seenChanged = false;
        for (var i = 0; i < box.msgs.length; i++) {
          var m = box.msgs[i];
          if (!m || !m.id || !m.from) continue;
          var dev = m.dev || '';
          var fromDev = m.fromDev || '';
          var isControl = m.ctl === 'seen';
          var isSync = m.ctl === 'sync';
          var isCall = m.ctl === 'call';
          // Copie pour un autre de mes appareils : ne pas
          // toucher, ne pas acquitter.
          if (dev && dev !== myDev) continue;
          // Ancienne enveloppe sans dev : seulement si je suis
          // l'appareil principal (pm_primary_pub == ma pub).
          if (!dev && !isSync && boxPseudo === me && primaryPub
              && myPub !== primaryPub) continue;
          var seenKey = m.id + '@' + dev;
          if (seenSet[seenKey] || seenSet[m.id]) continue;
          var fromMe = boxes.indexOf(m.from) >= 0;
          if (fromMe && !isSync) {
            seenSet[seenKey] = true; seenChanged = true; continue;
          }
          // Bloqué, ou ignoré récemment (silence 30 jours) et
          // pas un contact accepté : jeté sans déchiffrement,
          // sans discussion ni notification. L'accusé technique
          // purge seulement la boîte (jamais de Vu).
          if (!fromMe && !isSync && (isBlocked(m.from)
              || (isRefusedSilenced(m.from)
                && !isAcceptedSender(m.from)))) {
            seenSet[seenKey] = true; seenChanged = true; continue;
          }
          var threadPseudo = isSync ? null : threadPseudoFor(m.from);
          if (!isSync && loadThread(threadPseudo).some(function (lm) {
            return lm.id === m.id;
          })) {
            seenSet[seenKey] = true; seenChanged = true; continue;
          }
          var isOpen = !isSync && threadPseudo === openPseudo;
          var processed = true;
          try {
            var senderDevices;
            if (fromMe) {
              senderDevices = cachedDevices(me);
              if (!senderDevices.length && ownEntry) {
                senderDevices = devicesFromEntry(ownEntry);
              }
            } else {
              senderDevices = cachedDevices(m.from);
              var knownThread = loadConvs().some(function (c) {
                return c.pseudo === m.from;
              }) || loadThread(m.from).length > 0;
              if (!senderDevices.length || !knownThread) {
                try {
                  await lookupPublicKey(m.from, false);
                } catch (eLookup) {
                  if (eLookup.keyChanged) {
                    queueKeyChangedPrompt(eLookup.keyChanged);
                    var kcIds0 = loadJson('pm_unreadable_kc', []);
                    if (kcIds0.indexOf(m.id) < 0) {
                      kcIds0.push(m.id);
                      saveJson('pm_unreadable_kc', kcIds0.slice(-100));
                    }
                    if (isControl || isSync || isCall) {
                      seenSet[seenKey] = true; seenChanged = true;
                    }
                    continue;
                  }
                  throw eLookup;
                }
                senderDevices = cachedDevices(m.from);
                threadPseudo = threadPseudoFor(m.from);
                isOpen = threadPseudo === openPseudo;
              }
            }
            if (!senderDevices.length) {
              processed = false;
            } else {
              var text = await openWithDevices(m, m.from, boxPseudo,
                m.id, m.date, fromDev, senderDevices);
              if (isSync && text.indexOf('\u0001SYNC1|') === 0) {
                var sync = JSON.parse(text.substring(7));
                var peer = normalizeIdentifier(sync.peer || '');
                var msgId = sync.msgId || '';
                var msgDate = sync.date || m.date;
                var body = sync.text || '';
                if (peer && msgId) {
                  acceptLocal(peer);
                  var peerThread = threadPseudoFor(peer);
                  var syncManifest = parseMediaManifest(body);
                  if (syncManifest && !syncManifest.invalid) {
                    var syncData = null;
                    try {
                      syncData = await fetchMedia(me, syncManifest.kind,
                        msgId, syncManifest.chunks, syncManifest.bytes,
                        msgDate, me, myDev, fromDev);
                    } catch (eSyncMedia) {
                      if (eSyncMedia.name === 'WifiError') {
                        processed = false;
                      } else throw eSyncMedia;
                    }
                    if (syncData != null) {
                      addLocalMedia(peerThread, msgId,
                        syncManifest.kind,
                        mediaDataUrl(syncManifest.kind, syncData),
                        syncManifest.dur, msgDate, true, false);
                      touchConv(peerThread,
                        mediaPreview(syncManifest.kind), msgDate,
                        0, false);
                      if (changed.indexOf(peerThread) < 0) {
                        changed.push(peerThread);
                      }
                    }
                  } else if (syncManifest) {
                    throw new Error('manifeste média invalide');
                  } else {
                    addLocalMessage(peerThread, msgId, body, msgDate,
                      true, false);
                    touchConv(peerThread, body, msgDate, 0, false);
                    if (changed.indexOf(peerThread) < 0) {
                      changed.push(peerThread);
                    }
                  }
                }
              } else if (isSync
                  && text.indexOf('\u0001FRIENDSYNC1|') === 0) {
                var friendSync = JSON.parse(text.substring(13));
                applyFriendSync(friendSync);
                if (friendSync.friendType === 'friend_accept') {
                  acceptLocal(normalizeIdentifier(friendSync.peer || ''));
                }
              } else if (isSync
                  && text.indexOf('\u0001MSGSYNC1|') === 0) {
                applyMsgSync(JSON.parse(text.substring(10)));
              } else {
                var knownSender = isAcceptedSender(m.from);
                var callSignal = parseCallSignal(text)
                  || parseCall2Signal(text);
                var seenReceipt = parseSeen(text);
                if (callSignal) {
                  // Appel (feat:7) : jamais affiché, aucune
                  // discussion créée, mis en file pour l'UI
                  // (même hors discussion) seulement si
                  // l'expéditeur est connu (ami ou contact
                  // accepté, comme Android senderClass == 0) :
                  // un inconnu ne fait jamais sonner, et un
                  // bloqué non plus (déjà jeté plus haut sans
                  // déchiffrement, revérifié ici par sécurité,
                  // alias compris). Silence total : aucun
                  // decline/busy renvoyé à l'inconnu/bloqué.
                  // Offre expirée (> 60 s) ou datée trop loin
                  // dans le futur (horloge fausse) : ignorée.
                  if (!callSignal.invalid && !fromMe
                      && knownSender
                      && !isBlocked(m.from)
                      && !isBlocked(threadPseudo)) {
                    var callAge = Date.now() - callSignal.ts;
                    var expired = callSignal.kind === 'offer'
                      && (callAge > CALL_OFFER_TTL_MS
                        || callAge < -5 * 60 * 1000);
                    if (!expired) {
                      callSignals.push({
                        from: threadPseudo,
                        fromRaw: m.from,
                        fromDev: fromDev || callSignal.fromDev || '',
                        date: m.date,
                        known: knownSender,
                        signal: callSignal
                      });
                    }
                  }
                } else if (seenReceipt && !knownSender) {
                  // Vu d'un inconnu : jamais affiche, jamais de
                  // discussion creee pour un accuse.
                } else if (seenReceipt) {
                  if (!seenReceipt.invalid
                      && markSeenUpTo(threadPseudo, seenReceipt.date)
                      && receiptUpdates.indexOf(threadPseudo) < 0) {
                    receiptUpdates.push(threadPseudo);
                  }
                } else {
                  var manifest = parseMediaManifest(text);
                  if (manifest && !manifest.invalid && !knownSender
                      && pendingRequestFor(m.from)
                      && (pendingRequestFor(m.from).msgs || []).length
                        >= MSG_REQUEST_MAX) {
                    // Au-dela de 10 : contenu ni telecharge ni
                    // stocke, compteur local seulement.
                    addPendingMessage(m.from, { id: m.id,
                      body: mediaPreview(manifest.kind),
                      date: m.date, mine: false });
                  } else if (manifest && !manifest.invalid) {
                    var data = null;
                    try {
                      data = await fetchMedia(m.from, manifest.kind,
                        m.id, manifest.chunks, manifest.bytes, m.date,
                        boxPseudo, dev, fromDev);
                    } catch (eMedia) {
                      if (eMedia.name === 'WifiError') {
                        processed = false;
                      } else throw eMedia;
                    }
                    if (data != null && !knownSender) {
                      addPendingMessage(m.from, { id: m.id,
                        body: mediaPreview(manifest.kind),
                        date: m.date, mine: false, kind: manifest.kind,
                        media: mediaDataUrl(manifest.kind, data),
                        dur: manifest.dur });
                    } else if (data != null) {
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
                  } else if (!knownSender) {
                    addPendingMessage(m.from, { id: m.id, body: text,
                      date: m.date, mine: false });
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
            }
          } catch (e) {
            if (e.keyChanged) {
              queueKeyChangedPrompt(e.keyChanged);
              var kcIds = loadJson('pm_unreadable_kc', []);
              if (kcIds.indexOf(m.id) < 0) {
                kcIds.push(m.id);
                saveJson('pm_unreadable_kc', kcIds.slice(-100));
              }
              processed = isControl || isSync || isCall;
            } else if (e.name === 'WifiError') {
              processed = false; // réseau/annuaire : réessai
            } else if (isControl || isSync || isCall) {
              // Accusé/synchro illisible : jeté et acquitté en
              // silence, jamais de bulle ni de réponse.
              processed = true;
            } else {
              queueUnreadablePrompt(m.from);
              var kcSeen = loadJson('pm_unreadable_kc', []);
              processed = kcSeen.indexOf(m.id) >= 0;
            }
          }
          if (processed) {
            seenSet[seenKey] = true;
            seenChanged = true;
          }
        }
        if (seenChanged) {
          saveJson('pm_seen', Object.keys(seenSet).slice(-500));
          try {
            // Accusés de cette boîte : fusion avec l'existant
            // pour ne pas effacer ceux des autres appareils.
            var ackIds = [], ackSet = {};
            var existingAck = await getJson('ack/' + boxPseudo);
            ((existingAck && existingAck.ids) || []).forEach(
              function (x) {
                if (x && !ackSet[x]) { ackSet[x] = true; ackIds.push(x); }
              });
            Object.keys(seenSet).forEach(function (x) {
              if (!ackSet[x]) { ackSet[x] = true; ackIds.push(x); }
            });
            await putJson('ack/' + boxPseudo,
              { ids: ackIds.slice(-300) });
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
        // Identifiant numéro non affiché : pas d'index de
        // recherche par nom (il exposerait le numéro).
        if (isPhoneId(me) && !myPhoneShown()) return;
        var last = parseInt(storage.get('pm_find_index_at') || '0', 10);
        if (!force && Date.now() - last < 24 * 60 * 60 * 1000) return;
        for (var attempt = 0; attempt < 3; attempt++) {
          var index = null;
          try { index = await getJson('find/index'); } catch (e9) {}
          if (!index) index = await getPrimaryJson('find/index');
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
          await putPrimaryJson('find/index', { v: 1, users: list });
          var verify = await getPrimaryJson('find/index');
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
      var exact = normalizeIdentifier(query);
      if (!validateIdentifier(exact)) addCandidate(exact);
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
          state: friendStateFor(real),
          phone: shownPhoneFor(real)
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
        throw WifiError('Le pseudo ' + displayId(normalizeIdentifier(to))
          + ' n\'existe pas encore. '
          + 'Demande-lui d\'ouvrir Pixel Messages et de créer son pseudo.');
      }
      var real = resolved.pseudo;
      var devices = devicesFromEntry(resolved.entry);
      if (!devices.length) {
        throw WifiError('Le profil de ' + displayId(to)
          + ' est incomplet sur le serveur.');
      }
      cacheContactProfile(real, resolved.entry);
      var id = newEnvelopeId();
      var date = Date.now();
      var plain = JSON.stringify({
        v: 1, type: type, from: me, to: real, date: date,
        name: myProfile().name
      });
      var envelopes = [];
      for (var i = 0; i < devices.length; i++) {
        var sealed = await seal(plain, devices[i].pub,
          identity().priv, aad(me, real, 'friend-' + id, date));
        envelopes.push(envelope(id, me, real, date, devices[i].id,
          deviceId(), null, sealed));
      }
      for (var attempt = 0; attempt < 3; attempt++) {
        var box = await getJson('friends/' + real);
        var reqs = (box && box.reqs) || [];
        var cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
        var present = {}, kept = [];
        reqs.forEach(function (e) {
          if (!e) return;
          if ((e.date || 0) < cutoff) return;
          // Une demande en attente par expéditeur ET par
          // appareil destinataire : la nouvelle remplace
          // l'ancienne copie du même appareil.
          if (type === 'friend_request' && e.from === me
              && envelopes.some(function (n) {
                return n.dev === (e.dev || '');
              })) return;
          kept.push(e);
          present[e.id + '@' + (e.dev || '')] = true;
        });
        for (var j = 0; j < envelopes.length; j++) {
          var key = id + '@' + envelopes[j].dev;
          if (present[key]) continue;
          if (kept.length >= 100) {
            throw WifiError(displayId(real) + ' a déjà beaucoup de '
              + 'demandes en attente. Réessaie plus tard.');
          }
          kept.push(envelopes[j]);
          present[key] = true;
        }
        await putJson('friends/' + real, { v: 1, reqs: kept });
        var verify = await getJson('friends/' + real);
        var verifyKeys = {};
        ((verify && verify.reqs) || []).forEach(function (e) {
          if (e) verifyKeys[e.id + '@' + (e.dev || '')] = true;
        });
        if (envelopes.every(function (e) {
          return verifyKeys[id + '@' + e.dev];
        })) return real;
      }
      throw WifiError('Demande impossible pour le moment, réessaie.');
    }

        async function sendFriendRequest(rawTo) {
      var to = normalizeIdentifier(rawTo);
      var me = myPseudo();
      if (!me) throw WifiError('Crée d\'abord ton pseudo.');
      if (to === me) {
        throw WifiError('Tu ne peux pas t\'ajouter toi-même.');
      }
      // Numéro / ancien @ : état vérifié sur le pseudo canonique.
      var real = to;
      try {
        var resolved = await resolveDestination(to);
        if (resolved.entry) real = resolved.pseudo;
      } catch (e) { /* sendFriendEnvelope donnera l'erreur claire */ }
      if (real === me) {
        throw WifiError('Tu ne peux pas t\'ajouter toi-même.');
      }
      if (isBlocked(real)) {
        throw WifiError('Tu as bloqué ' + displayId(real)
          + '. Débloque cette personne dans Amis d\'abord.');
      }
      var state = friendsState();
      if (friendSection(state, 'friends')[real]) {
        throw WifiError(displayId(real) + ' est déjà ton ami.');
      }
      if (friendSection(state, 'incoming')[real]) {
        await respondFriendRequest(real, true);
        return real;
      }
      if (friendSection(state, 'outgoing')[real]) {
        throw WifiError('Demande déjà envoyée à ' + displayId(real) + '.');
      }
      var refusedAt = friendSection(state, 'refusedBy')[real] || 0;
      if (refusedAt && Date.now() - refusedAt < 24 * 60 * 60 * 1000) {
        throw WifiError(displayId(real) + ' a refusé ta demande récemment. '
          + 'Attends demain pour réessayer.');
      }
      var day = new Date().toISOString().slice(0, 10);
      var sentToday = storage.get('pm_friend_day') === day
        ? parseInt(storage.get('pm_friend_count') || '0', 10) : 0;
      if (sentToday >= 10) {
        throw WifiError('Maximum 10 demandes d\'ami par jour, pour '
          + 'éviter le spam. Réessaie demain.');
      }
      real = await sendFriendEnvelope(to, 'friend_request');
      state = friendsState();
      friendSection(state, 'outgoing')[real] = {
        date: Date.now(), name: contactProfile(real).name
      };
      saveFriendsState(state);
      await sendFriendSync('friend_request', real,
        contactProfile(real).name);
      storage.set('pm_friend_day', day);
      storage.set('pm_friend_count', String(sentToday + 1));
      return real;
    }

        async function respondFriendRequest(pseudo, accept) {
      if (accept) await sendFriendEnvelope(pseudo, 'friend_accept');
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
      if (!accept) {
        try { await sendFriendEnvelope(pseudo, 'friend_refuse'); } catch (e) {}
      }
      // Ami accepté = contact accepté : sa demande de messages
      // éventuelle rejoint la discussion normale.
      if (accept) acceptLocal(pseudo);
      await sendFriendSync(accept ? 'friend_accept' : 'friend_refuse',
        pseudo, incoming.name || '');
    }
    // Annule une demande envoyée : enveloppe friend_cancel à
    // tous les appareils du destinataire + synchro mes appareils.
    async function cancelFriendRequest(pseudo) {
      // Local d'abord : compte supprime/introuvable/migration ne
      // bloque jamais le retrait local.
      var state = friendsState();
      var outgoing = friendSection(state, 'outgoing')[pseudo] || {};
      delete friendSection(state, 'outgoing')[pseudo];
      saveFriendsState(state);
      try { await sendFriendEnvelope(pseudo, 'friend_cancel'); } catch (e) {}
      await sendFriendSync('friend_cancel', pseudo,
        outgoing.name || '');
    }

        async function removeFriend(pseudo) {
      // Local d'abord : si le compte a ete supprime du serveur,
      // est introuvable ou en migration, l'ami disparait quand
      // meme de ma liste. Enveloppe best-effort ensuite.
      var state = friendsState();
      var old = friendSection(state, 'friends')[pseudo] || {};
      delete friendSection(state, 'friends')[pseudo];
      delete friendSection(state, 'incoming')[pseudo];
      delete friendSection(state, 'outgoing')[pseudo];
      friendSection(state, 'removed')[pseudo] = Date.now();
      saveFriendsState(state);
      try { await sendFriendEnvelope(pseudo, 'friend_remove'); } catch (e) {}
      await sendFriendSync('friend_remove', pseudo, old.name || '');
    }

    // ---------- Compte administrateur (3.17) ----------
    // Reserve a @alex92 connecte, verification @ + mot de passe
    // contre le hash serveur, session memoire 10 min cote UI.
    var ADMIN_PSEUDO = 'alex92';
    function isAdminAccount() { return myPseudo() === ADMIN_PSEUDO; }
    async function adminVerify(pseudo, code) {
      // Mot de passe du compte Pixel (pas le mot de passe
      // Messages) : même vérification généralisée que la
      // connexion des comptes liés. Aucun appel à l'annuaire
      // Messages, donc jamais bloqué par sa migration.
      if (!isAdminAccount()) throw WifiError('Mode admin indisponible.');
      if (normalizePseudo(pseudo) !== ADMIN_PSEUDO) {
        throw WifiError('Pseudo administrateur incorrect.');
      }
      if (!code) throw WifiError('Entre le mot de passe de ton compte Pixel.');
      try {
        await verifyPixelAccountPassword(ADMIN_PSEUDO, code);
      } catch (e) {
        if (e && e.pixelPasswordIncorrect) {
          throw WifiError('Mot de passe du compte Pixel incorrect.');
        }
        throw e;
      }
      return true;
    }
    async function addSearchIndexUser(pseudo, name) {
      for (var attempt = 0; attempt < 3; attempt++) {
        var index = null;
        try { index = await getJson('find/index', true); } catch (e) {}
        if (!index) index = await getPrimaryJson('find/index');
        var byPseudo = {};
        ((index && index.users) || []).forEach(function (u) {
          var pp = normalizeIdentifier((u && u.p) || '');
          if (pp) byPseudo[pp] = u;
        });
        byPseudo[pseudo] = { p: pseudo, n: cleanDisplayName(name),
          at: Date.now() };
        var list = Object.keys(byPseudo).map(function (pp) {
          return byPseudo[pp];
        }).sort(function (a, b) { return (b.at || 0) - (a.at || 0); })
          .slice(0, 200);
        await putPrimaryJson('find/index', { v: 1, users: list });
        var verify = await getPrimaryJson('find/index');
        if (verify && (verify.users || []).some(function (u) {
          return u && normalizeIdentifier(u.p || '') === pseudo;
        })) return true;
      }
      return false;
    }
    async function adminListUsers() {
      if (!isAdminAccount()) throw WifiError('Compte administrateur indisponible.');
      var byPseudo = {};
      function remember(u) {
        var pp = normalizeIdentifier((u && u.pseudo) || '');
        if (!pp || (u && (u.removed || u.aliasTo || u.movedTo))) return;
        var old = byPseudo[pp] || {};
        byPseudo[pp] = {
          pseudo: pp,
          name: cleanDisplayName(u.name) || old.name || '',
          created: u.created || old.created || 0,
          test: !!(u.test || old.test), moved: false,
          adminCreated: !!(u.adminCreated || old.adminCreated)
        };
      }
      // Source principale : annuaire complet du serveur depuis le
      // debut, y compris comptes jamais publies dans find/index
      // et utilisateurs crees par l'admin avant ce correctif.
      var serverListOk = false;
      for (var attempt = 0; attempt < 4 && !serverListOk; attempt++) {
        try {
          var all = await getPrimaryJson('admin/users');
          if (all && Array.isArray(all.users)) {
            all.users.forEach(remember); serverListOk = true;
          }
        } catch (e) {
          if (attempt < 3) await new Promise(function (r) {
            setTimeout(r, 700 * (attempt + 1)); });
        }
      }
      // Fusion ancien index (comptes pas encore migres) + connus.
      var candidates = [ADMIN_PSEUDO];
      try {
        var index = await getJson('find/index', true);
        ((index && index.users) || []).forEach(function (u) {
          var pp = normalizeIdentifier((u && u.p) || '');
          if (pp) { candidates.push(pp); remember({ pseudo: pp, name: u.n }); }
        });
      } catch (e) {}
      friends().forEach(function (f) { candidates.push(f.pseudo); });
      loadConvs().forEach(function (c) { candidates.push(c.pseudo); });
      var seen = {};
      for (var i = 0; i < candidates.length; i++) {
        var pp = normalizeIdentifier(candidates[i]);
        if (!pp || seen[pp]) continue;
        seen[pp] = true;
        if (byPseudo[pp] && byPseudo[pp].created) continue;
        try {
          var e = await getJson('dir/' + pp, true);
          if (e && !e.removed && !e.aliasTo && !e.movedTo) {
            remember({ pseudo: pp, name: e.name, created: e.created,
              test: e.test, adminCreated: e.adminCreated });
          } else delete byPseudo[pp];
        } catch (err) {}
      }
      var out = Object.keys(byPseudo).map(function (pp) {
        return byPseudo[pp];
      });
      out.sort(function (a, b) {
        if (a.pseudo === ADMIN_PSEUDO) return -1;
        if (b.pseudo === ADMIN_PSEUDO) return 1;
        return a.pseudo < b.pseudo ? -1 : 1;
      });
      out.serverListOk = serverListOk;
      return out;
    }
    async function adminCreateUser(rawPseudo, code, displayName) {
      if (!isAdminAccount()) throw WifiError('Compte administrateur indisponible.');
      var pseudo = normalizeIdentifier(rawPseudo);
      var err = validateIdentifier(pseudo);
      if (err) throw WifiError(err);
      var existing = null, migrationUnknown = false;
      try { existing = await getJson('dir/' + pseudo, true); }
      catch (e) {
        if (!e.migrationUnknown) throw e;
        migrationUnknown = true;
        existing = await getPrimaryJson('dir/' + pseudo);
      }
      if (existing != null && !existing.removed) {
        throw WifiError('@' + pseudo + ' existe déjà.');
      }
      var pwErr = validatePassword(code);
      if (pwErr) throw WifiError(pwErr);
      var pair = await generateKeyPair();
      var salt = randomBytes(16);
      var entry = {
        v: 1, salt: b64(salt),
        hash: b64(await pbkdf2(code, salt, PBKDF2_ITERATIONS)),
        iter: PBKDF2_ITERATIONS, pub: pair.pub,
        created: Date.now(), feat: FEAT, adminCreated: true
      };
      var name = cleanDisplayName(displayName);
      if (name) entry.name = name;
      putDevices(entry, [{
        id: 'admin-created', pub: pair.pub, feat: FEAT,
        name: 'En attente de connexion',
        added: Date.now(), seen: Date.now(),
        // Appareil fictif en attente de la vraie connexion :
        // pas d'appels tant que la personne ne s'est pas
        // connectée sur un vrai appareil.
        calls: false, sdk: 0
      }]);
      if (migrationUnknown) await putPrimaryJson('dir/' + pseudo, entry);
      else await putJson('dir/' + pseudo, entry, true);
      var check = migrationUnknown
        ? await getPrimaryJson('dir/' + pseudo)
        : await getJson('dir/' + pseudo, true);
      if (!check || check.pub !== pair.pub) {
        throw WifiError('Création non confirmée, réessaie.');
      }
      try {
        if (migrationUnknown) await putPrimaryJson('inbox/' + pseudo, { v: 1, msgs: [] });
        else await putJson('inbox/' + pseudo, { v: 1, msgs: [] }, true);
      } catch (e) {}
      try { await addSearchIndexUser(pseudo, name); } catch (e) {}
      return pseudo;
    }
    async function adminDeleteUser(rawPseudo) {
      if (!isAdminAccount()) throw WifiError('Compte administrateur indisponible.');
      var pseudo = normalizeIdentifier(rawPseudo);
      if (pseudo === ADMIN_PSEUDO) {
        throw WifiError('Ton compte administrateur ne peut pas être supprimé ici.');
      }
      var entry = null;
      try { entry = await getJson('dir/' + pseudo, true); } catch (e) {}
      try {
        var index = await getJson('stories/' + pseudo, true);
        var items = (index && index.items) || [];
        for (var i = 0; i < items.length; i++) {
          var item = items[i];
          if (!item || !item.id) continue;
          for (var c = 0; c < (item.chunks || 0); c++) {
            try { await request('DELETE', 'storymedia/' + pseudo + '/' + item.id + '/' + c, null, true); } catch (e) {}
          }
          try { await request('DELETE', 'storyviews/' + pseudo + '/' + item.id, null, true); } catch (e) {}
        }
      } catch (e) {}
      var prefixes = ['stories/', 'friends/', 'ack/', 'inbox/', 'dir/'];
      for (var k = 0; k < prefixes.length; k++) {
        try { await request('DELETE', prefixes[k] + pseudo, null, true); } catch (e) {}
      }
      if (entry && isPhoneId(entry.phone || '')) {
        try {
          var alias = await getJson('dir/' + entry.phone, true);
          if (alias && alias.aliasTo === pseudo) {
            await request('DELETE', 'dir/' + entry.phone, null, true);
          }
        } catch (e) {}
      }
      try {
        var find = await getJson('find/index', true);
        if (find && Array.isArray(find.users)) {
          await putPrimaryJson('find/index', {
            v: 1,
            users: find.users.filter(function (u) {
              return normalizeIdentifier((u && u.p) || '') !== pseudo;
            })
          });
        }
      } catch (e) {}
      try { await removeFriend(pseudo); } catch (e) {}
      return pseudo;
    }
    async function fetchFriendRequests() {
      var me = myPseudo();
      if (!me) return false;
      await assertOwnIdentityCurrent();
      var changed = false;
      var boxes = [me].concat(myOldPseudos());
      var primaryPub = storage.get('pm_primary_pub') || '';
      var myPub = identity() ? identity().pub : '';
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
            var dev = e.dev || '';
            // Copie d'un autre de mes appareils : gardée intacte.
            if (dev && dev !== deviceId()) { kept.push(e); continue; }
            // Ancienne enveloppe sans dev : seulement l'appareil
            // principal la traite.
            if (!dev && boxPseudo === me && primaryPub
                && myPub !== primaryPub) { kept.push(e); continue; }
            var id = e.id || '';
            var from = normalizeIdentifier(e.from || '');
            var to = normalizeIdentifier(e.to || '');
            var date = e.date || 0;
            if (!id || !from || from === me
                || (to !== me && to !== boxPseudo)
                || date < now - 30 * 24 * 60 * 60 * 1000
                || date > now + 24 * 60 * 60 * 1000) {
              continue; // expiré / incohérent : purgé
            }
            if (isBlocked(from)) continue; // bloqué : purgé en silence
            var plain;
            try {
              var sender = await resolveDestination(from);
              if (!sender.entry) { kept.push(e); continue; }
              var senderDevices = devicesFromEntry(sender.entry);
              if (!senderDevices.length) continue;
              cacheDevices(from, senderDevices);
              cacheContactProfile(from, sender.entry);
              var text = await openWithDevices(e, from, to,
                'friend-' + id, date, e.fromDev || '', senderDevices);
              plain = JSON.parse(text);
            } catch (invalid) {
              // Illisible : enveloppe GARDÉE, jamais purgée en silence.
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
                queueNewFriendPrompt(from);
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
            } else if (plain.type === 'friend_cancel') {
              if (friendSection(state, 'incoming')[from]) {
                delete friendSection(state, 'incoming')[from];
                changed = true;
              }
            } else if (plain.type === 'friend_remove') {
              if (friendSection(state, 'friends')[from]) {
                delete friendSection(state, 'friends')[from];
                changed = true;
              }
              friendSection(state, 'removed')[from] = date;
            }
            // Enveloppe traitée (ma copie) : purgée de la boîte.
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

// ---------- Demandes de messages des inconnus (feat:6) ----------
// État 100 % local (pm_msg_requests), aucun changement pour
// l'expéditeur : il envoie comme avant, c'est la réception
// qui classe. Inconnu = ni ami, ni contact/conversation déjà
// acceptée, ni personne à qui j'ai écrit (envoi = acceptation),
// ni demande d'ami envoyée par moi. Les conversations/amis
// existants avant la mise à jour sont acceptés d'office
// (amorçage unique). 10 messages max stockés par expéditeur ;
// au-delà, contenu jeté sans stockage ni notification, seul
// un accusé technique purge la boîte (jamais de Vu).
// Ignorer = suppression + silence 30 jours (nouveaux messages
// jetés en silence, puis une nouvelle demande redevient
// possible). Bloquer = suppression + rejet durable des
// messages, demandes d'ami et stories, jusqu'à déblocage.
// Accepter/ignorer/bloquer/débloquer sont synchronisés à mes
// autres appareils (copie ctl:sync MSGSYNC1) ; chaque appareil
// reçoit sa propre copie des messages, donc sa propre demande,
// que la synchro résout aussi.
var messageRequestPrompts = [];
function queueMessageRequestPrompt(pseudo) {
  if (pseudo && messageRequestPrompts.indexOf(pseudo) < 0) {
    messageRequestPrompts.push(pseudo);
  }
}
function drainMessageRequestPrompts() {
  var out = messageRequestPrompts;
  messageRequestPrompts = [];
  return out;
}
function emptyMsgReqState(owner) {
  return { owner: owner || '', seeded: true, pending: {},
    accepted: {}, refused: {}, blocked: {} };
}
function msgReqState() {
  var me = myPseudo();
  var state = loadJson('pm_msg_requests', null);
  if (!state || typeof state !== 'object') state = null;
  if (!me) return state || emptyMsgReqState('');
  if (state && state.owner && state.owner !== me
      && resolveLocalAlias(state.owner) !== me) {
    return emptyMsgReqState(me); // autre compte : pas d'héritage
  }
  if (!state) {
    state = emptyMsgReqState(me);
    state.seeded = false;
  }
  state.owner = me;
  ['pending', 'accepted', 'refused', 'blocked'].forEach(function (k) {
    if (!state[k] || typeof state[k] !== 'object') state[k] = {};
  });
  if (!state.seeded) {
    // Amorçage mise à jour : amis + conversations existantes
    // sont des contacts déjà acceptés, jamais des inconnus.
    friends().forEach(function (f) {
      state.accepted[f.pseudo] = state.accepted[f.pseudo] || 1;
    });
    loadConvs().forEach(function (c) {
      state.accepted[c.pseudo] = state.accepted[c.pseudo] || 1;
    });
    state.seeded = true;
    saveJson('pm_msg_requests', state);
  }
  return state;
}
function saveMsgReqState(state) {
  state.owner = myPseudo() || state.owner || '';
  saveJson('pm_msg_requests', state);
}
// Clé d'un pseudo dans une section, en tenant compte des
// alias de changement de @ (ancien et nouveau = même personne).
function msgReqKey(section, pseudo) {
  if (!section || !pseudo) return null;
  if (section[pseudo]) return pseudo;
  var target = resolveLocalAlias(pseudo);
  var keys = Object.keys(section);
  for (var i = 0; i < keys.length; i++) {
    if (resolveLocalAlias(keys[i]) === target) return keys[i];
  }
  return null;
}
function isBlocked(pseudo) {
  return !!msgReqKey(msgReqState().blocked, pseudo);
}
function isRefusedSilenced(pseudo) {
  var state = msgReqState();
  var key = msgReqKey(state.refused, pseudo);
  if (!key) return false;
  return Date.now() - (state.refused[key] || 0)
    < MSG_REFUSE_SILENCE_MS;
}
function isAcceptedSender(from) {
  if (!from || from === myPseudo()) return true;
  var state = msgReqState();
  if (msgReqKey(state.accepted, from)) return true;
  var fState = friendsState();
  if (msgReqKey(friendSection(fState, 'friends'), from)) return true;
  if (msgReqKey(friendSection(fState, 'outgoing'), from)) return true;
  var threadPseudo = threadPseudoFor(from);
  if (loadConvs().some(function (c) {
    return resolveLocalAlias(c.pseudo) === resolveLocalAlias(from);
  })) return true;
  if (loadThread(threadPseudo).length > 0) return true;
  return false;
}
function pendingRequestFor(from) {
  var state = msgReqState();
  var key = msgReqKey(state.pending, from);
  return key ? state.pending[key] : null;
}
function messageRequests() {
  var state = msgReqState();
  return Object.keys(state.pending).map(function (pseudo) {
    var p = state.pending[pseudo] || {};
    var msgs = (p.msgs || []).slice()
      .sort(function (a, b) { return a.date - b.date; });
    return {
      pseudo: pseudo, msgs: msgs, count: msgs.length,
      overflow: p.overflow || 0,
      date: p.date || (msgs.length ? msgs[0].date : 0),
      lastDate: p.lastDate
        || (msgs.length ? msgs[msgs.length - 1].date : 0),
      name: contactProfile(pseudo).name
    };
  }).sort(function (a, b) { return b.lastDate - a.lastDate; });
}
function pendingMessageRequestCount() {
  return messageRequests().length;
}
function blockedUsers() {
  var state = msgReqState();
  return Object.keys(state.blocked).map(function (pseudo) {
    return { pseudo: pseudo, date: state.blocked[pseudo] || 0,
      name: contactProfile(pseudo).name };
  }).sort(function (a, b) { return b.date - a.date; });
}
function messageRequestStateFor(pseudo) {
  var state = msgReqState();
  if (msgReqKey(state.blocked, pseudo)) return 'blocked';
  if (msgReqKey(state.pending, pseudo)) return 'pending';
  if (isAcceptedSender(pseudo)) return 'accepted';
  if (isRefusedSilenced(pseudo)) return 'refused';
  return '';
}
// Ajoute un message d'inconnu à sa demande (10 max stockés).
// Retourne 'stored', 'duplicate' ou 'overflow' (jeté).
function addPendingMessage(from, msg) {
  var state = msgReqState();
  var key = msgReqKey(state.pending, from) || from;
  var isNew = !state.pending[key];
  var p = state.pending[key] || {
    date: msg.date || Date.now(), lastDate: 0, overflow: 0, msgs: []
  };
  if (!Array.isArray(p.msgs)) p.msgs = [];
  if (p.msgs.some(function (m) { return m.id === msg.id; })) {
    return 'duplicate';
  }
  p.lastDate = Math.max(p.lastDate || 0, msg.date || 0);
  if (p.msgs.length >= MSG_REQUEST_MAX) {
    p.overflow = (p.overflow || 0) + 1;
    state.pending[key] = p;
    saveMsgReqState(state);
    return 'overflow';
  }
  p.msgs.push(msg);
  p.msgs.sort(function (a, b) { return a.date - b.date; });
  state.pending[key] = p;
  saveMsgReqState(state);
  if (isNew) queueMessageRequestPrompt(key);
  return 'stored';
}
// Déplace la demande en discussion normale + marque accepté.
// Local seulement (la synchro est faite par l'appelant public).
function acceptLocal(pseudo) {
  var state = msgReqState();
  var key = msgReqKey(state.pending, pseudo);
  var moved = 0, lastBody = null, lastDate = 0;
  if (key) {
    var msgs = (state.pending[key].msgs || []).slice()
      .sort(function (a, b) { return a.date - b.date; });
    msgs.forEach(function (m) {
      if (m.kind && m.media) {
        addLocalMedia(key, m.id, m.kind, m.media, m.dur || 0,
          m.date, false, false);
      } else {
        addLocalMessage(key, m.id, m.body || '', m.date, false, false);
      }
      moved++;
      lastBody = m.body || lastBody;
      lastDate = Math.max(lastDate, m.date || 0);
    });
    delete state.pending[key];
    if (moved) touchConv(key, lastBody, lastDate, moved, false);
  }
  var acceptedKey = key || pseudo;
  state.accepted[acceptedKey] = Date.now();
  var refusedKey = msgReqKey(state.refused, pseudo);
  if (refusedKey) delete state.refused[refusedKey];
  saveMsgReqState(state);
  return moved;
}
async function sendMsgSync(type, peer) {
  try {
    var me = myPseudo();
    var ownEntry = await assertOwnIdentityCurrent(true);
    if (!me || ownEntry == null) return;
    var date = Date.now();
    var plain = '\u0001MSGSYNC1|' + JSON.stringify({
      type: type, peer: peer, date: date
    });
    var copies = [];
    var others = devicesFromEntry(ownEntry).filter(function (d) {
      return d.id !== deviceId();
    });
    for (var i = 0; i < others.length; i++) {
      var syncId = newEnvelopeId() + '-msgsync-' + others[i].id;
      var sealed = await seal(plain, others[i].pub,
        identity().priv, aad(me, me, syncId, date));
      copies.push(envelope(syncId, me, me, date, others[i].id,
        deviceId(), 'sync', sealed));
    }
    if (copies.length) {
      await putEnvelopes(me, copies, 'Boîte de synchronisation pleine.', null, false, false);
    }
  } catch (e) { /* bonus multi-appareils, jamais bloquant */ }
}
function applyMsgSync(sync) {
  var peer = normalizeIdentifier(sync.peer || '');
  if (!peer) return;
  if (sync.type === 'accept') {
    acceptLocal(peer);
  } else if (sync.type === 'refuse') {
    var s1 = msgReqState();
    var k1 = msgReqKey(s1.pending, peer);
    if (k1) delete s1.pending[k1];
    s1.refused[peer] = sync.date || Date.now();
    saveMsgReqState(s1);
  } else if (sync.type === 'block') {
    blockLocal(peer, sync.date);
  } else if (sync.type === 'unblock') {
    var s2 = msgReqState();
    var k2 = msgReqKey(s2.blocked, peer);
    if (k2) { delete s2.blocked[k2]; saveMsgReqState(s2); }
  }
}
function blockLocal(pseudo, date) {
  var state = msgReqState();
  var key = msgReqKey(state.pending, pseudo);
  if (key) delete state.pending[key];
  var acceptedKey = msgReqKey(state.accepted, pseudo);
  if (acceptedKey) delete state.accepted[acceptedKey];
  state.blocked[pseudo] = date || Date.now();
  saveMsgReqState(state);
  // Bloquer un ami le retire aussi des amis (local, en silence).
  var fState = friendsState();
  var friendKey = msgReqKey(friendSection(fState, 'friends'), pseudo);
  if (friendKey) {
    delete friendSection(fState, 'friends')[friendKey];
    friendSection(fState, 'removed')[friendKey] = Date.now();
    saveFriendsState(fState);
  }
}
async function acceptMessageRequest(pseudo) {
  pseudo = normalizeIdentifier(pseudo);
  var moved = acceptLocal(pseudo);
  await sendMsgSync('accept', pseudo);
  return moved;
}
// Ignorer (refuser) : demande supprimée, silence 30 jours.
async function refuseMessageRequest(pseudo) {
  pseudo = normalizeIdentifier(pseudo);
  var state = msgReqState();
  var key = msgReqKey(state.pending, pseudo);
  if (key) delete state.pending[key];
  state.refused[pseudo] = Date.now();
  saveMsgReqState(state);
  await sendMsgSync('refuse', pseudo);
}
async function blockUser(pseudo) {
  pseudo = normalizeIdentifier(pseudo);
  blockLocal(pseudo);
  await sendMsgSync('block', pseudo);
}
async function unblockUser(pseudo) {
  pseudo = normalizeIdentifier(pseudo);
  var state = msgReqState();
  var key = msgReqKey(state.blocked, pseudo);
  if (key) delete state.blocked[key];
  saveMsgReqState(state);
  await sendMsgSync('unblock', pseudo);
}

// ---------- Stories 24 h (feat:6, protocole commun) ----------
// Index stories/<owner>, morceaux storymedia/<owner>/<id>/<i>.
// Session aléatoire 64 octets : AES-128-CBC session[0:16],
// HMAC session[32:64] sur aad||iv||ct, signature auteur sur
// aad||iv||ct||mac, aad = owner|story|id|i|date (utf8).
// La session (base64) est scellée par appareil destinataire
// feat>=6 : seal(b64(session), pub, priv auteur,
// aad(owner, destinataire, 'storykey-'+id, date)).
// Audience : amis + contacts de conversations + moi, moins
// les bloqués ; annuaire résolu, introuvables ignorés.
// Mes propres appareils sont toujours inclus (relire ma
// story ici et sur mes autres appareils).
function storyAad(owner, id, i, date) {
  return utf8(owner + '|story|' + id + '|' + i + '|' + date);
}
function validStoryItem(item, now) {
  if (!item || typeof item !== 'object') return false;
  if (!item.id || typeof item.id !== 'string'
      || /[^A-Za-z0-9._-]/.test(item.id)) return false;
  if (item.kind !== 'photo' && item.kind !== 'video') return false;
  if (!item.mime || typeof item.mime !== 'string'
      || item.mime.length > 80) return false;
  if (item.kind === 'photo' && item.mime.indexOf('image/') !== 0) {
    return false;
  }
  if (item.kind === 'video' && item.mime.indexOf('video/') !== 0) {
    return false;
  }
  var date = Number(item.date), exp = Number(item.exp);
  var chunks = Number(item.chunks), bytes = Number(item.bytes);
  var dur = Number(item.dur || 0);
  if (!(date > 0) || !(exp > now) || exp <= date) return false;
  if (!(chunks >= 1 && chunks <= STORY_MAX_CHUNKS
      && Math.floor(chunks) === chunks)) return false;
  if (!(bytes >= 1 && bytes <= STORY_MAX_BYTES)) return false;
  if (!(dur >= 0 && dur <= STORY_VIDEO_MAX_SEC)) return false;
  if (!item.keys || typeof item.keys !== 'object') return false;
  return true;
}
function myStoryKeyEntry(item) {
  var me = myPseudo();
  var list = (item.keys && item.keys[me]) || [];
  if (!Array.isArray(list)) return null;
  for (var i = 0; i < list.length; i++) {
    var k = list[i];
    if (k && k.dev === deviceId()
        && k.wk && k.iv && k.ct && k.mac && k.sig) return k;
  }
  return null;
}
async function deleteStoryChunks(owner, item) {
  var chunks = Math.min(Number(item.chunks) || 0, STORY_MAX_CHUNKS);
  for (var i = 0; i < chunks; i++) {
    try {
      await request('DELETE',
        'storymedia/' + owner + '/' + item.id + '/' + i, null);
    } catch (e) { /* nettoyage best effort */ }
  }
}
// Nettoie MES stories expirées (index + morceaux). Jamais
// celles des autres. Retourne les items actifs restants.
async function cleanupMyExpiredStories() {
  var me = myPseudo();
  if (!me) return [];
  var index = await getJson('stories/' + me);
  var items = (index && Array.isArray(index.items)) ? index.items : [];
  var now = Date.now();
  var active = [], expired = [];
  items.forEach(function (item) {
    if (item && Number(item.exp) > now) active.push(item);
    else if (item && item.id) expired.push(item);
  });
  if (expired.length) {
    await putJson('stories/' + me, { v: 1, items: active });
    for (var i = 0; i < expired.length; i++) {
      await deleteStoryChunks(me, expired[i]);
      await deleteStoryViews(me, expired[i].id);
    }
  }
  return active;
}
function storyAudiencePseudos(visibility) {
  var me = myPseudo();
  var out = [], seen = {};
  function add(p) {
    p = normalizeIdentifier(p || '');
    if (!p || seen[p]) return;
    if (p !== me && isBlocked(p)) return;
    seen[p] = true;
    out.push(p);
  }
  add(me);
  if (visibility === 'friends') {
    friends().forEach(function (f) { add(f.pseudo); });
  } else if (!visibility || visibility === 'legacy') {
    friends().forEach(function (f) { add(f.pseudo); });
    loadConvs().forEach(function (c) { add(c.pseudo); });
  }
  return out;
}
async function publishStory(kindOrOpts, mime, data, dur, onProgress, visibility) {
  var opts = (kindOrOpts && typeof kindOrOpts === 'object')
    ? kindOrOpts : null;
  var kind = opts ? opts.kind : kindOrOpts;
  mime = opts ? opts.mime : mime;
  data = opts ? (opts.data || opts.bytes) : data;
  dur = opts ? (opts.dur || 0) : (dur || 0);
  onProgress = opts ? opts.onProgress : onProgress;
  visibility = (opts && opts.visibility) || visibility || 'friends';
  if (['public','friends','private'].indexOf(visibility) < 0) visibility = 'friends';
  var me = myPseudo();
  if (!me) throw WifiError('Crée d\'abord ton pseudo.');
  if (kind !== 'photo' && kind !== 'video') {
    throw WifiError('Story : photo ou vidéo uniquement.');
  }
  if (data && data instanceof ArrayBuffer) data = new Uint8Array(data);
  if (!data || !data.length) throw WifiError('Story vide.');
  if (data.length > STORY_MAX_BYTES) {
    throw WifiError('Story trop lourde : 720 Ko maximum'
      + (kind === 'video'
        ? ' (vidéo très courte et légère, aucun transcodage ici).'
        : '.'));
  }
  dur = Math.round(Number(dur) || 0);
  if (kind === 'video' && dur > STORY_VIDEO_MAX_SEC) {
    throw WifiError('Vidéo trop longue pour une story : 30 secondes maximum.');
  }
  if (kind === 'photo') dur = 0;
  if (!mime) mime = kind === 'photo' ? 'image/jpeg' : 'video/mp4';
  var encoded = b64(data);
  var chunks = Math.ceil(encoded.length / STORY_CHUNK_CHARS);
  if (chunks > STORY_MAX_CHUNKS) {
    throw WifiError('Story trop lourde : 720 Ko maximum'
      + ' (24 morceaux chiffrés maximum).');
  }
  var ownEntry = await assertOwnIdentityCurrent(true);
  if (visibility === 'public') {
    try { await publishSearchIndex(true); } catch (e) {}
  }
  // Expirées nettoyées d'abord, plafond vérifié avant envoi.
  var active = await cleanupMyExpiredStories();
  if (active.length >= STORY_MAX_ACTIVE) {
    throw WifiError('Tu as déjà ' + STORY_MAX_ACTIVE
      + ' stories actives (maximum). Supprime-en une ou attends'
      + ' qu\'une expire (24 h).');
  }
  var id = newEnvelopeId();
  var date = Date.now();
  var exp = date + STORY_TTL_MS;
  var session = randomBytes(64);
  // Audience : résolution annuaire, introuvables ignorés,
  // appareils feat>=6 (mes appareils toujours inclus).
  var keys = {};
  var audience = storyAudiencePseudos(visibility);
  for (var a = 0; a < audience.length; a++) {
    var recipient = audience[a];
    var devices = null, canonical = recipient;
    if (recipient === me) {
      devices = ownEntry ? devicesFromEntry(ownEntry) : [];
      if (!devices.length && identity()) {
        devices = [{ id: deviceId(), pub: identity().pub, feat: FEAT }];
      }
    } else {
      try {
        var resolved = await resolveDestination(recipient);
        if (!resolved.entry) continue; // introuvable : ignoré
        await acceptResolvedKey(recipient, resolved, false);
        canonical = resolved.pseudo;
        if (isBlocked(canonical)) continue;
        devices = devicesFromEntry(resolved.entry)
          .filter(function (d) { return (d.feat || 0) >= STORY_FEAT; });
      } catch (e) { continue; } // introuvable/clé changée : ignoré
    }
    if (!devices || !devices.length) continue;
    var list = keys[canonical] || [];
    for (var d = 0; d < devices.length; d++) {
      if (list.some(function (k) { return k.dev === devices[d].id; })) {
        continue;
      }
      var sealedKey = await seal(b64(session), devices[d].pub,
        identity().priv, aad(me, canonical, 'storykey-' + id, date));
      list.push({ dev: devices[d].id, wk: sealedKey.wk,
        iv: sealedKey.iv, ct: sealedKey.ct, mac: sealedKey.mac,
        sig: sealedKey.sig });
    }
    if (list.length) keys[canonical] = list;
  }
  // Morceaux chiffrés d'abord, index ensuite.
  try {
    for (var i = 0; i < chunks; i++) {
      var segment = encoded.substring(i * STORY_CHUNK_CHARS,
        Math.min(encoded.length, (i + 1) * STORY_CHUNK_CHARS));
      var iv = randomBytes(16);
      var ct = await aesCbc(true, session.subarray(0, 16), iv,
        utf8(segment));
      var aadBytes = storyAad(me, id, i, date);
      var macValue = await hmac(session.subarray(32, 64),
        concat([aadBytes, iv, ct]));
      var signature = await sign(identity().priv,
        concat([aadBytes, iv, ct, macValue]));
      await putJson('storymedia/' + me + '/' + id + '/' + i, {
        v: 1, id: id, from: me, date: date,
        iv: b64(iv), ct: b64(ct), mac: b64(macValue),
        sig: b64(signature)
      });
      if (onProgress) onProgress(i + 1, chunks);
    }
  } catch (e) {
    await deleteStoryChunks(me, { id: id, chunks: chunks });
    throw e;
  }
  var item = { id: id, kind: kind, mime: mime, date: date,
    exp: exp, chunks: chunks, bytes: data.length, dur: dur,
    visibility: visibility, keys: keys };
  if (visibility === 'public') item.publicKey = b64(session);
  // Index : fusion avec relecture (autre appareil / course).
  for (var attempt = 0; attempt < 3; attempt++) {
    var index = await getJson('stories/' + me);
    var items = (index && Array.isArray(index.items))
      ? index.items : [];
    var now = Date.now();
    var kept = items.filter(function (it) {
      return it && it.id !== id && Number(it.exp) > now;
    });
    if (kept.length >= STORY_MAX_ACTIVE) {
      await deleteStoryChunks(me, item);
      throw WifiError('Tu as déjà ' + STORY_MAX_ACTIVE
        + ' stories actives (maximum). Supprime-en une ou attends'
        + ' qu\'une expire (24 h).');
    }
    kept.push(item);
    await putJson('stories/' + me, { v: 1, items: kept });
    var verify = await getJson('stories/' + me);
    var present = verify && Array.isArray(verify.items)
      && verify.items.some(function (it) { return it && it.id === id; });
    if (present) {
      item.owner = me;
      item.mine = true;
      return item;
    }
  }
  await deleteStoryChunks(me, item);
  throw WifiError('Publication de la story impossible pour le moment, réessaie.');
}
// Métadonnées seulement (aucun téléchargement de morceaux) :
// moi + amis + contacts de conversations, hors bloqués,
// expirées et stories non chiffrées pour cet appareil ignorées.
async function listStories() {
  var me = myPseudo();
  if (!me) return [];
  await assertOwnIdentityCurrent(true);
  await cleanupMyExpiredStories();
  var authors = storyAudiencePseudos('legacy');
  try {
    var find = await getJson('find/index');
    var users = (find && Array.isArray(find.users)) ? find.users : [];
    users.forEach(function (u) {
      var pseudo = u && (u.p || u.pseudo || '');
      if (pseudo && authors.indexOf(pseudo) < 0 && authors.length < 120) {
        authors.push(pseudo);
      }
    });
  } catch (e) {}
  var now = Date.now();
  var groups = [];
  for (var a = 0; a < authors.length; a++) {
    var requested = authors[a];
    var owner = requested;
    if (requested !== me) {
      try {
        var resolved = await resolveDestination(requested);
        if (!resolved.entry) continue;
        await acceptResolvedKey(requested, resolved, false);
        owner = resolved.pseudo;
        if (isBlocked(owner)) continue;
        if (groups.some(function (g) { return g.owner === owner; })) {
          continue;
        }
      } catch (e) { continue; }
    }
    var index = null;
    try { index = await getJson('stories/' + owner); }
    catch (e) { continue; }
    var items = (index && Array.isArray(index.items))
      ? index.items : [];
    var visible = items.filter(function (item) {
      if (!validStoryItem(item, now)) return false;
      var vis = item.visibility || 'legacy';
      if (vis === 'private' && owner !== me) return false;
      if (vis === 'public' && item.publicKey) return true;
      if (vis === 'friends' && owner !== me
          && friendStateFor(owner) !== 'friend') return false;
      return !!myStoryKeyEntry(item);
    }).map(function (item) {
      return { owner: owner, mine: owner === me, id: item.id,
        kind: item.kind, mime: item.mime, date: Number(item.date),
        exp: Number(item.exp), chunks: Number(item.chunks),
        bytes: Number(item.bytes), dur: Number(item.dur || 0),
        visibility: item.visibility || 'legacy',
        publicKey: item.publicKey || '', keys: item.keys };
    }).sort(function (x, y) { return x.date - y.date; });
    if (visible.length) {
      groups.push({ owner: owner, mine: owner === me,
        items: visible,
        lastDate: visible[visible.length - 1].date });
    }
  }
  groups.sort(function (x, y) {
    if (x.mine !== y.mine) return x.mine ? -1 : 1;
    return y.lastDate - x.lastDate;
  });
  return groups;
}
// Télécharge + déchiffre une story à l'ouverture seulement.
// Vérifie signature auteur, MAC et taille exacte.
async function fetchStory(itemOrOwner, maybeId, onProgress) {
  var me = myPseudo();
  if (!me) throw WifiError('Crée d\'abord ton pseudo.');
  var item = null, owner = null;
  if (itemOrOwner && typeof itemOrOwner === 'object') {
    item = itemOrOwner;
    owner = item.owner || me;
    if (typeof maybeId === 'function') onProgress = maybeId;
  } else {
    owner = normalizeIdentifier(itemOrOwner || '');
    var groups = await listStories();
    for (var g = 0; g < groups.length; g++) {
      if (groups[g].owner !== owner) continue;
      for (var j = 0; j < groups[g].items.length; j++) {
        if (groups[g].items[j].id === maybeId) {
          item = groups[g].items[j];
        }
      }
    }
    if (!item) {
      throw WifiError('Cette story n\'est plus disponible'
        + ' (expirée, supprimée ou pas pour cet appareil).');
    }
  }
  if (owner !== me && isBlocked(owner)) {
    throw WifiError('Tu as bloqué ' + displayId(owner) + '.');
  }
  if (!validStoryItem(item, Date.now())) {
    throw WifiError('Cette story a expiré ou est invalide.');
  }
  var keyEntry = myStoryKeyEntry(item);
  var publicKey = item.visibility === 'public' ? (item.publicKey || '') : '';
  if (item.visibility === 'private' && owner !== me) {
    throw WifiError('Cette story est privée.');
  }
  if (item.visibility === 'friends' && owner !== me
      && friendStateFor(owner) !== 'friend') {
    throw WifiError('Cette story est réservée aux amis.');
  }
  if (!keyEntry && !publicKey) {
    throw WifiError('Cette story n\'a pas été chiffrée pour cet appareil.');
  }
  // Clés publiques de l'auteur (signature + ouverture de la
  // clé de session scellée).
  var authorDevices = [];
  if (owner === me) {
    var ownEntry = await assertOwnIdentityCurrent(true);
    authorDevices = ownEntry ? devicesFromEntry(ownEntry) : [];
    if (identity() && !authorDevices.some(function (d) {
      return d.pub === identity().pub;
    })) {
      authorDevices.push({ id: deviceId(), pub: identity().pub,
        feat: FEAT });
    }
  } else {
    var resolved = await resolveDestination(owner);
    if (!resolved.entry) {
      throw WifiError('Auteur de la story introuvable.');
    }
    await acceptResolvedKey(owner, resolved, false);
    authorDevices = devicesFromEntry(resolved.entry);
  }
  if (!authorDevices.length) {
    throw WifiError('Auteur de la story introuvable.');
  }
  var session = null, lastErr = null;
  if (!keyEntry && publicKey) {
    var pubSession = unb64(publicKey);
    if (pubSession.length === 64) session = pubSession;
  }
  for (var d = 0; keyEntry && d < authorDevices.length && !session; d++) {
    try {
      var opened = await open(keyEntry, identity().priv,
        authorDevices[d].pub,
        aad(owner, me, 'storykey-' + item.id, item.date));
      var candidate = unb64(opened);
      if (candidate.length === 64) session = candidate;
    } catch (e) { lastErr = e; }
  }
  if (!session) {
    throw WifiError('Clé de story illisible pour cet appareil.');
  }
  var encoded = '';
  for (var i = 0; i < item.chunks; i++) {
    var entry = await getJson(
      'storymedia/' + owner + '/' + item.id + '/' + i);
    if (!entry || entry.id !== item.id || entry.from !== owner
        || Number(entry.date) !== Number(item.date)) {
      throw WifiError('Morceau de story manquant ou incohérent.');
    }
    var iv = unb64(entry.iv), ct = unb64(entry.ct);
    var macValue = unb64(entry.mac), signature = unb64(entry.sig);
    var aadBytes = storyAad(owner, item.id, i, item.date);
    var sigOk = false;
    for (var s = 0; s < authorDevices.length && !sigOk; s++) {
      try {
        sigOk = await verify(authorDevices[s].pub, signature,
          concat([aadBytes, iv, ct, macValue]));
      } catch (e) { sigOk = false; }
    }
    if (!sigOk) throw WifiError('Signature de story invalide.');
    var expectedMac = await hmac(session.subarray(32, 64),
      concat([aadBytes, iv, ct]));
    if (!constantTimeEquals(expectedMac, macValue)) {
      throw WifiError('Story altérée (MAC invalide).');
    }
    var plain = await aesCbc(false, session.subarray(0, 16), iv, ct);
    encoded += fromUtf8(plain);
    if (onProgress) onProgress(i + 1, item.chunks);
  }
  var data = unb64(encoded);
  if (data.length !== Number(item.bytes)) {
    throw WifiError('Taille de story incohérente.');
  }
  await recordStoryView({ owner: owner, id: item.id,
    exp: Number(item.exp) });
  return { owner: owner, mine: owner === me, id: item.id,
    kind: item.kind, mime: item.mime, date: Number(item.date),
    exp: Number(item.exp), dur: Number(item.dur || 0), data: data };
}

// Vues de story (3.13) : storyviews/<owner>/<id>
// {v:1, owner, id, exp, views:[{viewer,date}]}, un spectateur
// par pseudo, fusion avec relecture. Le pseudo du spectateur
// est deja dans les cles de la story (audience).
function storyViewsKey(owner, id) {
  return 'storyviews/' + owner + '/' + id;
}
async function deleteStoryViews(owner, id) {
  try { await request('DELETE', storyViewsKey(owner, id), null); }
  catch (e) { /* nettoyage best effort */ }
}
async function recordStoryView(item) {
  try {
    var me = myPseudo();
    if (!me || !item || !item.owner || item.owner === me) return;
    var marker = 'pm_story_viewed_' + item.owner + '_' + item.id;
    if (storage.get(marker)) return;
    for (var attempt = 0; attempt < 3; attempt++) {
      var index = await getJson(storyViewsKey(item.owner, item.id));
      var views = (index && Array.isArray(index.views))
        ? index.views : [];
      var merged = [], seen = {}, present = false;
      views.forEach(function (v) {
        if (!v || !v.viewer || !(Number(v.date) > 0)
            || v.viewer === item.owner || seen[v.viewer]
            || merged.length >= 500) return;
        seen[v.viewer] = true;
        merged.push({ viewer: String(v.viewer),
          date: Number(v.date) });
        if (v.viewer === me) present = true;
      });
      if (!present) merged.push({ viewer: me, date: Date.now() });
      await putJson(storyViewsKey(item.owner, item.id), {
        v: 1, owner: item.owner, id: item.id,
        exp: Number(item.exp) || 0, views: merged
      });
      var verify = await getJson(storyViewsKey(item.owner, item.id));
      var ok = verify && Array.isArray(verify.views)
        && verify.views.some(function (v) {
          return v && v.viewer === me;
        });
      if (ok) { storage.set(marker, '1'); return; }
    }
  } catch (e) { /* la vue repartira a la prochaine ouverture */ }
}
async function fetchStoryViews(item) {
  var me = myPseudo();
  if (!me || !item || item.owner !== me) return [];
  var index = await getJson(storyViewsKey(me, item.id));
  var views = (index && Array.isArray(index.views)) ? index.views : [];
  var byViewer = {};
  views.forEach(function (v) {
    if (!v || !v.viewer || !(Number(v.date) > 0)
        || v.viewer === me) return;
    var old = byViewer[v.viewer];
    if (!old || Number(v.date) > old.date) {
      byViewer[v.viewer] = { viewer: String(v.viewer),
        date: Number(v.date) };
    }
  });
  return Object.keys(byViewer).map(function (k) {
    return byViewer[k];
  }).sort(function (a, b) { return b.date - a.date; });
}
async function deleteStory(itemOrId) {
  var me = myPseudo();
  if (!me) throw WifiError('Crée d\'abord ton pseudo.');
  var id = (itemOrId && typeof itemOrId === 'object')
    ? itemOrId.id : itemOrId;
  var owner = (itemOrId && typeof itemOrId === 'object')
    ? (itemOrId.owner || me) : me;
  if (owner !== me) {
    throw WifiError('Tu ne peux supprimer que tes propres stories.');
  }
  await assertOwnIdentityCurrent(true);
  var index = await getJson('stories/' + me);
  var items = (index && Array.isArray(index.items)) ? index.items : [];
  var now = Date.now();
  var target = null, kept = [], expired = [];
  items.forEach(function (item) {
    if (!item || !item.id) return;
    if (item.id === id) target = item;
    else if (Number(item.exp) > now) kept.push(item);
    else expired.push(item);
  });
  await putJson('stories/' + me, { v: 1, items: kept });
  if (target) {
    await deleteStoryChunks(me, target);
    await deleteStoryViews(me, target.id);
  }
  for (var i = 0; i < expired.length; i++) {
    await deleteStoryChunks(me, expired[i]);
    await deleteStoryViews(me, expired[i].id);
  }
  return !!target;
}


        return {
      myPseudo: myPseudo,
      hasIdentity: function () { return !!myPseudo(); },
      register: register,
      login: login,
      loginKind: loginKind,
      verifyMyCode: verifyMyCode,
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
      customNameFor: customNameFor,
      setCustomName: setCustomName,
      refreshContactProfile: refreshContactProfile,
      syncMyProfileOnLaunch: syncMyProfileOnLaunch,
      setDisplayName: setDisplayName,
      setAvatar: setAvatar,
      removeAvatar: removeAvatar,
      queueAvatar: queueAvatar,
      hasPendingAvatar: hasPendingAvatar,
      processPendingAvatar: processPendingAvatar,
      nonEssentialPaused: nonEssentialPaused,
      cooldownRemainingMs: cooldownRemainingMs,
      quotaDiagnostic: quotaDiagnostic,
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
      cancelFriendRequest: cancelFriendRequest,
      removeFriend: removeFriend,
      isAdminAccount: isAdminAccount,
      adminVerify: adminVerify,
      adminListUsers: adminListUsers,
      adminCreateUser: adminCreateUser,
      adminDeleteUser: adminDeleteUser,
      deleteConversation: deleteConversation,
      conversationDeletedAt: conversationDeletedAt,
      fetchFriendRequests: fetchFriendRequests,
      drainNewFriendPrompts: drainNewFriendPrompts,
      linkPhone: linkPhone,
      unlinkPhone: unlinkPhone,
      myPhone: myPhone,
      myPhoneShown: myPhoneShown,
      shownPhoneFor: shownPhoneFor,
      deviceId: deviceId,
      checkDelivered: checkAcks,
      canonicalPseudo: async function (id) {
        var resolved = await resolveDestination(
          normalizeIdentifier(id));
        return resolved.entry == null ? null : resolved.pseudo;
      },
      publishSearchIndex: publishSearchIndex,
      publishStory: publishStory,
      listStories: listStories,
      fetchStory: fetchStory,
      deleteStory: deleteStory,
      fetchStoryViews: fetchStoryViews,
      messageRequests: messageRequests,
      pendingMessageRequestCount: pendingMessageRequestCount,
      acceptMessageRequest: acceptMessageRequest,
      refuseMessageRequest: refuseMessageRequest,
      blockUser: blockUser,
      unblockUser: unblockUser,
      blockedUsers: blockedUsers,
      isBlocked: isBlocked,
      messageRequestStateFor: messageRequestStateFor,
      drainMessageRequestPrompts: drainMessageRequestPrompts,
      sendCallSignal: sendCallSignal,
      callRelayPost: callRelayPost,
      callRelayGet: callRelayGet,
      callRelayDelete: callRelayDelete,
      drainCallSignals: drainCallSignals,
      contactCallInfo: contactCallInfo,
      myCallCaps: myCallCaps,
      isAcceptedSender: isAcceptedSender
    };
  }

  var api = {
    WifiError: WifiError,
    normalizePseudo: normalizePseudo,
    validatePseudo: validatePseudo,
    isPhoneId: isPhoneId,
    normalizePhone: normalizePhone,
    looksLikePhone: looksLikePhone,
    normalizeIdentifier: normalizeIdentifier,
    formatPhone: formatPhone,
    displayId: displayId,
    validateIdentifier: validateIdentifier,
    validateCode: validateCode,
    validatePassword: validatePassword,
    createClient: createClient,
    MAX_TEXT_LENGTH: MAX_TEXT_LENGTH,
    MEDIA_CHUNK_CHARS: MEDIA_CHUNK_CHARS,
    MEDIA_MAX_CHUNKS: MEDIA_MAX_CHUNKS,
    MEDIA_MAX_BYTES: MEDIA_MAX_BYTES,
    STORY_MAX_BYTES: STORY_MAX_BYTES,
    STORY_CHUNK_CHARS: STORY_CHUNK_CHARS,
    STORY_MAX_CHUNKS: STORY_MAX_CHUNKS,
    STORY_MAX_ACTIVE: STORY_MAX_ACTIVE,
    STORY_TTL_MS: STORY_TTL_MS,
    STORY_VIDEO_MAX_SEC: STORY_VIDEO_MAX_SEC,
    MSG_REQUEST_MAX: MSG_REQUEST_MAX,
    parseMediaManifest: parseMediaManifest,
    parseSeen: parseSeen,
    parseCallSignal: parseCallSignal,
    buildCallSignal: buildCallSignal,
    parseCall2Signal: parseCall2Signal,
    buildCall2Signal: buildCall2Signal,
    newRelaySecrets: newRelaySecrets,
    muLawEncodeSample: muLawEncodeSample,
    muLawDecodeSample: muLawDecodeSample,
    muLawEncode: muLawEncode,
    muLawDecode: muLawDecode,
    relayIv: relayIv,
    relayCrypt: relayCrypt,
    relayWindow: relayWindow,
    relayPayload: relayPayload,
    relayChunksFrom: relayChunksFrom,
    detectCallCaps: detectCallCaps,
    callSupportForDevices: callSupportForDevices,
    CALL_FEAT: CALL_FEAT,
    ACALL_FEAT: ACALL_FEAT,
    CALL_OFFER_TTL_MS: CALL_OFFER_TTL_MS,
    cleanDisplayName: cleanDisplayName,
    cleanAvatar: cleanAvatar,
    FEAT: FEAT,
    DISPLAY_NAME_MAX: DISPLAY_NAME_MAX,
    AVATAR_MAX_B64: AVATAR_MAX_B64,
    mediaPreview: mediaPreview,
    mediaDataUrl: mediaDataUrl,
    sniffMime: sniffMime,
    sniffVoiceFormat: sniffVoiceFormat,
    needsVoiceTranscode: needsVoiceTranscode,
    isAdtsHeader: isAdtsHeader,
    adtsSampleRateIndex: adtsSampleRateIndex,
    adtsFrame: adtsFrame,
    encodeWav8: encodeWav8,
    wav8SampleRateFor: wav8SampleRateFor,
    resampleMono: resampleMono,
    dataUrlBytes: dataUrlBytes,
    _crypto: {
      generateKeyPair: generateKeyPair, seal: seal, open: open,
      aad: aad, pbkdf2: pbkdf2, b64: b64, unb64: unb64
    }
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.PixelMessagesWifi = api;
})(typeof window !== 'undefined' ? window : globalThis);
