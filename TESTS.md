# Tests réels — Pixel Messages iPhone (web), 2026-12-22

Relancer : `bash tests/run-tests.sh` (Node + JDK du projet Android).

## Protocole contre mock MantleDB (`tests/test-protocol.js`)

Mock fidèle au modèle MantleDB (GET 404 si absent, POST stocke,
chemins `dir/<pseudo>`), même approche que le test JVM du projet Android. Résultats :

- création de deux pseudos : OK
- unicité du pseudo refusée : OK
- mauvais code secret refusé : OK
- envoi/réception Alice → Bob chiffré : OK
- anti-doublon à la relecture de la boîte : OK
- réponse Bob → Alice avec accents et emoji : OK
- message falsifié détecté (signature/MAC), ouverture normale : OK
- pseudo inconnu refusé proprement : OK
- validation pseudo/code (mêmes règles qu'Android) : OK
- média photo MEDIA1 : envoi en 2 morceaux chiffrés
  `media/<dest>/<id>/<i>` (base64 découpé à 40 000 caractères,
  AAD `from|to|<id>-<i>|date`), progression 1/2 puis 2/2,
  manifeste chiffré dans la boîte (aucun `MEDIA1` en clair côté
  serveur), réception/réassemblage octet pour octet, aperçu liste
  « Photo », morceaux supprimés du serveur (DELETE) : OK
- média vocal MEDIA1 (AMR façon Android) : aperçu « Message
  vocal », durée conservée, format détecté à l'en-tête : OK
- morceau manquant : manifeste non marqué vu, réessai au tour
  suivant sans perte ni doublon : OK
- média en attente d'envoi : jamais renvoyé comme texte, listé à
  part pour renvoi morceaux + manifeste : OK
- manifeste MEDIA1 : parsing, bornes (morceaux/octets), refus
  au-delà de 240 Ko : OK

Syntaxe vérifiée aussi par `node --check app.js crypto.js sw.js`.
Notifications locales (2026-12-22) : bouton/cloche de permission,
notification via service worker `showNotification` (repli
Notification API), badge `navigator.setAppBadge`, polling 1,5 s,
clic notification -> discussion ; aucun changement au protocole,
donc les tests ci-dessus restent la référence texte/photo/vocal.
Le fichier unique `pixel-messages.html` est régénéré depuis
`index.html` + `style.css` + `crypto.js` + `app.js` (icônes en
data URI, sans manifest/service worker).

## Interopérabilité crypto avec le code Android (`tests/test-interop.js`)

Avec le vrai `Crypto.java` de `~/workspace/pixel-sms` compilé en JVM :

- message scellé par Java (Android) → ouvert par le JS web : OK,
  texte exact retrouvé ;
- PBKDF2-HMAC-SHA256 60 000 itérations : hash Java = hash JS pour le
  même code et le même sel ;
- message scellé par le JS web → ouvert par Java (Android) : OK,
  texte exact retrouvé.

Donc un pseudo créé sur iPhone peut discuter avec un Android Pixel
Messages, et inversement, sans changer le protocole Android. Le
chiffrement RSA PKCS#1 v1.5 (non fourni par WebCrypto) est implémenté
en JS pur dans `crypto.js` (BigInt + parsing DER des clés SPKI/PKCS#8,
déchiffrement CRT), le reste (génération RSA 2048, signature
SHA256withRSA, AES-128-CBC, HMAC-SHA256, PBKDF2) passe par WebCrypto.
Aucune librairie externe, aucun CDN.

## Backend réel MantleDB (2026-12-22)

- CORS vérifié en réel : préflight `OPTIONS` avec `Origin` →
  `204`, `Access-Control-Allow-Origin: *`,
  `Access-Control-Allow-Methods: GET,HEAD,PUT,PATCH,POST,DELETE` ;
  `GET` absent → `404`, écriture/lecture/suppression OK, TLS 1.2
  forcé accepté. Un navigateur (Safari iPhone) peut donc appeler
  MantleDB directement.
- Test réel complet vert via `python3 ~/workspace/pixel-sms/test-backend.py` :
  création de deux pseudos de test, unicité refusée, mauvais code
  refusé, envoi/réception chiffrés dans les deux sens, nettoyage
  complet vérifié (404 après suppression).
- kvdb abandonné : mail de confirmation jamais reçu dans Gmail,
  écritures refusées `403 email address not verified`.

## Non testé

- Rendu et comportement sur vrai iPhone/Safari (installation écran
  d'accueil, clavier, plein écran) : à valider par Alex une fois
  hébergé en https.
- Échange réel iPhone ↔ Android sur appareils (backend MantleDB
  déjà prouvé par le test réel ci-dessus).
- Sur vrai iPhone (iOS 16.4+, PWA installée écran d'accueil) :
  demande de permission Notification, bannière appli ouverte /
  récemment en arrière-plan, badge compteur, clic sur notification.
  Appli fermée : aucune notification instantanée attendue sans
  serveur Web Push VAPID (limite documentée, pas un bug).
- Sur vrai iPhone : choix/compression photo (canvas, orientation
  EXIF), enregistrement vocal MediaRecorder (format réel selon la
  version de Safari, permission micro), lecture d'un vocal iPhone
  sur Android, plein écran photo, grille emojis. Un vocal AMR
  venu d'Android ne se lira pas dans Safari (limite connue,
  affichée dans la bulle).

## Stories + demandes de messages + photo de profil (feat:6, 2026-12-23)

`node tests/test-stories-requests.js` (mock MantleDB, aussi lancé
par `tests/run-tests.sh`) :

- photo de profil mettre/changer/supprimer : visible par un
  autre compte après rafraîchissement, suppression effective
  dans `dir/<moi>`, appareil ré-annoncé feat:6 dans `devices[]`
  lors d'un changement de photo ;
- story photo 2 morceaux : index `stories/<owner>`
  {v:1,items:[{id,kind,mime,date,exp=date+24h,chunks,bytes,dur,
  keys}]}, morceaux `storymedia/<owner>/<id>/<i>`
  {v:1,id,from,date,iv,ct,mac,sig}, session 64 octets scellée
  par appareil destinataire feat>=6 (audience amis + contacts
  de conversations + moi, bloqués/introuvables/anciens
  appareils exclus), lecture octet pour octet par un contact
  et par moi, inconnu/ancien appareil/nouvel appareil sans clé
  ignorés, altération rejetée (signature/MAC) ;
- story vidéo MP4 5 s OK, refus > 30 s et > 720 Ko, plafond
  5 stories actives avec refus clair, suppression de la mienne
  (index + DELETE des morceaux), suppression d'autrui refusée,
  expiration nettoyée chez moi seulement (jamais chez autrui) ;
- inconnu : texte + média en « Demandes de message », aucune
  discussion créée, prompt unique, accepter déplace
  l'historique (4 messages) puis discussion normale ;
- 10 messages max par expéditeur inconnu, au-delà jetés sans
  stockage (compteur local), ignorer = suppression + silence
  (message suivant jeté, accusé technique seulement) ;
- bloquer : messages, demande d'ami et story du bloqué
  empêchés, envoi vers un bloqué refusé, débloquer rouvre les
  demandes ; ami et personne à qui j'ai écrit : discussion
  normale directe ;
- accepter synchronisé à mon autre appareil (copie ctl:sync
  MSGSYNC1) : sa demande se résout et l'historique y apparaît.

Non testé sur vrai iPhone : choix photo/vidéo de story dans
Safari (compression canvas 1080 px, métadonnées vidéo MP4/MOV,
lecture vidéo plein écran), rangée Stories et viewer, lignes
Amis/compteurs, notification discrète de demande de message.

## Mot de passe Messages + compte Pixel lié (v31, 2026-12-23)

`node tests/test-pixel-account-login.js` (mock Cloudflare +
namespace Mantle `pixel-account-*`, aussi lancé par
`tests/run-tests.sh`) :

- création Messages : mot de passe 8 caractères minimum
  (lettres/chiffres/symboles), refus si trop court ;
- ancien compte à code numérique : le code actuel reste accepté
  comme mot de passe à la connexion et au changement ;
- `dir/<pseudo>.pixelAccount: true` : connexion et
  `verifyMyCode`/`changePseudo` par mot de passe du compte
  Pixel uniquement (mot de passe Messages refusé),
  `changeCode` refusé (« se change dans ton compte Pixel »),
  `loginKind` = 'pixel' / 'code' / 'unknown' ;
- sans flag : repli sur le mot de passe Pixel si le mot de passe
  Messages est faux ou si le hash est absent (provisoire),
  succès = pose du flag, échec des deux = erreur explicite ;
- changement de pseudo d'un compte lié : flag conservé,
  `pixelAccountPseudo` garde le pseudo du compte Pixel
  (namespace inchangé).

## Appels audio WebRTC (feat:7, cache v32, 2026-12-23)

`node tests/test-calls.js` (mock, aussi lancé par
`tests/run-tests.sh`) :

- détection capacités : iOS Safari -> {calls:true,
  platform:"ios", sdk:0, os:"iOS 17.2 Safari"}, web sans
  RTCPeerConnection -> calls:false, http non sécurisé ->
  calls:false, iPad (MacIntel + tactile) -> platform "ios" ;
- parse/build `\u0001CALL1|` : offer/answer exigent un SDP,
  kind inconnu / v!=1 / JSON cassé refusés, jamais affichés ;
- verdict contact : Android sdk 19 ou os "Android 4.4.4" ->
  androidTooOld, Android récent feat:6 -> pas d'appel mais
  pas "trop ancien", un seul appareil feat>=7+calls suffit ;
- capacités publiées dans `dir/<moi>.devices[]`
  (feat:7, calls, platform, sdk, os), ré-annoncées après une
  retombée simulée feat:6 sans capacités ;
- offer/answer/decline/busy/end chiffrés E2E via inbox
  (aucun `CALL1`/SDP en clair côté serveur), SDP > 1000
  caractères accepté, aucune discussion/bulle créée,
  réception hors discussion via `drainCallSignals()` ;
- offre expirée (> 60 s) ignorée, CALL1 invalide jeté ;
- sonnerie seulement si ami ou contact accepté (aligné
  Android, senderClass == 0) : inconnu ni ami ni accepté =
  offre jetée en silence, aucune discussion, aucun signal
  en file ; bloqué = jamais de sonnerie, même si repassé
  « accepté » localement ; contact accepté = `known:true` ;
- multi-appareils : offer envoyée uniquement aux appareils
  feat>=7 ET calls=true (aucune copie vers calls=false),
  answer/decline/busy/end ciblés sur l'appareil fromDev ;
- contact Android trop ancien ou feat<7 : `sendCallSignal`
  refuse et rien n'est déposé dans sa boîte (un feat<7
  afficherait le texte de contrôle).

UI (app.js) : bouton téléphone de la discussion, refus clair
+ proposition de message vocal si contact incompatible
(Android < 6 nommé avec sdk/os) ou navigateur incompatible,
écran d'appel sortant/entrant (accepter/refuser/raccrocher/
muet, statut, durée, audio distant), sonnerie 45 s,
connexion 30 s max, nettoyage tracks/PeerConnection,
polling accéléré pendant l'appel (1,5 s, 3 s en appel).
SDP non-trickle (ICE complet, timeout 3 s), STUN
`stun:stun.cloudflare.com:3478`, pas de TURN.

Non testé sur vrai iPhone/Android : appel réel WebRTC
(micro, audio distant, NAT), WKWebView de l'appli native
iOS (getUserMedia/RTCPeerConnection iOS 15+, permission
micro accordée côté natif, lecture inline + autoplay audio
activés), sonnerie appli en arrière-plan/fermée (polling
suspendu par iOS : pas de sonnerie appli fermée, comme les
messages sans Web Push).
