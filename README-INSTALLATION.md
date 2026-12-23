# Pixel Messages sur iPhone — installation

C'est uniquement la **messagerie Wi-Fi / 4G par pseudo @** (pas de SMS,
pas de Gemini), compatible avec Pixel Messages sur Android : mêmes
pseudos, mêmes discussions, messages chiffrés de bout en bout.

## La voie simple : l'appli web installée sur l'écran d'accueil

Sur iPhone, une vraie appli installable demande l'App Store, TestFlight
ou un sideload compliqué (voir plus bas). La voie propre et gratuite,
c'est une **appli web** qui s'installe sur l'écran d'accueil et se
comporte comme une appli : icône, plein écran, Wi-Fi et 4G.

Une fois l'appli hébergée (Muse te donnera le lien, en https) :

1. Ouvre le lien dans **Safari** sur ton iPhone (pas Chrome : sur iPhone,
   seule Safari peut installer sur l'écran d'accueil).
2. Touche le bouton **Partager** (le carré avec une flèche vers le haut,
   en bas de l'écran).
3. Fais défiler et touche **Sur l'écran d'accueil**.
4. Touche **Ajouter** en haut à droite.
5. L'icône **Messages** apparaît sur ton écran d'accueil. Ouvre-la :
   elle se lance en plein écran, comme une vraie appli.
6. Première fois : crée ton pseudo @… et ton code secret, puis rentre
   le pseudo @ de la personne. Si tu as déjà un pseudo créé sur Android,
   touche **J'ai déjà un pseudo** et connecte-toi avec ton code
   (attention : ça remplace la clé de ton pseudo, les messages non lus
   envoyés à l'ancien téléphone deviennent illisibles).

À savoir :

- Il faut une connexion Wi-Fi ou 4G pour envoyer et recevoir.
- Texte, **photos** (bouton 📷, réduites à 1024 px / ~200 Ko),
  **messages vocaux** (bouton 🎤, 60 s max) et **emojis** (bouton ☺),
  chiffrés de bout en bout, compatibles avec Pixel Messages Android
  (protocole MEDIA1 : morceaux chiffrés + manifeste, morceaux
  supprimés du serveur après réception).
- **Stories** (rangée en haut des Discussions) : photo (1080 px /
  720 Ko max) ou vidéo MP4/MOV (720 Ko et 30 s max, aucun
  transcodage — une vidéo d'iPhone normale est presque toujours
  trop lourde, et un MOV peut ne pas se lire sur Android),
  visibles 24 h par tes amis et contacts de discussions dont
  l'appareil est à jour, 5 actives maximum, chiffrées par
  appareil destinataire.
- **Demandes de message** (Amis, ligne avec compteur) : un
  inconnu (ni ami ni contact déjà accepté) ne crée pas de
  discussion. Ses 10 premiers messages maximum attendent là ;
  au-delà, ils sont jetés sans être stockés. **Accepter** ouvre
  la discussion normale avec l'historique, **Ignorer** supprime
  et met en silence 30 jours, **Bloquer** (dans la demande)
  empêche durablement messages, demandes d'ami et stories.
- **Photo de profil** : Paramètres (engrenage) > Mon profil >
  « Choisir/Changer la photo de profil », ou « Supprimer la
  photo de profil ». Visible par les personnes qui connaissent
  ton pseudo (discussions, amis, stories).
- Un vocal envoyé depuis Android peut ne pas se lire sur iPhone
  (format AMR non lu par Safari) ; un vocal enregistré sur iPhone
  part au format du navigateur (MP4/AAC le plus souvent), lisible
  sur Android.
- **Notifications : le maximum réel sans serveur push** (voir la
  section dédiée ci-dessous). En résumé : notification locale dès
  qu'un message arrive appli ouverte ou récemment en arrière-plan,
  recherche toutes les 1,5 secondes, badge compteur si iOS le
  permet — mais **pas de notification instantanée appli fermée**
  sans serveur Web Push VAPID.
- Ton pseudo et ton historique sont gardés dans l'appli sur l'iPhone.
  Si tu effaces les données de Safari, reconnecte-toi avec ton pseudo
  et ton code secret. Les photos reçues sont gardées dans
  l'historique local (quota navigateur ~5 Mo : des dizaines de
  photos peuvent le remplir).
- 12 messages non lus maximum par personne.

## Notifications sur iPhone : ce qui marche, ce qui ne peut pas

### Ce qu'Alex doit faire (une fois)

1. Installer l'appli sur l'écran d'accueil : dans **Safari**,
   **Partager** puis **Sur l'écran d'accueil** (iOS **16.4 ou plus
   récent** requis pour les notifications d'appli web).
2. Ouvrir l'icône **Messages** de l'écran d'accueil — pas l'onglet
   Safari : dans un onglet, iOS ne donne pas accès aux notifications.
3. Toucher la **cloche** en haut à droite (ou **i** >
   **Activer les notifications**), puis **Autoriser** dans la
   demande iOS. Un point rouge sur la cloche signale que ce n'est
   pas encore fait. Le même bouton envoie ensuite une notification
   de test.
4. Si tu as touché **Refuser** : **Réglages iPhone > Notifications
   > Messages > Autoriser les notifications**, puis rouvre l'appli.
   Vérifie aussi que le mode Concentration / Ne pas déranger ne
   masque pas les bannières.

### Ce qui marche ensuite

- **Notification locale immédiate** dès qu'un nouveau message
  Wi-Fi arrive pendant que l'appli est **ouverte** (liste ou autre
  discussion ; pas de notification pour la discussion déjà sous
  tes yeux) ou **récemment passée en arrière-plan**, tant qu'iOS
  laisse le JavaScript tourner : notification via le service
  worker (`showNotification`), sinon via la Notification API, avec
  le pseudo @ de l'expéditeur et un aperçu du message (texte,
  « Photo » ou « Message vocal »). Toucher la notification ouvre
  la discussion.
- **Recherche rapide** : nouveaux messages cherchés toutes les
  **1,5 secondes** appli ouverte, même rythme les 2 premières
  minutes en arrière-plan si iOS laisse tourner l'appli, puis
  toutes les 15 secondes.
- **Badge compteur** sur l'icône de l'écran d'accueil via
  `navigator.setAppBadge`, si iOS le permet pour cette appli ;
  sinon le compteur reste visible dans la liste des discussions.
- Selon tes réglages iOS, la bannière peut ne pas s'afficher
  quand l'appli est déjà au premier plan (la notification va
  alors dans le centre de notifications) : un bandeau dans l'appli
  signale quand même l'arrivée.

### La limite honnête : appli fermée

Appli **fermée** (ou suspendue par iOS depuis un moment), il n'y
a **pas de notification instantanée**, et ce n'est pas un réglage
oublié : iOS exige à la fois une **PWA installée sur l'écran
d'accueil (iOS 16.4+)** et du **Web Push** envoyé par un
**serveur** qui signe ses envois avec des **clés VAPID**. Ici, il
n'y a pas de serveur push gratuit sans compte propre à créer et
à maintenir, la clé privée VAPID ne doit surtout pas être mise
dans le code public hébergé sur GitHub Pages (n'importe qui
pourrait alors envoyer des notifications en ton nom), et le
backend de messagerie actuel ne prévient aucun serveur quand un
message est déposé. Le service worker contient déjà l'écouteur
`push` prêt à afficher une notification le jour où un tel serveur
existerait, mais sans serveur il ne reçoit rien. En attendant,
les messages t'attendent sur le serveur (environ 1 semaine,
12 non lus maximum par personne) et arrivent dès que tu rouvres
l'appli, avec le badge mis à jour.

## Serveur de messagerie

Backend MantleDB sans validation e-mail (l'ancien kvdb n'a jamais
envoyé son mail de confirmation) : crée ton pseudo directement,
rien à valider.

## L'alternative « vraie appli » : AltStore / SideStore (honnête)

Il existe une façon d'installer une vraie appli iOS sans App Store :
le **sideload** avec AltStore ou SideStore. Mais concrètement :

- il faut un **PC ou un Mac** avec AltServer installé, relié à
  l'iPhone, et ton **Apple ID** ;
- l'appli est signée avec ton compte gratuit, donc elle **expire tous
  les 7 jours** et doit être réinstallée/rafraîchie depuis le PC ;
- il faudrait en plus construire une version iOS native (Xcode/Mac ou
  service de compilation) et générer le fichier IPA signé.

C'est faisable plus tard si tu y tiens, mais pour discuter en Wi-Fi/4G
avec les mêmes pseudos, l'appli web sur l'écran d'accueil fait la même
chose sans PC ni expiration.

## Pour Muse / hébergement

Fichiers statiques à héberger tels quels, en **https** (obligatoire
pour le chiffrement WebCrypto, le service worker et l'installation
iPhone) : `index.html`, `style.css`, `app.js`, `crypto.js`,
`manifest.webmanifest`, `sw.js`, `icon-192.png`, `icon-512.png`,
`apple-touch-icon.png`. Le dossier `tests/` n'a pas besoin d'être
hébergé. Aucun compte d'hébergement n'a été créé : l'hébergement
(espace Muse publiable ou autre) est à proposer à Alex.
