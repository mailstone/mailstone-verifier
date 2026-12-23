<p align="center">
  <img src="docs/assets/mailstone-logo.png" alt="MailStone" width="120" />
</p>

# MailStone Verifier

![MailStone Verifier](https://img.shields.io/badge/version-2.5.0-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Go Version](https://img.shields.io/badge/go-1.26+-00ADD8?logo=go)

[English](README.md) · **Français**

**MailStone Verifier** est une application de bureau libre qui vérifie les preuves délivrées par MailStone : les mails certifiés et les Envois Recommandés Électroniques (ERE).

**Déposez le Dossier de preuve et les fichiers qu'il couvre, lisez le verdict.** Le Verifier recalcule tout — empreintes, chemins de Merkle, jetons d'horodatage, signature du destinataire —, contrôle le cachet électronique et vous dit deux choses distinctes : si chaque fichier est exactement celui qui a été horodaté et ancré, et si la preuve a été émise par MailStone. Il vous remet ensuite un Procès-verbal de vérification (PDF) à conserver avec les fichiers.

Quatre outils restent disponibles pour contrôler une seule valeur à la main (le mode avancé) :

1. **Calcul d'empreinte** - Calcule l'empreinte SHA-256 d'un fichier (Preuve de contenu, pièce jointe, JSON d'accusé)
2. **Décodage d'horodatage** - Décode et vérifie les jetons d'horodatage RFC 3161, et contrôle l'empreinte qu'ils couvrent
3. **Vérification Merkle** - Vérifie qu'une empreinte fait partie d'un arbre de Merkle et reconstruit la racine
4. **Vérification ERE** - Contrôle la signature Ed25519 de la décision du destinataire et recalcule l'empreinte de chaque événement d'un envoi

**Version actuelle : 2.5.0** — voir [CHANGELOG.md](CHANGELOG.md). Nouveautés de la 2.5 : la version 2 du [dossier d'ancrage](docs/FORMAT-mailstone-stellar-anchor-2.md), environ le tiers de la taille de la version 1, lue comme la version 1 ; la version 2 des évènements des courriels adressés au destinataire d'un envoi recommandé, recalculée à partir des faits du Dossier ; et les Dossiers de preuve produits par le nouveau moteur de mise en page de MailStone. **La version 2.4.0 et les précédentes signalent comme non établis les Dossiers émis désormais : mettez à jour pour les vérifier.**

---

## Fonctions

- ✅ **Vérifier une preuve à partir de ses fichiers** - Déposez le Dossier de preuve avec la Preuve de contenu, les pièces jointes ou le Récépissé (ou un dossier qui les contient) ; chaque fichier reçoit son propre résultat, et une seule pièce jointe accompagnée de la preuve suffit
- ✅ **Intégrité et origine, séparément** - « Conforme — émis par MailStone », « Conforme — document de test », « Intègre — origine non établie » ou « Non conforme » ; l'origine repose sur des [ancres de confiance](docs/trust-anchors.md) compilées dans l'outil, jamais sur ce que le document dit de lui-même
- ✅ **Cachet électronique** - Un fichier modifié après avoir été cacheté est rejeté, même pour un seul octet ajouté
- ✅ **Ancrage prouvé sans le réseau** - Un Dossier de preuve porte le [dossier d'ancrage](docs/FORMAT-mailstone-stellar-anchor-2.md) de chaque ancrage : la transaction Stellar, son bloc et les signatures des validateurs ; le résultat ne dépend pas de ce qu'un serveur conserve encore de l'historique
- ✅ **Export de preuves** - Déposez l'archive ZIP téléchargée depuis MailStone pour un dossier ou un compte : chaque ligne est vérifiée à partir de l'archive seule (empreinte, chemin de Merkle, jeton d'horodatage, ancrage), et un fichier déposé avec elle est comparé à son empreinte
- ✅ **Registre Stellar, à la demande** - Une seconde source : la transaction d'ancrage doit porter la racine de Merkle et provenir d'un compte de MailStone ; seuls les identifiants des transactions sont envoyés
- ✅ **Procès-verbal de vérification** - Un PDF (et un JSON) qui indique le verdict, l'empreinte de chaque fichier, chaque contrôle et l'empreinte de l'exécutable utilisé
- ✅ **Ligne de commande** - `msnv`, le même moteur pour les scripts et les audits
- ✅ **Calcul d'empreinte SHA-256** - Calcul rapide et sûr de l'empreinte de n'importe quel fichier
- ✅ **Vérification d'horodatage RFC 3161** - Signature contrôlée avec le certificat de l'autorité d'horodatage embarqué dans le jeton ; autorité, date, numéro de série, algorithme d'empreinte, identité du signataire ; contrôle facultatif que le jeton couvre une empreinte donnée (une racine de Merkle, un fichier)
- ✅ **Vérification d'arbre de Merkle** - Reconstruit la racine de Merkle et vérifie l'inclusion d'une feuille (blocs ERE à une seule feuille et blocs V2 à plusieurs feuilles)
- ✅ **Signature de la décision ERE** - Vérification Ed25519 de la décision du destinataire (accepter ou refuser)
- ✅ **Empreintes d'événement ERE** - Recalcule la feuille ancrée de chaque événement d'un envoi à partir des faits imprimés dans la preuve
- ✅ **Exécutables autonomes** - Aucune installation requise, fonctionne sous macOS, Linux et Windows
- ✅ **Interface graphique simple** - Interface web portée par Wails, en **anglais et en français** (bascule dans la barre de titre ; suit la langue du système par défaut)
- ✅ **Rapport de session** - Chaque vérification est consignée ; la session entière s'exporte en rapport texte ou en JSON depuis la barre de titre
- ✅ **Logiciel libre** - Sous licence MIT, transparent et auditable

---

## Captures d'écran

### Vérifier une preuve

![Vérifier une preuve — une preuve de test, sa Preuve de contenu et une pièce jointe](docs/assets/screenshot-verify.png)

Le Dossier de preuve est la référence ; chaque autre fichier y est recherché par son empreinte.

### Calcul d'empreinte
Choisissez un fichier (Preuve de contenu, pièce jointe, JSON d'accusé) ; son empreinte SHA-256 est calculée sur votre poste et se copie en un clic.

![Onglet Calcul d'empreinte](docs/assets/screenshot-hash.png)

### Décodage d'horodatage
Un jeton RFC 3161 réel : autorité, date, numéro de série, signature contrôlée avec le certificat embarqué, signataire et validité — et si le jeton couvre l'empreinte que vous lui avez indiquée (une racine de Merkle ou l'empreinte d'un fichier).

![Onglet Décodage d'horodatage](docs/assets/screenshot-timestamp.png)

### Vérification Merkle
Le bloc de preuve d'un événement, collé tel qu'il est imprimé : la racine est reconstruite à partir de la feuille et des empreintes voisines, puis comparée à la racine ancrée.

![Onglet Vérification Merkle](docs/assets/screenshot-merkle.png)

### Vérification ERE — décision du destinataire
La clé publique **K**, la signature **S** et le message signé **P**, tels qu'ils sont repérés dans le Dossier de preuve ; l'outil répond vrai ou faux.

![Signature de la décision ERE](docs/assets/screenshot-ere-signature.png)

### Vérification ERE — empreinte d'un événement
Les faits numérotés d'un événement (ici le Récépissé) dans l'ordre où le Dossier de preuve les imprime, puis le bloc de preuve **M** :

![Faits d'un événement ERE](docs/assets/screenshot-ere-evidence-inputs.png)

La feuille reconstruite à partir des faits est bien celle qui est ancrée, et elle mène à la racine de Merkle de la carte :

![Verdict d'un événement ERE](docs/assets/screenshot-ere-evidence-verdict.png)

### Rapport de session
Chaque vérification est consignée ; **Exporter**, dans la barre de titre, enregistre la session entière en rapport texte ou en JSON.

![Export du rapport de session](docs/assets/screenshot-report.png)

### Interface en français
La langue suit celle du système et peut être changée à tout moment ; chaque libellé, chaque aide et chaque verdict est traduit.

![Interface en français](docs/assets/screenshot-french.png)

---

## Installation

### Télécharger les exécutables prêts à l'emploi

Téléchargez la dernière version pour votre système depuis la page [Releases](https://github.com/mailstone/mailstone-verifier/releases) :

- **macOS** : `mailstone-verifier-darwin-arm64.zip` (Apple Silicon) ou `mailstone-verifier-darwin-amd64.zip` (Intel) — décompressez l'archive et ouvrez le `.app`
- **Linux** : `mailstone-verifier-linux-amd64` (nécessite `libwebkit2gtk-4.1`, présent sur Ubuntu 22.04 et les versions suivantes)
- **Windows** : `mailstone-verifier-windows-amd64.exe`

Le fichier `SHA256SUMS.txt`, publié à côté des exécutables, permet de contrôler ce que vous avez téléchargé. Faites ce contrôle : les ancres de confiance vous protègent contre une preuve falsifiée, pas contre un Verifier falsifié. Le Procès-verbal de vérification imprime l'empreinte de l'exécutable qui l'a produit, à comparer avec cette même liste.

L'outil en ligne de commande est publié pour les mêmes systèmes sous le nom `msnv-<os>-<arch>`.

Sous Linux, lancez une fois `build/linux/install.sh` (après `wails build`, ou depuis une archive de version) : il installe l'exécutable dans `~/.local/bin`, l'entrée `.desktop` et les fichiers du thème d'icônes. GNOME prend l'icône du dock et du sélecteur d'applications dans cette entrée, et non dans la fenêtre — sans elle, l'application s'affiche avec une icône sombre par défaut. `install.sh --remove` annule l'installation.

Rendez l'exécutable Linux exécutable :
```bash
chmod +x mailstone-verifier-linux-amd64
./mailstone-verifier-linux-amd64
```

### Compiler depuis les sources

#### Préparation automatique (recommandée)

Lancez le script de préparation pour installer automatiquement toutes les dépendances :

```bash
# Cloner le dépôt
git clone https://github.com/mailstone/mailstone-verifier.git
cd mailstone-verifier

# Lancer le script de préparation (installe Wails et les dépendances)
./setup.sh

# Lancer en mode développement
make dev
```

#### Préparation manuelle

**Prérequis :**
- Go 1.26 ou supérieur
- Wails v2 (`go install github.com/wailsapp/wails/v2/cmd/wails@latest`)
- Les dépendances propres à votre système (voir [BUILD.md](BUILD.md))

**Étapes :**
```bash
# Cloner le dépôt
git clone https://github.com/mailstone/mailstone-verifier.git
cd mailstone-verifier

# Installer les dépendances
go mod download

# Ajouter GOPATH/bin au PATH
export PATH=$PATH:$(go env GOPATH)/bin

# Lancer en mode développement
wails dev

# Compiler pour votre système
wails build

# Windows se compile depuis Linux ; macOS non (compilez sur un Mac, ou étiquetez une version — voir ci-dessous)
wails build -platform windows/amd64 -o mailstone-verifier-windows-amd64.exe
```

Les exécutables se trouvent dans le répertoire `build/bin/`. Pousser une étiquette `v*` déclenche `.github/workflows/release.yml`, qui compile les versions Linux, Windows et les deux versions macOS, chacune sur sa propre machine d'exécution, puis les joint à une version GitHub avec `SHA256SUMS.txt`.

---

## Utilisation

### Vérifier une preuve

1. Ouvrez le Verifier : le premier écran est **Vérifier une preuve**.
2. Déposez le Dossier de preuve avec, au choix, les fichiers qu'il couvre : la Preuve de contenu, les pièces jointes, le Récépissé. Un dossier convient aussi, et vous pouvez ajouter des fichiers ensuite.
3. Lisez le verdict.

| Verdict | Signification |
|---|---|
| **Conforme — émis par MailStone** | Chaque fichier déposé est celui qui a été horodaté et ancré, et la preuve est attribuée à MailStone (production) |
| **Conforme — document de test, sans valeur probante** | Même résultat, sur un environnement de test de MailStone (réseau de test Stellar) |
| **Intègre — origine non établie** | Les fichiers correspondent à la preuve, mais cette version ne peut pas attribuer la preuve à MailStone : pas de cachet ou le cachet d'un tiers, un compte d'ancrage ou une autorité d'horodatage qu'elle ne connaît pas. Ce n'est pas synonyme de « falsifié » : voir les [ancres de confiance](docs/trust-anchors.md) |
| **Non conforme** | Un fichier diffère de l'original, la preuve a été modifiée après avoir été cachetée, ou un recalcul a échoué. Le contrôle en échec est nommé |
| **Rien de vérifiable pour l'instant** | Le dossier a été téléchargé avant tout ancrage : téléchargez-le de nouveau plus tard |

Chaque fichier est listé avec son résultat, son empreinte et, pour les documents que MailStone cachette, l'état du cachet. Les documents couverts par la preuve que vous n'avez pas déposés sont listés eux aussi.

4. Cochez **Consulter aussi l'ancrage dans le registre Stellar (utilise Internet)** pour que chaque transaction d'ancrage soit lue dans le registre : son mémo doit être la racine de Merkle, et son émetteur un compte de MailStone. C'est le seul accès au réseau de l'outil ; il est désactivé par défaut et n'envoie que les identifiants des transactions. Une transaction que le serveur public ne sert plus (il conserve un an d'historique) est signalée « non vérifiable sur cette source », et non comme un échec.
5. Cliquez sur **Procès-verbal de vérification (PDF)** pour conserver avec les fichiers un PDF de la vérification : verdict, empreintes, chaque contrôle, horodatages et ancrages, ancres de confiance et empreinte de l'exécutable.

6. Pour un expert : **Relevé détaillé, étape par étape (texte)** enregistre un fichier texte qui liste chaque opération dans l'ordre — chaque empreinte, chaque niveau de chaque chemin de Merkle, les octets exacts hachés pour chaque événement, chaque jeton d'horodatage en entier, le cachet, la réponse du registre — avec les valeurs complètes et les commandes qui refont l'étape avec `sha256sum`, `xxd`, `openssl` et `curl`, sans le Verifier. Les mêmes étapes figurent à l'écran (« Étape par étape, avec toutes les valeurs ») et dans l'export JSON.

Deux formats de Dossier de preuve sont lus, et les mêmes contrôles s'appliquent aux deux :

- **`mailstone-preuve/1`** ([spécification](docs/FORMAT-mailstone-preuve-1.md)) : le dossier porte ses données de vérification sous la forme d'un bloc, joint au PDF dans le fichier `mailstone-preuve.txt` et imprimé dans son annexe « Données de vérification ». Le Verifier lit les deux exemplaires et les compare ; un dossier qui a perdu son fichier joint (imprimé, réenregistré) est lu depuis son annexe.
- **Les dossiers émis jusqu'à présent** ne portent pas ce bloc : le Verifier relit leurs valeurs dans le texte imprimé, quelle que soit la langue du document. Une valeur mal lue sur la page fait échouer un contrôle ; elle ne peut pas en faire réussir un.

#### En ligne de commande

```bash
msnv proof.pdf email.pdf attachment.docx          # code de retour 0 conforme, 1 sinon, 2 erreur de saisie
msnv --stellar --lang fr --pv record.pdf folder/   # registre, français, procès-verbal de vérification
msnv --detail steps.txt proof.pdf email.pdf        # chaque étape, avec les valeurs et les commandes pour la refaire
msnv --json proof.pdf email.pdf                    # rapport lisible par une machine (mêmes étapes, structurées)
msnv --horizon public=https://horizon.example.org --stellar proof.pdf   # un autre serveur Horizon
msnv --anchors                                     # les ancres de confiance de cette version
```

Dans le code de retour, « conforme » porte sur l'intégrité ; l'origine et l'environnement figurent dans le rapport.

### 1. Calcul d'empreinte

**But :** calculer l'empreinte SHA-256 d'un fichier pour en vérifier l'intégrité.

**Étapes :**
1. Ouvrez l'onglet **Calcul d'empreinte**
2. Cliquez pour choisir un fichier, ou glissez-le dans la zone (Preuve de contenu, pièce jointe, JSON d'accusé)
3. Cliquez sur **Calculer l'empreinte SHA-256**
4. Copiez l'empreinte dans le presse-papiers avec le bouton **Copier**

**Cas d'usage :** comparez cette empreinte à celle qui figure dans votre Dossier de preuve MailStone pour vérifier que le fichier n'a pas été altéré.

---

### 2. Décodage d'horodatage

**But :** décoder les jetons d'horodatage RFC 3161 pour en lire le détail.

**Étapes :**
1. Ouvrez l'onglet **Décodage d'horodatage**
2. Copiez, dans votre Dossier de preuve, le jeton d'horodatage encodé en base64 (il commence par `MII...`)
3. Collez-le dans la zone de texte
4. Cliquez sur **Décoder l'horodatage**

**Résultat :**
- **Autorité :** l'autorité d'horodatage (par exemple une autorité qualifiée, MailStone TimeStamp, FreeTSA)
- **Date et heure :** l'instant exact de l'horodatage, en UTC
- **Numéro de série :** l'identifiant unique de cet horodatage
- **Algorithme :** l'algorithme d'empreinte utilisé (par exemple SHA-256, SHA-512)
- **Statut :** GRANTED ou FAILED

---

### 3. Vérification Merkle

**But :** vérifier qu'un fichier fait partie de l'arbre de Merkle et reconstruire la racine.

**Étapes :**
1. Ouvrez l'onglet **Vérification Merkle**
2. Collez le JSON Merkle de votre Dossier de preuve dans la première zone de texte
3. Collez l'empreinte à vérifier dans le second champ (vous pouvez reprendre l'empreinte obtenue dans l'onglet 1)
4. Cliquez sur **Vérifier la preuve Merkle**

**Résultat :**
- ✅ **Succès :** la racine calculée correspond à la racine attendue (le fichier est authentique)
- ❌ **Échec :** les racines ne correspondent pas (le fichier a pu être altéré)
- **Position :** l'indice de la feuille dans l'arbre (par exemple « Feuille n°2 sur 3 »)
- **Type :** le type d'entité (EMAIL, ATTACHMENT, ACK, ERE, ERE_ATTACHMENT, ERE_PRESENTATION)

Le champ de l'empreinte peut rester vide : c'est alors la feuille propre du bloc qui est vérifiée, ce qui est l'usage prévu pour les blocs à une seule feuille d'une preuve ERE.
- **Chemin de Merkle :** la reconstruction pas à pas (cliquez pour la déplier)

---

### 4. Vérification ERE

**But :** vérifier le Dossier de preuve d'un ERE au-delà de ses blocs Merkle.

**Signature de la décision du destinataire**

Le destinataire a accepté ou refusé l'envoi en signant un texte de quatre lignes avec une clé privée Ed25519 qui n'a jamais quitté son appareil. La preuve imprime la clé publique, la signature et le texte exact.

1. Ouvrez l'onglet **Vérification ERE**
2. Collez la clé publique et la signature de la section « Décision du destinataire »
3. Collez le bloc de quatre lignes exactement tel qu'il est imprimé (ou renseignez `ere_id`, `decision`, `decided_at`)
4. Cliquez sur **Vérifier la signature**

Ed25519 est un algorithme de signature, pas une fonction d'empreinte : l'outil fournit à l'algorithme le message, la clé publique et la signature, et rend **vrai ou faux**. Vrai signifie que le détenteur de cette clé a signé exactement cette décision, pour exactement cet envoi, à exactement cette date ; un seul octet différent donne faux. La valeur `decided_at` signée est au format RFC 3339 en UTC (`2026-10-05T09:36:36Z`), et chaque ligne, la dernière comprise, se termine par un saut de ligne — l'outil rétablit le dernier saut de ligne d'un bloc collé sans lui.

**Empreinte d'un événement**

Chaque événement d'un envoi est ancré sous la forme de sa propre feuille de Merkle. La feuille est l'empreinte SHA-256 d'un court texte canonique qui engage les faits de l'événement :

| Événement | Texte haché (lignes jointes par `\n`) |
|---|---|
| Dépôt (récépissé) | `ere-deposit:v1`, ere_id, adresse de l'expéditeur, adresse du destinataire, objet, empreinte du contenu (hex) |
| Preuve de contenu | l'empreinte SHA-256 de la Preuve de contenu elle-même (utilisez l'onglet Calcul d'empreinte) |
| Émission vers le service d'envoi | `ere-emission:v1`, ere_id, identifiant de message du service d'envoi, instant de remise au service d'envoi (RFC 3339, fractions de seconde comprises) |
| Première présentation | `ere-delivery:v1`, ere_id, date de remise (RFC 3339), identifiant de message du service d'envoi |
| Présentation suivante (relance) | `ere-presentation:v1`, ere_id, numéro de la présentation, date de remise, identifiant de message du service d'envoi |
| Décision | les octets bruts de la signature, puis `\nreceived_at=` + date de réception par la plateforme (RFC 3339) |
| Annulation par l'expéditeur | `ere/abort/v1\nere_id=…\nsender_user=…\naborted_at=…\n` |
| Expiration | ere_id + `|expired|` + date d'expiration (RFC 3339) |

1. Choisissez l'événement et saisissez les faits imprimés dans la preuve (les valeurs sont conservées quand vous changez d'événement). Pour l'événement de contenu, calculez l'empreinte du fichier de la Preuve de contenu directement depuis la carte.
2. Collez, si vous le souhaitez, le bloc de preuve de l'événement (la « Preuve Merkle (JSON) » de la carte « Preuve d'étape » correspondante) et cliquez sur **Calculer la feuille** : l'outil reconstruit la feuille, contrôle que c'est bien la feuille du bloc (`leaf_hash`) et reconstruit la racine ancrée. Sans le bloc, **Utiliser dans l'onglet Merkle** y reporte l'empreinte.
3. Dans l'onglet **Décodage d'horodatage**, collez le jeton d'horodatage de l'événement, avec le `root_hash` du bloc comme empreinte à couvrir : la date du jeton est alors celle qui fait foi pour cet événement

Les dates sont hachées en UTC ; une date collée avec un fuseau horaire est convertie.

---

### 5. Repères communs avec le Dossier de preuve

Depuis les Dossiers de preuve d'octobre 2026, chaque valeur demandée par l'outil porte le même repère dans le document et devant le champ de l'outil :

| Repère | Dans le Dossier de preuve | Dans l'outil |
|---|---|---|
| ❶ ❷ ❸ … (bleu) | tableau « Éléments engagés dans l'empreinte » de chaque carte « Preuve d'étape », surligné | les champs du même événement, dans le même ordre |
| **M** (orange) | « Preuve Merkle (JSON) » de la carte | le champ du bloc de preuve (onglet ERE) ou l'onglet Merkle |
| **T** / **R** | le jeton d'horodatage de la carte / sa racine de Merkle | Décodage d'horodatage : jeton / empreinte à couvrir |
| **K** **S** **P** | section « Décision du destinataire » : clé, signature, message signé | la carte de signature de la décision |

Chaque carte indique aussi l'événement à choisir dans l'outil. Une valeur de forme incorrecte (un UUID de 35 caractères, une empreinte de 63) est refusée avant tout calcul, avec le motif : c'est une copie qui a perdu un caractère.

---

### 6. Rapport de session

Chaque vérification est ajoutée à un journal et signalée par « Ajouté au rapport (n°n) » dans son cadre de résultat. **Exporter**, dans la barre de titre, enregistre la session entière :

- **Rapport texte (.txt)** — dans la langue de l'interface, une entrée numérotée par vérification, avec les valeurs contrôlées et les verdicts ;
- **Données (.json)** — clés stables en anglais, valeurs exactes, jetons et blocs complets, pour une machine ou un second vérificateur.

L'en-tête indique la version de l'outil, le système, la date de l'export, et précise que le rapport est produit par la copie de l'outil que détient le lecteur — il documente ce qui a été contrôlé, quand et avec quelles valeurs ; ce n'est pas un document émis par MailStone. **Vider** oublie la session après confirmation.

---

### 7. Langue

L'interface est disponible en anglais et en français. Elle suit la langue du système au premier lancement ; la bascule FR / EN de la barre de titre la change à tout moment, et le choix est mémorisé.

---

## Format du JSON Merkle

Le JSON Merkle doit respecter ce format (celui des Dossiers de preuve MailStone) :

```json
{
  "blockchain": {
    "ledger": "1435173",
    "network": "testnet",
    "provider": "Stellar",
    "tx_hash": "46e9a41208459bffeb9d68288be4f151326c5cc1a665519b15549d88f383512d"
  },
  "leaf_count": 3,
  "leaves": [
    {
      "entity_id": "caecb78e-30a6-46db-bde7-2460f81f7d84",
      "entity_type": "email",
      "leaf_hash": "95936cb47dc3de3b84ff43bf40476f779555db241f616c0c95f9224a59a4be44",
      "leaf_index": 0,
      "merkle_path": [
        {
          "level": 0,
          "position": "LEFT",
          "sibling_hash": "fbaf52109b712e295d2a398f025ccacec47cf2e732409f268a6cf429bb4bd996"
        }
      ]
    }
  ],
  "root_hash": "d94edba57b23719c0be436e51d4f408b6e19635856197874900ebd76992c7942"
}
```

---

## Développement

### Structure du projet

```
mailstone-verifier/
├── main.go                 # Wails entry point
├── app.go                  # Backend API (VerifyFiles, SaveRecord, CalculateHash, DecodeTimestamp, VerifyMerkle, …)
├── cmd/msnv/   # Command line on the same engine
├── internal/
│   ├── verify/             # The engine: checks, verdict, origin, report (English / French)
│   ├── legacy/             # Reader of the proof dossiers issued so far
│   ├── pdftext/            # Text of a PDF through its fonts' ToUnicode tables
│   ├── seal/               # Electronic seal (PAdES) of a PDF
│   ├── trust/              # Trust anchors compiled into the tool
│   ├── stellar/            # Anchoring transactions, read from Horizon on request
│   ├── pv/                 # Verification record (PDF)
│   ├── hasher/             # SHA-256 hash calculation
│   ├── timestamp/          # RFC 3161 timestamp decoder + signature check
│   ├── merkle/             # Merkle tree verification
│   ├── signature/          # Ed25519 recipient-decision verification (ERE)
│   └── evidence/           # ERE event evidence-hash recomputation
├── frontend/
│   ├── index.html          # UI: "Verify a proof" and the four advanced tabs
│   ├── verify.js           # "Verify a proof" screen
│   ├── style.css           # Light MailStone theme
│   ├── i18n.js             # English / French dictionary and language switch
│   ├── report.js           # Session journal and report export (text / JSON)
│   └── app.js              # Frontend logic
├── .github/workflows/release.yml  # Tag-driven release: 4 binaries + checksums
├── build/
│   ├── make_icons.py       # Generates the icons below from the MailStone mark
│   ├── appicon.png         # macOS source icon (wails build turns it into the .icns)
│   ├── windows/icon.ico    # Windows executable icon
│   └── linux/              # Window icon, .desktop entry, hicolor icons, install.sh
├── go.mod
├── scripts/mentions-tiers.sh  # Generates THIRD-PARTY-NOTICES.md
├── wails.json
├── README.md
├── THIRD-PARTY-NOTICES.md
└── LICENSE
```

### Technologies

- **Moteur :** Go 1.26+
  - [Wails v2](https://wails.io/) - cadre d'application de bureau
  - Bibliothèque standard de Go `crypto/sha256` - calcul des empreintes SHA-256
  - [digitorus/timestamp](https://github.com/digitorus/timestamp) - lecture des jetons RFC 3161
  - [digitorus/pdf](https://github.com/digitorus/pdf) - lecture des Dossiers de preuve
  - [smallstep/pkcs7](https://github.com/smallstep/pkcs7) - signatures CMS (cachet, jetons d'horodatage)
  - [go-pdf/fpdf](https://github.com/go-pdf/fpdf) - écriture du Procès-verbal de vérification
- **Interface :** HTML/CSS/JavaScript (sans bibliothèque tierce)

### Lancer les tests

```bash
# Lancer tous les tests
go test ./...

# Lancer avec la mesure de couverture
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out
```

---

## Contribuer

Les contributions sont les bienvenues. Merci de suivre ces étapes :

1. Créez votre copie du dépôt (fork)
2. Créez une branche de fonctionnalité (`git checkout -b feature/amazing-feature`)
3. Validez vos modifications (`git commit -m 'Add amazing feature'`)
4. Poussez la branche (`git push origin feature/amazing-feature`)
5. Ouvrez une demande de fusion (Pull Request)

---

## Licence

Ce projet est distribué sous licence MIT - voir le fichier [LICENSE](LICENSE) pour le détail.

Les composants libres compilés dans l'application sont listés, avec le texte de leur licence, dans
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) (également affiché dans « À propos » et joint à chaque version). Après un
changement de dépendance, régénérez ce fichier avec `scripts/mentions-tiers.sh` ; `scripts/mentions-tiers.sh --verifier` contrôle qu'il est à jour.

---

## À propos de MailStone

MailStone est une plateforme de certification des courriels fondée sur une blockchain, qui fournit la preuve cryptographique de l'authenticité et de la date d'un courriel. Pour en savoir plus : [mailstone.io](https://mailstone.io).

---


## Remerciements

- [Wails](https://wails.io/) - cadre Go pour applications de bureau
- [digitorus/timestamp](https://github.com/digitorus/timestamp) - mise en œuvre de la RFC 3161
- [smallstep/pkcs7](https://github.com/smallstep/pkcs7) - lecture de PKCS#7 / CMS

---

**Réalisé avec ❤️ par l'équipe MailStone**
