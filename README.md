<p align="center">
  <img src="docs/assets/mailstone-logo.png" alt="MailStone" width="120" />
</p>

# MailStone Verifier

![MailStone Verifier](https://img.shields.io/badge/version-2.5.0-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Go Version](https://img.shields.io/badge/go-1.26+-00ADD8?logo=go)

**English** · [Français](README.fr.md)

**MailStone Verifier** is an open-source desktop application for verifying the proofs MailStone issues: certified emails (*mail certifié*) and registered electronic deliveries (*Envoi Recommandé Électronique*, ERE).

**Drop the proof dossier and the files it covers, read the verdict.** The Verifier recomputes everything — fingerprints, Merkle paths, timestamp tokens, the recipient's signature — checks the electronic seal, and tells you two things separately: whether each file is exactly the one that was timestamped and anchored, and whether the proof was issued by MailStone. It then hands you a verification record (PDF) to keep with the files.

Four tools remain for checking a single value by hand (the advanced mode):

1. **Hash Calculator** - Calculate SHA-256 hashes of files (content proofs, attachments, ACK JSON)
2. **TimeStamp Decoder** - Decode and verify RFC 3161 TSA timestamp tokens, and check which hash they cover
3. **Merkle Verifier** - Verify that a hash is included in a Merkle tree and reconstruct the root
4. **ERE Verifier** - Check the recipient's Ed25519 decision signature and recompute the evidence hash of every event of a delivery

**Current version: 2.5.0** — see [CHANGELOG.md](CHANGELOG.md). New in 2.5: version 2 of the [anchor evidence](docs/FORMAT-mailstone-stellar-anchor-2.md), about a third of the size of version 1, read alongside version 1; version 2 of the events of the mails sent to the recipient of a registered delivery, recomputed from the facts of the dossier; and the proof dossiers produced by MailStone's new layout engine. **Version 2.4.0 and earlier report the dossiers issued from now on as not holding: update to verify them.**

---

## Features

- ✅ **Verify a proof from its files** - Drop the proof dossier with the content proof, the attachments or the deposit receipt (or a folder holding them); each file gets its own result, and one attachment with the proof is enough
- ✅ **Integrity and origin, separately** - "Conforming — issued by MailStone", "Conforming — test document", "Intact — origin not established" or "Not conforming"; the origin rests on [trust anchors](docs/trust-anchors.md) compiled into the tool, never on what the document says of itself
- ✅ **Electronic seal** - A file changed after it was sealed is rejected, down to one byte appended
- ✅ **Anchoring proven without the network** - A proof dossier carries the [anchor evidence](docs/FORMAT-mailstone-stellar-anchor-2.md) of each anchoring: the Stellar transaction, its ledger and the validators' signatures; the result does not depend on what a server still keeps of the history
- ✅ **Export of proofs** - Drop the ZIP archive downloaded from MailStone for a folder or an account: each row is verified from the archive alone (fingerprint, Merkle path, timestamp token, anchoring), and a file handed over with it is compared with its fingerprint
- ✅ **Stellar ledger, on request** - A second source: the anchoring transaction must carry the Merkle root and come from a MailStone account; only transaction hashes are sent
- ✅ **Verification record** - A PDF (and JSON) stating the verdict, the fingerprint of every file, each check, and the fingerprint of the executable that ran
- ✅ **Command line** - `msnv`, the same engine for scripts and audits
- ✅ **SHA-256 Hash Calculation** - Fast and secure hashing of any file
- ✅ **RFC 3161 Timestamp Verification** - Signature checked against the embedded TSA certificate; provider, date, serial number, hash algorithm, signer identity; optional check that the token covers a given hash (a Merkle root, a file)
- ✅ **Merkle Tree Verification** - Reconstruct Merkle root and verify leaf inclusion (single-leaf ERE blocks and multi-leaf V2 blocks)
- ✅ **ERE Decision Signature** - Ed25519 verification of the recipient's accept / refuse decision
- ✅ **ERE Evidence Hashes** - Recompute the anchored leaf of each delivery event from the facts printed in the proof
- ✅ **Standalone Binaries** - No installation required, runs on macOS, Linux, and Windows
- ✅ **User-Friendly GUI** - Web-based interface powered by Wails, in **English and French** (switch in the title bar; follows the system language by default)
- ✅ **Session report** - Every verification is journaled; export the whole session as a text report or as JSON from the title bar
- ✅ **Open Source** - MIT licensed, transparent and auditable

---

## Screenshots

### Verify a proof

![Verify a proof — a test proof, its content proof and an attachment](docs/assets/screenshot-verify.png)

The proof dossier is the reference; every other file is looked up in it by its fingerprint.

### Hash Calculation
Pick a file (content proof, attachment, ACK JSON); its SHA-256 is computed locally and copied in one click.

![Hash Calculation tab](docs/assets/screenshot-hash.png)

### TimeStamp Decoder
A real RFC 3161 token: provider, date, serial number, signature checked against the embedded certificate, signer and validity — and whether the token covers the hash you gave it (a Merkle root or a file hash).

![TimeStamp Decoder tab](docs/assets/screenshot-timestamp.png)

### Merkle Verification
The proof block of an event, pasted as printed: the root is rebuilt from the leaf and its siblings and compared with the anchored one.

![Merkle Verification tab](docs/assets/screenshot-merkle.png)

### ERE Verification — recipient decision
Public key **K**, signature **S** and the signed message **P**, as marked in the proof dossier; the tool answers true or false.

![ERE decision signature](docs/assets/screenshot-ere-signature.png)

### ERE Verification — event evidence
The numbered facts of an event (here the deposit receipt) in the order the proof dossier prints them, then the proof block **M**:

![ERE evidence inputs](docs/assets/screenshot-ere-evidence-inputs.png)

The leaf rebuilt from the facts is the anchored one, and it leads to the Merkle root of the card:

![ERE evidence verdict](docs/assets/screenshot-ere-evidence-verdict.png)

### Session report
Every verification is journaled; **Export** in the title bar saves the whole session as a text report or as JSON.

![Session report export](docs/assets/screenshot-report.png)

### French interface
The language follows the system and can be switched at any time; every label, hint and verdict is translated.

![French interface](docs/assets/screenshot-french.png)

---

## Installation

### Download Pre-built Binaries

Download the latest release for your platform from the [Releases](https://github.com/mailstone/mailstone-verifier/releases) page:

- **macOS**: `mailstone-verifier-darwin-arm64.zip` (Apple Silicon) or `mailstone-verifier-darwin-amd64.zip` (Intel) — unzip and open the `.app`
- **Linux**: `mailstone-verifier-linux-amd64` (needs `libwebkit2gtk-4.1`, present on Ubuntu 22.04 and later)
- **Windows**: `mailstone-verifier-windows-amd64.exe`

`SHA256SUMS.txt` next to the binaries lets you check what you downloaded. Do check: the trust anchors protect you against a forged proof, not against a forged Verifier. The verification record prints the fingerprint of the executable that produced it, to compare with the same list.

The command-line tool is published for the same platforms as `msnv-<os>-<arch>`.

On Linux, run `build/linux/install.sh` once (after `wails build`, or from a release archive): it installs the binary in `~/.local/bin`, the `.desktop` entry and the icon theme files. GNOME takes the dock and switcher icon from that entry, not from the window — without it the app shows a dark placeholder. `install.sh --remove` undoes it.

Make the Linux binary executable:
```bash
chmod +x mailstone-verifier-linux-amd64
./mailstone-verifier-linux-amd64
```

### Build from Source

#### Automatic Setup (Recommended)

Run the setup script to install all dependencies automatically:

```bash
# Clone the repository
git clone https://github.com/mailstone/mailstone-verifier.git
cd mailstone-verifier

# Run setup script (installs Wails + dependencies)
./setup.sh

# Run in development mode
make dev
```

#### Manual Setup

**Prerequisites:**
- Go 1.26 or higher
- Wails v2 (`go install github.com/wailsapp/wails/v2/cmd/wails@latest`)
- Platform dependencies (see [BUILD.md](BUILD.md))

**Steps:**
```bash
# Clone the repository
git clone https://github.com/mailstone/mailstone-verifier.git
cd mailstone-verifier

# Install dependencies
go mod download

# Add GOPATH/bin to PATH
export PATH=$PATH:$(go env GOPATH)/bin

# Run in development mode
wails dev

# Build for your platform
wails build

# Windows cross-compiles from Linux; macOS does not (build it on a Mac, or tag a release — see below)
wails build -platform windows/amd64 -o mailstone-verifier-windows-amd64.exe
```

Binaries will be in the `build/bin/` directory. Pushing a `v*` tag runs `.github/workflows/release.yml`, which builds Linux, Windows and both macOS targets on their own runners and attaches them to a GitHub release with `SHA256SUMS.txt`.

---

## Usage

### Verify a proof

1. Open the Verifier: the first screen is **Verify a proof**.
2. Drop the proof dossier together with any of the files it covers: the content proof, the attachments, the deposit receipt. A folder works too, and you can add files afterwards.
3. Read the verdict.

| Verdict | Meaning |
|---|---|
| **Conforming — issued by MailStone** | Every file handed over is the one that was timestamped and anchored, and the proof is attributed to MailStone (production) |
| **Conforming — test document, without probative value** | Same, on a MailStone test environment (Stellar test network) |
| **Intact — origin not established** | The files match the proof, but this version cannot attribute the proof to MailStone: no seal or somebody else's seal, an anchoring account or a timestamping authority it does not know. Not the same as "forged": see [trust anchors](docs/trust-anchors.md) |
| **Not conforming** | A file differs from the original, the proof was changed after it was sealed, or a recomputation failed. The failing check is named |
| **Nothing to verify yet** | The proof dossier was downloaded before anything was anchored: download it again later |

Each file is listed with its result, its fingerprint and, for the documents MailStone seals, the state of the seal. The documents the proof covers that you did not hand over are listed too.

4. Tick **Also read the anchoring from the Stellar ledger** to have each anchoring transaction read from the ledger: its memo must be the Merkle root, and its sender a MailStone account. This is the only network access of the tool, it is off by default, and it sends transaction hashes only. A transaction the public server no longer serves (it keeps one year of history) is reported "not verifiable on this source", not as a failure.
5. **Download the verification record** to keep a PDF of the run with the files: verdict, fingerprints, every check, timestamps and anchorings, the trust anchors and the fingerprint of the executable.

6. For an expert: **Detailed record, step by step** saves a text file listing every operation in order — each fingerprint, each level of each Merkle path, the exact bytes hashed for each event, each timestamp token in full, the seal, the ledger answer — with complete values and the commands that redo the step with `sha256sum`, `xxd`, `openssl` and `curl`, without the Verifier. The same steps are on screen ("Step by step, with every value") and in the JSON export.

Two formats of proof dossier are read, and the same checks run on both:

- **`mailstone-preuve/1`** ([specification](docs/FORMAT-mailstone-preuve-1.md)): the dossier carries its verification data as a block, attached to the PDF as `mailstone-preuve.txt` and printed in its annex "Données de vérification". The Verifier reads both copies and compares them; a dossier that lost its attachment (printed, re-saved) is read from its annex.
- **The dossiers issued until now** carry no such block: the Verifier reads their values back from the printed text, in whatever language the document is. A value misread from the page makes a check fail; it cannot make one pass.

#### From the command line

```bash
msnv proof.pdf email.pdf attachment.docx          # exit status 0 conforming, 1 otherwise, 2 input error
msnv --stellar --lang fr --pv record.pdf folder/   # ledger, French, verification record
msnv --detail steps.txt proof.pdf email.pdf        # every step, with values and the commands to redo it
msnv --json proof.pdf email.pdf                    # machine-readable report (same steps, structured)
msnv --horizon public=https://horizon.example.org --stellar proof.pdf   # another Horizon server
msnv --anchors                                     # the trust anchors of this version
```

"Conforming" in the exit status is about integrity; the origin and the environment are in the report.

### 1. Hash Calculation

**Purpose:** Calculate the SHA-256 hash of a file to verify its integrity.

**Steps:**
1. Open the **Hash Calculation** tab
2. Click to browse or drag & drop a file (content proof, attachment, ACK JSON)
3. Click **Generate SHA-256 Hash**
4. Copy the hash to clipboard using the copy button

**Use Case:** Compare this hash with the hash listed in your MailStone proof dossier to verify the file hasn't been tampered with.

---

### 2. TimeStamp Decoder

**Purpose:** Decode RFC 3161 TSA timestamp tokens to view timestamp details.

**Steps:**
1. Open the **TimeStamp Decoder** tab
2. Copy the Base64-encoded timestamp token from your proof dossier (starts with `MII...`)
3. Paste it into the textarea
4. Click **Decode TimeStamp**

**Output:**
- **Provider:** TSA authority (e.g., a qualified authority, MailStone TimeStamp, FreeTSA)
- **Date & Time:** Exact timestamp in UTC
- **Serial Number:** Unique identifier for this timestamp
- **Hash Algorithm:** Algorithm used (e.g., SHA-256, SHA-512)
- **Status:** GRANTED or FAILED

---

### 3. Merkle Verification

**Purpose:** Verify that a file is included in the Merkle tree and reconstruct the root.

**Steps:**
1. Open the **Merkle Verification** tab
2. Paste the Merkle JSON from your proof dossier into the first textarea
3. Paste the hash you want to verify into the second input field (you can use the hash from the Hash Calculation tool)
4. Click **Verify Merkle Proof**

**Output:**
- ✅ **Success:** Calculated root matches expected root (file is authentic)
- ❌ **Failure:** Roots don't match (file may be tampered with)
- **Position:** Leaf index in the tree (e.g., Leaf #2 / 3 total leaves)
- **Type:** Entity type (EMAIL, ATTACHMENT, ACK, ERE, ERE_ATTACHMENT, ERE_PRESENTATION)

The hash field may be left empty: the block's own leaf is then verified, which is how the single-leaf blocks of an ERE proof are meant to be used.
- **Merkle Path:** Step-by-step reconstruction (click to expand)

---

### 4. ERE Verification

**Purpose:** Verify a *Dossier de preuve* of a Registered Electronic Delivery beyond its Merkle blocks.

**Recipient decision signature**

The recipient accepted or refused the delivery by signing a four-line text with an Ed25519 private key that never left their device. The proof prints the public key, the signature and the exact text.

1. Open the **ERE Verification** tab
2. Paste the public key and the signature from the "Décision du destinataire" section
3. Paste the four-line block exactly as printed (or fill in `ere_id`, `decision`, `decided_at`)
4. Click **Verify Decision Signature**

Ed25519 is a signature scheme, not a hash: the tool gives the message, the public key and the signature to the algorithm and reports **true or false**. True means the holder of that key signed exactly this decision, for exactly this delivery, at exactly this time; a single different byte gives false. The signed `decided_at` is RFC 3339 UTC (`2026-10-05T09:36:36Z`), and every line, the last included, ends with a line feed — the tool normalises a block pasted without the final one.

**Event evidence hash**

Every event of a delivery is anchored as its own Merkle leaf. The leaf is the SHA-256 of a short canonical text committing to the event's facts:

| Event | Hashed text (lines joined by `\n`) |
|---|---|
| Deposit (receipt) | `ere-deposit:v1`, ere_id, sender email, recipient email, subject, content hash (hex) |
| Content | the SHA-256 of the content proof itself (use the Hash tab) |
| Dispatch | `ere-emission:v1`, ere_id, provider message id, hand-over time (RFC 3339, fractional seconds) |
| First presentation | `ere-delivery:v1`, ere_id, delivery time (RFC 3339), provider message id |
| Later presentation | `ere-presentation:v1`, ere_id, ordinal, delivery time, provider message id |
| Decision | raw signature bytes, then `\nreceived_at=` + platform receipt time (RFC 3339) |
| Cancellation | `ere/abort/v1\nere_id=…\nsender_user=…\naborted_at=…\n` |
| Expiry | ere_id + `|expired|` + expiry time (RFC 3339) |

1. Pick the event and enter the facts printed in the proof (values are kept when you switch events). For the content event, hash the content proof file directly from the card.
2. Optionally paste the event's proof block (the "Preuve Merkle (JSON)" of the matching "Preuve d'étape" card) and click **Compute Leaf Hash**: the tool rebuilds the leaf, checks it is the block's leaf (`leaf_hash`) and reconstructs the anchored root. Without the block, **Use in Merkle tab** carries the hash over.
3. In the **TimeStamp Decoder**, paste the event's TSA token with the block's `root_hash` as the hash to cover: the token's date is then the date that can be relied on for that event

Times are hashed in UTC; a time pasted with a zone is converted.

---

### 5. Markers shared with the proof dossier

Since the proof dossiers of October 2026, every value the tool asks for carries the same marker in the document and in front of the tool's field:

| Marker | In the proof dossier | In the tool |
|---|---|---|
| ❶ ❷ ❸ … (blue) | "Inputs committed in the hash" table of each "Event proof" card, highlighted | the fields of the same event, same order |
| **M** (orange) | "Merkle proof (JSON)" of the card | the proof block field (ERE tab) or the Merkle tab |
| **T** / **R** | the card's timestamp token / its Merkle root | TimeStamp Decoder: token / hash to cover |
| **K** **S** **P** | "Recipient decision" section: key, signature, signed message | the decision signature card |

Each card also says which event to pick in the tool. A value of the wrong shape (a UUID of 35 characters, a hash of 63) is refused before anything is hashed, with the reason: it is a copy that lost a character.

---

### 6. Session report

Every verification is appended to a journal and marked "Added to the report (#n)" in its result box. **Export** in the title bar saves the whole session:

- **Text report (.txt)** — in the interface language, one numbered entry per verification with the values checked and the verdicts;
- **Data (.json)** — stable English keys, exact values, complete tokens and blocks, for a machine or a second verifier.

The header states the tool version, the platform, the export time and that the report is produced by the reader's own copy of the tool — it documents what was checked, when and with which values; it is not a document issued by MailStone. **Clear** forgets the session after confirmation.

---

### 7. Language

The interface is available in English and French. It follows the system language on first start; the FR / EN switch in the title bar changes it at any time and the choice is remembered.

---

## Merkle JSON Format

The Merkle JSON should follow this format (from MailStone proof dossiers):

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

## Development

### Project Structure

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

- **Backend:** Go 1.26+
  - [Wails v2](https://wails.io/) - Desktop app framework
  - Go standard library `crypto/sha256` - SHA-256 hashing
  - [digitorus/timestamp](https://github.com/digitorus/timestamp) - RFC 3161 parsing
  - [digitorus/pdf](https://github.com/digitorus/pdf) - reading the proof dossiers
  - [smallstep/pkcs7](https://github.com/smallstep/pkcs7) - CMS signatures (seal, timestamp tokens)
  - [go-pdf/fpdf](https://github.com/go-pdf/fpdf) - writing the verification record
- **Frontend:** HTML/CSS/JavaScript (vanilla, no frameworks)

### Running Tests

```bash
# Run all tests
go test ./...

# Run with coverage
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out
```

---

## Contributing

Contributions are welcome! Please follow these guidelines:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

The open-source components compiled into the application are listed, with the text of their licences, in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) (also shown in About, and attached to each release). After a change of
dependency, regenerate it with `scripts/mentions-tiers.sh`; `scripts/mentions-tiers.sh --verifier` checks it is up to date.

---

## About MailStone

MailStone is a blockchain-based email certification platform that provides cryptographic proof of email authenticity and timestamp. Learn more at [mailstone.io](https://mailstone.io).

---


## Acknowledgments

- [Wails](https://wails.io/) - Go desktop framework
- [digitorus/timestamp](https://github.com/digitorus/timestamp) - RFC 3161 implementation
- [smallstep/pkcs7](https://github.com/smallstep/pkcs7) - PKCS#7 / CMS parsing

---

**Made with ❤️ by the MailStone team**
