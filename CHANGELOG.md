# Changelog

All notable changes to MailStone Verifier are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.5.0] - 2026-12-23

### Added

- **Version 2 of the anchor evidence.** MailStone now issues its anchor evidence in the format `mailstone-stellar-anchor/2`, about a third of the size of version 1: instead of every transaction of the ledger, it carries the result set of the ledger, which the ledger header commits to as well and which names each transaction applied by its hash, with its result. The Verifier reads both versions, in a proof dossier (which may carry both), in an export of proofs and as a file handed over. The format is described in `docs/FORMAT-mailstone-stellar-anchor-2.md`. **Version 2.4.0 and earlier report a version 2 evidence as not holding: update to verify the dossiers issued from now on.**

- **Registered deliveries: what was submitted and what was answered.** The events of the mails sent to the recipient of a registered delivery (the notice, its presentations) are now sealed in a second version: on top of the identifiers and the instant, the leaf commits to the elements of the submitted message (sending service, addresses, subject, template, language, attachments), to the answer of the sending service and to the answer of the recipient's mail server, both verbatim. The Verifier recomputes these leaves from the facts of the dossier, and still recomputes those of version 1. The texts are described in `docs/FORMAT-mailstone-preuve-1.md`, §4.1. **Version 2.4.0 and earlier report such an event as failing: update to verify the dossiers issued from now on.**

### Changed

- An event sealed in a version more recent than the Verifier is reported as "update MailStone Verifier", not as a failure.
- An anchor evidence in a version of its format more recent than the Verifier is no longer reported as a failure: the result says the Verifier must be updated, as it already does for a validator list that is out of date.

## [2.4.0] - 2026-12-16

### Added

- **The anchoring, proven without the network.** Proof dossiers now carry the *anchor evidence* of each of their anchorings: the Stellar transaction, the ledger that holds it and the messages by which the validators of the network signed that ledger. The Verifier checks it on the reader's machine — transaction hash, content, signature, result, ledger header, inclusion in the ledger, signatures of the validators — so the result no longer depends on what a server still keeps of the history. The format is published (`docs/FORMAT-mailstone-stellar-anchor-1.md`), with three real examples used by the tests (`internal/anchorevidence`).
- **Validator lists as trust anchors.** The signatures are counted against the organisations of the top tier of the network, per epoch, so that an old proof is verified with the list of its time. The lists are published in full in `docs/trust-anchors.md`; their fingerprint is shown in About, printed in every verification record and by `msnv --anchors`. An evidence that needs a newer list is answered "update MailStone Verifier", not "not conforming".
- **Verify an export of proofs.** The ZIP archive a customer downloads from MailStone for a folder or for the whole account is verified by dropping it (or `msnv export.zip`): each certified email, attachment and acknowledgement is checked from the archive alone — the Merkle path leads from the fingerprint to the root, a timestamp token covers the root, the anchor evidence proves the anchoring. A content proof or an attachment handed over with the archive is recognised by its fingerprint. An export made before the Merkle paths or the anchor evidence were included is verified for what it gives, and the report says what is missing. In the verification record, an export with more than twenty anchorings lists them one per line.
- **The rows of an export, listed.** The result, the verification record and the detailed record list what the export holds: each certified email with its subject, date, sender and recipients, identifier and fingerprint, and under it its attachments and its acknowledgement, each with the outcome of its verification. The data export (JSON) carries the same list.
- **The ledger as a second source for an export.** With the Stellar ledger asked for, each anchoring of an export is also read from it, and must lie in the ledger its anchor evidence proves. An export that refers to more than 200 transactions is not looked up: the report says so, each anchoring being proven by its evidence.
- **MailStone's timestamping service.** The unit of MailStone's qualified timestamping service ("MailStone-TimeStamp Unit1.1", French eIDAS trusted list) is a trust anchor: its tokens are reported as qualified. Tokens of the other units whose certificates Certinomis - Timestamp CA issues, such as the unit of the test environments, are recognised instead of "unknown", without being reported as qualified: the origin is no longer "not established" because of them.
- **Evidence handed over as a file.** An anchor evidence file (as found in an export of proofs) dropped with a dossier that carries none proves its anchoring the same way.
- The verification record and the detailed record state, for each anchoring, what the evidence proved: ledger, close time, sending account, organisations whose validators signed.

### Changed

- The origin of an unsealed dossier is established when its anchor evidence shows every anchoring was sent by a MailStone account; consulting the ledger is no longer needed for that.
- Reading the Stellar ledger stays an option, as a second source. When both are available they must agree on the ledger of the transaction.
- A dossier without anchor evidence (those issued before it existed) is verified as before; the report says the anchoring is then the one the document states, unless the ledger is consulted.

## [2.3.0] - 2026-12-05

### Added

- **Verify a proof by dropping its files.** A new first screen: drop the proof dossier and any of the files it covers — the content proof, attachments, the deposit receipt of a registered delivery — and read the verdict. Every check is a recomputation: facts to leaf, leaf to Merkle root, root to timestamp token, signed decision to signature. Each file gets its own result, so one attachment and the proof are enough; the documents of the proof that were not handed over are listed. The four existing tabs remain, as the advanced mode.
- **Origin, separately from integrity.** A proof is attributed to MailStone against trust anchors compiled into the tool, never against what the document says of itself: the chain and organisation identifier of the electronic seal, the anchoring accounts on Stellar, the qualified timestamping authorities. The anchors are public data, shown in About, printed in every verification record and listed in `docs/trust-anchors.md`. Verdicts: "Conforming — issued by MailStone", "Conforming — test document, without probative value", "Intact — origin not established", "Not conforming".
- **Electronic seal** of the proof dossier, the content proof and the receipt (`internal/seal`): a file changed after it was sealed is rejected, down to one byte appended.
- **Stellar ledger, on request** (`internal/stellar`): the memo of each anchoring transaction must be the Merkle root, and its sender an account of MailStone. Off by default; only transaction hashes are sent. A transaction the source does not know (older than the history it keeps, or a reset test network) is reported "not verifiable on this source", not as a failure. Horizon servers are configurable from the command line.
- **Verification record** (procès-verbal de vérification), a PDF to keep with the files: verdict, fingerprint of every file, each check with its outcome, timestamps and anchorings, the trust anchors, and the fingerprint of the executable that ran. Also exported as JSON.
- **Detailed record, step by step**: every operation in the order of the reasoning — fingerprints, Merkle paths level by level, event leaves with the exact bytes hashed, timestamp tokens in full, the recipient's signature, seals, ledger answers — with complete values and the commands that redo each step with standard tools (`sha256sum`, `xxd`, `openssl`, `curl`). Shown on screen, saved as text, and included in the JSON export (`steps`). Meant for an expert who wants to check the verification without trusting the tool.
- The four single-value tools are folded behind "Advanced tools"; each states that the markers it mentions are those of the proof dossiers issued until now.
- `msnv`, a command-line front end to the same engine: `--json`, `--lang`, `--stellar`, `--horizon network=url`, `--pv record.pdf`, `--detail steps.txt`, `--anchors`, `--version`. Exit status 0 conforming, 1 otherwise, 2 on input error.
- Reader for the proof dossiers issued so far (certified-email proof and registered-delivery proof dossier), which have no machine-readable annex: Merkle proofs, timestamp tokens, event facts and the signed decision are read back from the printed text, whatever the language of the document. A value misread from the page makes a check fail; it cannot make one pass.
- A proof dossier whose verification data are in a later version of the format is answered "update MailStone Verifier", not "not a proof".
- The report and the record are in English and French, like the interface.
- `internal/pdftext`: text of Chromium-rendered PDFs through the fonts' ToUnicode tables, with ligatures expanded.

- **`mailstone-preuve/1`**, the format of the verification data the new proof dossiers carry, printed in an annex and attached to the PDF (`docs/FORMAT-mailstone-preuve-1.md`), with two real examples. `internal/bloc` reads and writes it, `internal/pdfattach` reads the file attached to a PDF.
- **Verification of the dossiers in that format.** The block is read from the attached file and from the printed annex, and the two are compared; a dossier that lost its attachment (printed, re-saved) is read from its annex. The checks are the same as for the dossiers issued until now — only the reading differs, values stated without ambiguity instead of read back from printed text. In addition: the deposit receipt is recognised by its fingerprint; what the dossier declares of its issuer (certificate of the seal, anchoring account, class of each token) is compared with what is observed, and a declaration that contradicts it makes the dossier not conforming.

### Changed

- The tool is no longer strictly offline: reading the Stellar ledger is an explicit option (see above). Everything else still runs on the reader's machine.
- The hash tool takes a dropped file: with "Hash calculation" open, a file dropped on the window is the one to hash, instead of being sent to "Verify a proof".
- New dependencies: `github.com/digitorus/pdf` (BSD-3-Clause), to read the proof dossiers, and `github.com/go-pdf/fpdf` (MIT), to write the verification record.
- Timestamp tokens signed with RSASSA-PSS are verified by the engine itself when the CMS library does not support them.

## [2.1.1] - 2026-11-14

### Added

- **Licence and third-party components** in About: the MIT licence of MailStone Verifier and the notices of the open-source components compiled into it (`THIRD-PARTY-NOTICES.md`, embedded in the binary).
- `THIRD-PARTY-NOTICES.md`, generated by `scripts/mentions-tiers.sh` from the modules actually compiled for each release platform, with the text of each licence. The release workflow fails when the file is out of date, and attaches it to each release.

### Changed

- Release workflow: both macOS binaries are built on `macos-15` runners; GitHub retired the `macos-14` image.

### Security

- **Go 1.26** — `go.mod` now requires Go 1.26 and pins the `go1.26.10` toolchain. The release workflow takes its Go version from `go.mod`, so the published binaries were built with Go 1.24.0, a release that no longer receives security fixes. They are now built with Go 1.26.10, whose `crypto/x509` distrusts the compromised intermediate certificates of GO-2026-6809 when the TimeStamp Decoder verifies a token's certificate.
- **Dependencies** — `golang.org/x/net` v0.49.0 → v0.62.0 (seven advisories in its HTML parser, reached through Wails' asset server on the application's own page), `golang.org/x/crypto` v0.48.0 → v0.58.0, and `github.com/labstack/echo/v4` v4.13.3 → v4.16.1 (GHSA-cxf3-9h37-7rr8, critical). echo is only linked by the Wails development server (`wails dev`), never by the release binaries. `go-webview2` stays at v1.0.19, the version Wails v2.10.2 compiles against.

## [2.1.0] - 2026-10-05

### Added

- **ERE Verification** tab for Registered Electronic Deliveries (Envoi Recommandé Électronique):
  - **Recipient decision signature** — verify the Ed25519 signature printed in the Dossier de preuve against the recipient's public key and the exact signed message (pasted as printed, or rebuilt from `ere_id`, `decision`, `decided_at`). The tool answers true or false; nothing is recomputed by hand.
  - **Event evidence hash** — recompute the Merkle leaf of each event of a delivery (deposit receipt, dispatch, first and later presentations, decision, cancellation, expiry) from the facts printed in the proof, with the platform's exact canonical formats, then verify it in the Merkle tab against that event's proof block.
- **TimeStamp Decoder**: optional "hash the token should cover" field — reports whether the token's imprint equals a Merkle root or a file hash, which is what links a timestamp to a batch.
- **TimeStamp Decoder**: signer certificate (subject, issuer, validity window) and an explicit note that the chain of trust is the reader's to confirm.
- GitHub Actions workflow `release.yml`: on a `v*` tag, builds Linux, Windows (cross-compiled) and both macOS targets on their own runners, and attaches the binaries plus `SHA256SUMS.txt` to the release.
- Real-data regression tests: a decision signed on the MailStone platform, platform-anchored leaves for four event types, and a genuine root timestamp token (verified, covered root, tamper detection).
- **French and English interface** — FR/EN switch in the title bar; the language follows the system locale on first start and is remembered. Every label, hint, verdict and error is translated, and the "where to find it" boxes name the sections exactly as the French Dossier de preuve prints them.
- **Session report** — every verification (file hash, timestamp, Merkle, ERE decision, ERE event) is added to a journal; "Export" in the title bar saves the whole session as a text report in the interface language or as JSON with stable keys and exact values. The header states the tool version, platform and export time, and that the report is produced by the reader's own copy of the tool.
- **Verification markers** — the same markers as the proof document (numbered values to copy, lettered blocks to paste) in front of the fields.
- **Application icon** — the MailStone mark on all three platforms (`build/appicon.png` for the macOS bundle, `build/windows/icon.ico` for the executable, and the window icon plus a `.desktop` entry on Linux), generated by `build/make_icons.py`.

### Changed

- **Light theme** — white background with the MailStone blue and orange, matching the proof documents; the previous dark theme was hard to read.
- **Merkle Verification**: the hash is optional — with an empty field the block's own leaf is verified, which is how ERE proof blocks (one leaf each) are meant to be used.

### Fixed

- **TimeStamp Decoder** no longer reports a token as decoded without checking it: the RSASSA-PSS path (MailStone TimeStamp) now verifies the PKCS#7 signature against the embedded certificate, like the standard path always did, and says so. A token with no embedded certificate is flagged as unverifiable.
- **Windows build** — `go.mod` pinned `go-webview2` v1.0.22 while Wails v2.10.2 compiles against v1.0.19: every Windows build failed with a type mismatch inside Wails' own frontend. The dependency now follows Wails; a cross-build from Linux produces the `.exe` again.
- Dropdown lists were unreadable on Linux (WebKitGTK does not inherit the field colours): they are now styled explicitly.
- A key, signature or hash pasted from the PDF with a line break inside it is accepted: internal whitespace is ignored.
- Switching the event in the evidence card no longer erases the values already typed.

## [2.0.0] - 2026-05-01

### Added

- Initial public release. Version aligned with the MailStone V2 platform release.
- **Hash Calculator** tab — SHA-256 hashing of any local file (Email PDF, attachment, ACK JSON).
- **TimeStamp Decoder** tab — Decode Base64-encoded RFC 3161 TSA tokens; surfaces provider, UTC date, serial number, hash algorithm, and grant status.
- **Merkle Verifier** tab — Reconstruct the Merkle root from a proof JSON and validate that a given hash is included.
- Standalone binaries for macOS (Intel + Apple Silicon), Linux x64, and Windows x64.
- Build tooling: `Makefile`, `setup.sh`, `setup-webkit.sh`.
- Documentation: README, BUILD, SECURITY, CONTRIBUTING.
- MIT License.
