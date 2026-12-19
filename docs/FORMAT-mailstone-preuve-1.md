# The `mailstone-preuve/1` format

Status: specification of the verification data carried by MailStone proof dossiers. Reference implementation: `internal/bloc` (reading and writing) and `internal/pdfattach` (the attached file). Examples: [`docs/examples/`](examples/).

The proof dossiers issued until now print their data for people: translated labels, values glued to their labels, long digests wrapped. MailStone Verifier reads them (`internal/legacy`), but only by recognising what is self-describing. This format replaces that: one block of data, the same in every language, that a program reads without guessing and a person can still read and retype.

## 1. Where the block is

A proof dossier is a PDF. It carries the block twice, and the electronic seal of the dossier covers both.

| Place | Form | Use |
|---|---|---|
| Attached file | A file attached to the PDF (an "embedded file"), named `mailstone-preuve.txt`, added before the document is sealed | Read first, byte for byte |
| Annex | The same lines printed in an annex titled "Données de vérification" / "Verification data" | Fallback: a dossier that lost its attachment, or one that was printed |

A verifier reads the attached file when there is one, reads the annex as well, and compares the two. A difference is reported as an anomaly of the document (both are under the same seal: it would be a generation defect, not a forgery). Without attachment, the annex alone is used.

The attached file contains exactly the lines of the block, borders included, each ended by a line feed (`0x0A`), in ASCII.

## 2. Lines

```
-----DEBUT DONNEES MAILSTONE-----
FORMAT: mailstone-preuve/1
KEY [ID] [FIELD]: value
…
CONTROLE: <sha-256, hex>
-----FIN DONNEES MAILSTONE-----
```

| Rule | Detail |
|---|---|
| Character set | Printable ASCII only (`0x20`–`0x7E`). Text read back from a PDF page does not come out byte for byte when it holds accents, right-to-left scripts or emoji, and some of these values are hashed |
| Line | `KEY`, up to two arguments separated by one space, a colon, one space, the value. `KEY` matches `[A-Z][A-Z0-9]*(-b64)?`; an argument matches `[A-Za-z0-9_-]+` |
| Length | At most 120 characters |
| Keys | Fixed, never translated. They are French words; so are the values that name a kind (`contenu`, `piece-jointe`, `depot`…) |
| Hashes | SHA-256, 64 lowercase hexadecimal characters |
| Identifiers | `C` the content proof, `R` the receipt, `P1`, `P2`… attachments, `E1`, `E2`… events, `A1`… anchorings, `T1`… tokens. A line that names an identifier comes after the line that declares it |
| First line | `FORMAT: mailstone-preuve/1`. A reader refuses any other value: it does not guess |
| Last line | `CONTROLE`, see §5 |

### 2.1 Free values: `-b64` keys

A value that is not made only of `A–Z a–z 0–9 + / = : . _ -`, or that is longer than 100 characters, is written in standard base64 of its exact bytes (UTF-8 for text), under the same key suffixed `-b64`. This is the case of subjects, file names, e-mail addresses and message identifiers.

A base64 value is cut into chunks of 64 characters, one line per chunk, each line repeating the key and its arguments. The value is the concatenation of the chunks, in order.

```
FAIT-b64 E1 subject: QmFuYyBFUkUgMTAg4oCUIG1pc2UgZW4gZGVtZXVyZSwgY29udHJhdCBuwrAgMjAy
FAIT-b64 E1 subject: Ni0xMTg=
```

A reader accepts both forms of a key; a writer follows the rule above, so that a given content has one writing.

### 2.2 Unknown keys

A reader of `mailstone-preuve/1` keeps a line whose key it does not know, counts it in the checksum, checks nothing about it and reports it as "not checked". Adding a key is therefore compatible. Changing the meaning of an existing key requires `mailstone-preuve/2`.

## 3. Keys

In the order a writer emits them.

| Line | Value |
|---|---|
| `FORMAT:` | `mailstone-preuve/1` |
| `PRODUIT:` | `mail-certifie` (certified email) or `ere` (registered electronic delivery) |
| `REFERENCE:` | Identifier of the email or of the delivery (UUID) |
| `GENERE:` | Date the dossier was generated, RFC 3339, UTC |
| `EMETTEUR CACHET:` | SHA-256 of the certificate the dossier is sealed with |
| `EMETTEUR COMPTE:` | Network and Stellar account the anchorings were sent from; one line per network used |
| `DOCUMENT <id>:` | Kind (`contenu`, `recepisse`, `piece-jointe`), SHA-256 of the file, then its size in bytes when the issuer recorded it (a dossier regenerated for a document issued before sizes were recorded leaves it out). The receipt line is absent when its hash was not recorded |
| `NOM-b64 <id>:` | Name of an attachment |
| `ETAPE <id>:` | Registered delivery: kind of event — `depot`, `contenu`, `emission`, `remise`, `presentation`, `decision`, `expiration`, `annulation` |
| `FAIT <id> <name>:` / `FAIT-b64 <id> <name>:` | A fact of the event, under the name the platform hashes it (`ere_id`, `subject`, `content_hash`, `submitted_at`…), with the exact value that was hashed |
| `DECISION <id> CLE:` | Recipient's Ed25519 public key, base64 |
| `DECISION <id> SIGNATURE:` | Signature of the decision, base64 |
| `DECISION-b64 <id> MESSAGE:` | The exact bytes the recipient signed |
| `FEUILLE <id>:` | Kind (`contenu`, `piece-jointe`, `etape`) and hash of a leaf. `<id>` is the document or the event the leaf stands for |
| `CHEMIN <id>:` | One line per level, from the leaf up: `G` when the sibling is on the left, `D` when it is on the right, then the hash of the sibling. No line for a batch of one leaf |
| `ANCRE <id>:` | The anchoring the leaf belongs to |
| `RACINE <id>:` | Merkle root of an anchoring |
| `TRANSACTION <id>:` | Network (`stellar-public`, `stellar-testnet`) and hash of the transaction whose memo is the root |
| `LEDGER <id>:` | Number of the ledger the transaction is in |
| `HORODATAGE <id>:` | The token that covers the root |
| `JETON <id>:` | Hash covered, serial number, `qualifie` or `non-qualifie`, length of the base64 that follows |
| `-----DEBUT JETON <id>-----` … `-----FIN JETON <id>-----` | The RFC 3161 response (`TimeStampResp`, DER) in base64, 64 characters per line, the last line holding the rest |
| `CONTROLE:` | See §5 |

The lines of an event (`ETAPE`, its `FAIT`, its `DECISION`, its `FEUILLE`, `CHEMIN`, `ANCRE`) are grouped. A registered delivery has no `FEUILLE C`: its content proof is the leaf of the `contenu` event.

## 4. What a verifier does with it

Nothing in the block is believed. Each value is either recomputed or compared with something the verifier holds.

| Value | Check |
|---|---|
| `DOCUMENT` | The SHA-256 of a file handed over equals the hash of a document; that hash is the hash of a `FEUILLE` (the receipt excepted: it is not a leaf, it is recognised by what it states and by its seal) |
| `FAIT` | The facts of an event, assembled in the canonical text of that kind of event, hash to its `FEUILLE` (see the `evidence` package for each text) |
| `DECISION` | The signature verifies over the message with the key; the message names the `REFERENCE` |
| `CHEMIN` | From the leaf, each level is `SHA-256(left ‖ right)` on the 32 raw bytes of each hash; the last value is the `RACINE` of the `ANCRE` |
| `JETON` | The token's signature verifies; the hash it covers is the `RACINE` it is given for. Whether its authority is qualified is established from its certificate: the `qualifie` / `non-qualifie` word is a declaration |
| `TRANSACTION`, `LEDGER` | On request, the transaction is read from the ledger: its memo is the root |
| `EMETTEUR` | Compared with the verifier's trust anchors ([trust-anchors.md](trust-anchors.md)) and with what is observed: the certificate that seals the PDF, the account that sent each transaction. A declaration that matches nothing proves nothing; one that contradicts what is observed is reported |

### 4.1 Events of the mails sent to the recipient, version 2

The events `emission`, `remise` and `presentation` of a registered delivery exist in two versions. An event of version 2 names its version in the fact `format` (`ere-emission:v2`, `ere-delivery:v2`, `ere-presentation:v2`); an event without that fact is of version 1 and hashes the identifiers and the instant only.

Version 2 commits in addition to what was submitted and to what was answered. Its facts are:

| Fact | Meaning |
|---|---|
| `ere_id`, `provider_message_id` | The delivery, and the message as the sending service knows it |
| `submitted_at`, `delivered_at`, `presented_at` | Instants, RFC 3339, UTC, to the microsecond |
| `ordinal` | `presentation` only: rank of the presentation, 2 and above |
| `mail_service` | The sending service the message was handed to |
| `message_from`, `message_to` | Sender and recipient addresses of the message |
| `message_subject` | Subject of the message (free text) |
| `message_template`, `message_template_sha256` | Name of the template the message was rendered from, and SHA-256 of that template |
| `message_language` | Language of the message |
| `message_attachments` | Attachments, one per line: SHA-256, a space, the file name (free text; absent without attachment) |
| `relay_response` | Answer of the sending service to the submission, verbatim (free text) |
| `server_response` | Answer of the recipient's mail server to the delivery, verbatim (free text) |

The body of the message is not part of the proof and is not kept.

The canonical text has one value per line, joined by a line feed, without a final line feed. A value of fixed shape is written as is. A free text enters by the hexadecimal SHA-256 of its exact bytes, so that a line break of its own cannot shift the lines; a free text that is absent enters as the SHA-256 of the empty string.

The *submission* of a message is ten lines: `submitted_at`, `mail_service`, `message_from`, `message_to`, SHA-256 of `message_subject`, `message_template`, `message_template_sha256`, `message_language`, SHA-256 of `message_attachments`, SHA-256 of `relay_response`.

| Event | Lines of the canonical text |
|---|---|
| `emission` | `ere-emission:v2`, `ere_id`, `provider_message_id`, then the submission |
| `remise` | `ere-delivery:v2`, `ere_id`, `delivered_at`, `provider_message_id`, SHA-256 of `server_response`, then `submission:1` and the submission of the message that was delivered, or `submission:0` when the event carries no `submitted_at` |
| `presentation` | `ere-presentation:v2`, `ere_id`, `ordinal`, `presented_at`, `provider_message_id`, SHA-256 of `server_response`, then `submission:1` and the submission, or `submission:0` |

A verifier that meets a `format` above the versions it knows reports that it must be updated; it does not report the document as failing.

The readable pages of the dossier (the summary, the timeline) are not part of the block. A verifier does not check them line by line; it shows the facts it recomputed, for the reader to compare.

## 5. The `CONTROLE` line

`CONTROLE` is the SHA-256, in hexadecimal, of every line between the opening border and the `CONTROLE` line, both excluded, joined by a line feed, without a final line feed.

It has no key. It tells a reader that it has the whole block, exactly: a character lost or changed in reading a page makes it fail. It does not protect against someone rewriting the block and its checksum; that is the role of the seal of the dossier.

## 6. Reading the printed annex

Text taken back from a page has what a page has: a footer and a page number where the block crosses a page, and leading spaces. A reader of the annex:

1. takes the lines between the two borders;
2. trims each line;
3. inside a token, keeps the base64 lines of exactly 64 characters and, once fewer than 64 remain to be read, the line of exactly the remaining length — the length is announced by the `JETON` line; any other line is page furniture;
4. elsewhere, keeps the lines that have the form of §2 and drops the others;
5. checks `CONTROLE`.

A reader of the attached file takes no such liberty: any line that is not a line of the format is an error.

For the annex to read back exactly, a writer prints it in a fixed-width font, with `white-space: pre`, ligatures disabled (a rendering engine otherwise replaces `ff` and `fi`, frequent in hexadecimal and in the keys, by a single glyph), no hyphenation, and no page break inside a line. Page headers and footers must not have the form of a line of the format.

## 7. Examples

Both come from proof dossiers produced on a test bench — fictitious sender and recipients, Stellar test network, internal timestamping authority — and every value in them verifies; the test suite recomputes them (`internal/bloc`, `TestExamples`).

| File | Content |
|---|---|
| [`examples/mail.mailstone-preuve.txt`](examples/mail.mailstone-preuve.txt) | Certified email: a content proof and two attachments, three leaves of one anchoring |
| [`examples/ere.mailstone-preuve.txt`](examples/ere.mailstone-preuve.txt) | Registered electronic delivery, accepted: deposit, content, emission and decision events, the recipient's signed decision, two attachments, a receipt |

`internal/pdfattach/testdata/attached.pdf` is a PDF rendered by Chromium that prints the second example over two pages, with a footer, and carries it as an attached file: read from the page or from the attachment, the block is the same to the byte.

## 8. Why not a standard format

| Format | Why not, for now |
|---|---|
| RFC 4998 (Evidence Record Syntax) | It sorts the hashes of a node before concatenating them. MailStone's trees are positional (left / right): the batches already anchored cannot be expressed in it. It does not cover the ledger |
| ETSI EN 319 522 (evidence of registered delivery services) | Specific to registered delivery, heavy XML, nothing for certified email |
| ASiC-E (ETSI EN 319 162) | A container beside the PDF: one more file for the reader to keep, where the aim is a single document |

A later version of this format may carry one of these structures in the attached file if an auditor or a qualification requires it.
