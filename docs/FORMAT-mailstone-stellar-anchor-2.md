# Format `mailstone-stellar-anchor/2` — anchor evidence

A MailStone proof states that a Merkle root was written in a transaction of the Stellar network. Servers that answer "show me that transaction" keep a limited history; the proof must outlive them. The **anchor evidence** is the data that proves the anchoring by itself, without the network: the transaction, the ledger that holds it, and the messages by which the validators of the network signed that ledger.

It is public data, taken from the history archives of the Stellar network. Nothing in it comes from MailStone except the transaction itself.

Version 2 replaces [version 1](FORMAT-mailstone-stellar-anchor-1.md), which stays valid: a dossier sealed with a version 1 evidence is verified as before, and a verifier reads both. The two differ by one piece, the one that ties the transaction to the ledger header — see [What changed from version 1](#what-changed-from-version-1).

## Where it is found

| Place | Form |
|---|---|
| In a proof dossier (PDF) | The private key `/MailStoneAnchor` of the document catalog points to a stream (`/FlateDecode`) holding a **bundle**: the evidence of every anchoring the dossier refers to. The stream is written before the dossier is sealed: the seal covers it. |
| In an export of proofs (ZIP) | One file per anchoring, `anchors/<transaction hash>.json.gz`: one evidence document, gzip-compressed. |

A bundle is `{"format": "mailstone-stellar-anchor-bundle/1", "anchors": [ … ]}`, each element being an evidence document, of either version: a dossier may carry both. A certified email has one anchoring; a registered electronic delivery has one per batch of events (deposit, delivery, decision…).

A dossier issued before the evidence existed carries none. One whose evidence could not be collected within an hour of the anchoring is issued without it; downloaded again later, it carries it.

## The document

JSON, UTF-8. Hashes are lower-case hexadecimal; fields ending in `_xdr` are Stellar XDR, in standard base64.

| Field | Content |
|---|---|
| `format` | `mailstone-stellar-anchor/2` |
| `network` | `public` or `testnet` |
| `network_passphrase` | Passphrase of that network |
| `account` | Account that sent the transaction |
| `merkle_root` | The root anchored: the memo of the transaction |
| `tx_hash` | Hash of the transaction |
| `ledger` | Sequence number of the ledger that holds it |
| `close_time` | Close time of that ledger (RFC 3339, UTC) |
| `envelope_xdr` | `TransactionEnvelope`: the transaction and its signatures |
| `ledger_header_xdr` | `LedgerHeader` of that ledger |
| `ledger_hash` | SHA-256 of the ledger header |
| `checkpoint` | History archive checkpoint that holds the ledger |
| `result_set_xdr` | `TransactionResultSet`: the hash and the result of every transaction applied in the ledger |
| `scp_envelopes_xdr` | `SCPEnvelope` list: the `EXTERNALIZE` messages of the validators for that ledger |
| `quorum_set_xdr` | `SCPQuorumSet` the validators published (informative) |
| `collected` | Archive the data was read from, and when (informative) |

## Verification

Ten checks, in this order; the first that fails ends the verification. What the evidence is compared with comes from the proof (the Merkle root) and from the verifier (the accounts of MailStone, the validator list) — never from the evidence.

1. **Format.** The format is known, every field decodes, nothing follows the XDR values, and the document carries neither `result_xdr` nor `tx_set_xdr`.
2. **Transaction hash.** `tx_hash` is the SHA-256 of the network identifier, the envelope type and the transaction of `envelope_xdr`.
3. **Content.** The transaction is one payment in the native asset from `account` to itself, and its memo, of type hash, is `merkle_root`.
4. **Signature.** The envelope carries a valid Ed25519 signature of `account` over that hash.
5. **Result.** `result_set_xdr` holds `tx_hash` once, and its result is a success.
6. **Ledger.** `ledger_hash` is the SHA-256 of `ledger_header_xdr`; the header is that of `ledger`; its close time is `close_time`, within the time bounds of the transaction.
7. **Link with the proof.** `merkle_root` is the root the proof leads to.
8. **Account.** `account` is an anchoring account of MailStone on that network.
9. **Inclusion.** The SHA-256 of `result_set_xdr` is the result set hash of the ledger header (`txSetResultHash`).
10. **Validation by the network.** Each message of `scp_envelopes_xdr` is an `EXTERNALIZE` for that ledger, of the very value the header carries, with a valid signature of its validator (Ed25519 over network identifier ‖ envelope type ‖ statement). The organisations of the validator list of the verifier whose validator signed must reach the number required for that ledger.

The validator lists, their epochs and the accounts are published in [`trust-anchors.md`](trust-anchors.md). Messages of validators the list does not know are kept in the evidence and not counted; when the known organisations fall short while such validators signed too, the answer is "update the verifier", not a failure.

A document that names a version above the ones a verifier knows is not a failure either: the answer is "update the verifier".

## What changed from version 1

A ledger header commits to two sets: the transactions the validators agreed on (`scpValue.txSetHash`) and the results of applying them (`txSetResultHash`). Version 1 carried the first, in full, and the result of the transaction beside it. Version 2 carries the second.

| | Version 1 | Version 2 |
|---|---|---|
| Piece tied to the header | `tx_set_xdr`, every transaction of the ledger | `result_set_xdr`, the hash and result of every transaction applied |
| How the transaction is found in it | its exact envelope | its hash, which check 2 recomputes from the envelope |
| Result of the transaction | `result_xdr`, beside the set | read in the set itself, hence covered by the header |
| Size of a compressed document, public network | 77 to 95 kB measured | 29 to 33 kB for the same ledgers |

The result set names a transaction by its hash, and the hash covers the network, the account, the sequence number and the memo: finding it there with a success proves that this very transaction was applied in that ledger. Checks 1 to 4, 6 to 8 and 10 are the same in both versions.

## With the network

The verification above never needs the network. A reader who wants a second, independent source can compare `ledger_hash` with the ledger header published in any history archive of the network (checkpoint file `ledger/ww/xx/yy/ledger-wwxxyyzz.xdr.gz`, where `wwxxyyzz` is `checkpoint` in hexadecimal), or read the transaction from a Horizon server while it still serves it.

## Implementation

`internal/anchorevidence`: `Verify`, the validator lists (`trust.go`) and three real anchorings used by the tests, each in both versions (`testdata/`).
