# Trust anchors

MailStone Verifier answers two questions about a proof, separately.

- **Integrity**: the files are exactly those that were timestamped and anchored. This is pure recomputation and needs no trust in anyone.
- **Origin**: the proof was issued by MailStone. Recomputation cannot answer that: anyone can build a Merkle tree, write its root in a Stellar memo, obtain a timestamp from any authority and sign a PDF with a home-made certificate named "MailStone".

The origin is therefore established against the anchors below, which are compiled into the tool (`internal/trust`). They never come from the document under verification, since a forger would write their own. They are public data: certificates of authorities and public account identifiers. Each verification record prints the list of the version that produced it, and `mailstone-verify --anchors` prints it too.

A new anchor (a renewed certificate, a new account, a new authority) ships with a new version of the Verifier. Old anchors stay.

## Electronic seal

A seal is recognised as MailStone's when its certificate chains to the authority below **and** names MailStone's organisation identifier. The authority issues certificates to many organisations: the chain alone is not enough.

| Anchor | Value |
|---|---|
| Organisation identifier required in the seal certificate (ETSI EN 319 412-1, attribute 2.5.4.97) | `NTRFR-852381052` |
| Certinomis - Root CA, SHA-256 of the certificate (valid until 2033-10-21) | `2a99f5bc1174b73cbb1d620884e01c34e51ccb3978da125f0e33268883bf4158` |
| Certinomis - Easy CA G2, SHA-256 of the certificate (valid until 2033-10-18) | `adf2d6193e97685b33cd306869a016594347ab260f160bdd8fd56fc273cede5e` |

Source: the root is the one the authority publishes (authority information access of the intermediate certificate); the intermediate is the one carried by the seal of production documents, and it is signed by the root. File: `internal/trust/anchors/seal.pem`.

The same seal certificate is used on every MailStone environment. The seal therefore says *who* issued a document, never *which environment* it comes from.

Revocation is not checked: the tool works without the network and the seals carry no revocation data.

## Stellar anchoring accounts

When the reader asks for the ledger to be consulted, the transaction that carries a Merkle root must have been sent by one of these accounts, on the matching network.

| Network | Account | Environment |
|---|---|---|
| Stellar public | `GDAZSWO7WXUP7FURZOFAWJ2XIAIYF4KJL7JONOT7SJVPHRPFQLWLRVY4` | production |
| Stellar testnet | `GCE5Q6HXTLU4PUUQG7Q5GWXBOYET33LAQPN5JORLBEW24AL4V2K7Z5MN` | test — without probative value |

The environment of a proof is the network it is anchored on. A test account on the public network, or the reverse, is not accepted.

## Timestamping authorities

A timestamp token is reported as **qualified** when the certificate that signed it chains, at the date of the token, to one of the authorities below, which are listed on the eIDAS trusted list as identities of a qualified timestamping service. The provenance of each certificate is recorded in the header of `internal/trust/anchors/timestamp-qualified.pem`.

| Authority | SHA-256 of the certificate |
|---|---|
| UANATACA CA1 2021 (valid until 2034-06-03) | `9b083dc45b1bec211f93098f915d3d5ee2d7dfa93720fed4e286b83c1ef4469a` |
| UANATACA CA2 2021 (valid until 2034-06-03) | `15ceab339144d48d352eef1c227f4d2ef4fc1756dead602c22be32d52100e69a` |

MailStone also runs an internal timestamping authority, used on the test environments and, in production, as a fallback when the qualified service cannot be reached. Its certificate is self-signed: it can be recognised by name only, which proves nothing. A token it signed is reported as **not qualified**, and it never counts towards the origin.

A token signed by any other authority is reported as unknown to this version, and the origin is then "not established".

## How the origin is decided

| Situation | Origin |
|---|---|
| The proof document carries MailStone's seal, and nothing contradicts it | established |
| No seal (the file was saved again by another program), and the ledger confirms that every anchoring was sent by a MailStone account | established |
| No seal, and the ledger was not consulted or did not confirm every anchoring | not established |
| The proof document is sealed by anyone else | not established |
| An anchoring transaction was sent by another account | not established |
| A timestamp token was signed by an unknown authority | not established |

"Not established" is not "forged": it means this version cannot attribute the proof to MailStone. A newer version may know an anchor this one does not.

## The verifier itself

The anchors protect against a forged proof. They do not protect against a forged Verifier. Download it from the official releases, compare the fingerprint of the file with the `SHA256SUMS` published with the release, and compare the fingerprint of the executable printed in a verification record with the same list.
