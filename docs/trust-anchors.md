# Trust anchors

MailStone Verifier answers two questions about a proof, separately.

- **Integrity**: the files are exactly those that were timestamped and anchored. This is pure recomputation and needs no trust in anyone.
- **Origin**: the proof was issued by MailStone. Recomputation cannot answer that: anyone can build a Merkle tree, write its root in a Stellar memo, obtain a timestamp from any authority and sign a PDF with a home-made certificate named "MailStone".

The origin is therefore established against the anchors below, which are compiled into the tool (`internal/trust`). They never come from the document under verification, since a forger would write their own. They are public data: certificates of authorities and public account identifiers. Each verification record prints the list of the version that produced it, and `msnv --anchors` prints it too.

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

The transaction that carries a Merkle root must have been sent by one of these accounts, on the matching network. This is checked without the network when the dossier carries its anchor evidence, and against the ledger when the reader asks for it to be consulted.

| Network | Account | Environment |
|---|---|---|
| Stellar public | `GDAZSWO7WXUP7FURZOFAWJ2XIAIYF4KJL7JONOT7SJVPHRPFQLWLRVY4` | production |
| Stellar testnet | `GCE5Q6HXTLU4PUUQG7Q5GWXBOYET33LAQPN5JORLBEW24AL4V2K7Z5MN` | test — without probative value |

The environment of a proof is the network it is anchored on. A test account on the public network, or the reverse, is not accepted.

## Stellar validators

A proof dossier carries the **anchor evidence** of each of its anchorings: the transaction, the ledger that holds it and the messages by which the validators of the Stellar network signed that ledger. With it the anchoring is verified without the network, and stays verifiable whatever the servers keep of the history (format: `mailstone-stellar-anchor/1`).

The signatures are counted against the lists below: the organisations that formed the top tier of the network, with the keys of their validators. An organisation counts once, whatever the number of its validators that signed. The list changes with the network: each change opens an *epoch* at a given ledger, and a ledger is verified against the epoch it belongs to, so that an old proof is always verified with the list of its time.

Validators the list does not know are not counted, and do not make a verification fail. When the known organisations do not reach the number required while unknown validators signed too, the answer is "update MailStone Verifier", not "not conforming".

### Stellar public

Fingerprint of the list: `3892636eca2e74b0490fa6b72e5507850cebcfb02e7c657404b9ac27459ff5b1`

| Organisation | Validators |
|---|---|
| Stellar Development Foundation | `GABMKJM6I25XI4K7U6XWMULOUQIQ27BCTMLS6BYYSOWKTBUXVRJSXHYQ`<br>`GCGB2S2KGYARPVIA37HYZXVRM2YZUEXA6S33ZU5BUDC6THSB62LZSTYH`<br>`GCM6QMP3DLRPTAZW2UZPCPX2LF3SXWXKPMP3GKFZBDSF3QZGV2G5QSTK` |
| Blockdaemon Inc. | `GAAV2GCVFLNN522ORUYFV33E76VPC22E72S75AQ6MBR5V45Z5DWVPWEU`<br>`GAVXB7SBJRYHSG6KSQHY74N7JAFRL4PFVZCNWW2ARI6ZEKNBJSMSKW7C`<br>`GAYXZ4PZ7P6QOX7EBHPIZXNWY4KCOBYWJCA4WKWRKC7XIUS3UJPT6EZ4` |
| Franklin Templeton | `GA7DV63PBUUWNUFAF4GAZVXU2OZMYRATDLKTC7VTCG7AU4XUPN5VRX4A`<br>`GARYGQ5F2IJEBCZJCBNPWNWVDOFK7IBOHLJKKSG2TMHDQKEEC6P4PE4V`<br>`GCMSM2VFZGRPTZKPH5OABHGH4F3AVS6XTNJXDGCZ3MKCOSUBH3FL6DOB` |
| LOBSTR | `GA5STBMV6QDXFDGD62MEHLLHZTPDI77U3PFOD2SELU5RJDHQWBR5NNK7`<br>`GCB2VSADESRV2DDTIVTFLBDI562K6KE3KMKILBHUHUWFXCUBHGQDI7VL`<br>`GCFONE23AB7Y6C5YZOMKUKGETPIAJA4QOYLS5VNS4JHBGKRZCPYHDLW7` |
| Creit Technologies LLP | `GBF7QOLFPTHUEDUPTT4ZTULDTA3QXDIO75JHKJN2IYD7YGQLYUTR75BT`<br>`GBPLJDBFZO2H7QQH7YFCH3HFT6EMC42Z2DNJ2QFROCKETAPY54V4DCZD`<br>`GDDANSYOYSY5EPSFHBRPCLX6XMHPPLIMHVIDXG6IPQLVVLRI2BN4HMH3` |
| Public Node | `GBLJNN3AVZZPG2FYAYTYQKECNWTQYYUUY2KVFN2OUKZKBULXIXBZ4FCT`<br>`GCIXVKNFPKWVMKJKVK2V4NK7D4TC6W3BUMXSIJ365QUAXWBRPPJXIR2Z`<br>`GCVJ4Z6TI6Z2SOGENSPXDQ2U4RKH3CNQKYUHNSSPYFPNWTLGS6EBH7I2` |
| SatoshiPay | `GAK6Z5UVGUVSEK6PEOCAYJISTT5EJBB34PN3NOLEQG2SUKXRVV2F6HZY`<br>`GBJQUIXUO4XSNPAUT6ODLZUJRV2NPXYASKUBY4G5MYP3M47PCVI55MNT`<br>`GC5SXLNAM3C4NMGK2PXK4R34B5GNZ47FYQ24ZIBFDFOCU6D4KBN4POAE` |
| OBSRVR | `GA2PU4UGMLSFUXGZATHPTDXXX7FOHBAQC57RSJCQUN72WFKTD6CEPQSF`<br>`GACM6GIRMLXBBZIYJXBDTAEYZ2GJP3JJP5G5K4WDPBS6QFHPJNK6S2FB`<br>`GDRCZ4IPJR7V3HK4GR45CRTE72SDAOZUF2TDBQ5E5IGWC4KM5TSKU2LS` |
| Range | `GA3NWOLWTIFBYUNDXNE3E7TZSYNQQCKLHZQZFV7KSK7XPDU2ESVGISKT`<br>`GA5MQHKWKZF24MWTDXVJE6UYI5QVBYFIVUP24RWYAXQIT5AIMZ6TMUXC`<br>`GCSXADVBPPKIDUW6FDJZR25IX4ZA7B7YH63U2AZK7LVHSMLFGCKDBTBI` |
| MoneyGram | `GAVEOQE4O53I7OLY43HIUVKLLMALHSCNPVBKXB46FBDVRTDXRBIPHTFP`<br>`GAW3OEQRVXR3XFVLTUPZMLDQHKUSXECDCJYCR3MEAATC2QJ2ELLPXORD`<br>`GBPBEOYMDXXBP2IG7LDM64YMLVTU3G567HWOKMMDOOCFFDFKAFVRDYM7` |
| Figure Certificate Company | `GB3BMQGHJDJ3H2HJATFSXMHMZVXXJT5QCOQDGO3JHH6EISLY3J44CMZK`<br>`GBRMVYACW2T5MVFKZPAJF6PE5KLLRMLYPSPTRJ4SHAIDRSVXYMQNGWB4`<br>`GDSQ7BEI6NCDHDOPABHTFDDOXCUVN4Z5MGYYMBVYW3G5CNHQMQM2RPE5` |

| From ledger | Organisations required | Top tier |
|---|---|---|
| 0 | 5 of 7 | Stellar Development Foundation, Blockdaemon Inc., Franklin Templeton, LOBSTR, Creit Technologies LLP, Public Node, SatoshiPay |
| 63486400 | 5 of 7 | Stellar Development Foundation, Blockdaemon Inc., Franklin Templeton, LOBSTR, Creit Technologies LLP, Public Node, OBSRVR |
| 64154432 | 6 of 8 | Stellar Development Foundation, Blockdaemon Inc., Franklin Templeton, LOBSTR, Creit Technologies LLP, Public Node, OBSRVR, Range |
| 64160768 | 7 of 10 | Stellar Development Foundation, Blockdaemon Inc., Franklin Templeton, LOBSTR, Creit Technologies LLP, Public Node, OBSRVR, Range, MoneyGram, Figure Certificate Company |

### Stellar testnet

Fingerprint of the list: `c7f641a32cb3c5bab950d2046d1726170f07ce925cbc425b0df7234f1589c581`

| Organisation | Validators |
|---|---|
| SDF testnet 1 | `GDKXE2OZMJIPOSLNA6N6F2BVCI3O777I2OOC4BV7VOYUEHYX7RTRYA7Y` |
| SDF testnet 2 | `GCUCJTIYXSOXKBSNFGNFWW5MUQ54HKRPGJUTQFJ5RQXZXNOLNXYDHRAP` |
| SDF testnet 3 | `GC2V2EFSXN6SQTWVYA5EPJPBWWIMSD2XQNKUOHGEKB535AQE2I6IXV2Z` |

| From ledger | Organisations required | Top tier |
|---|---|---|
| 0 | 2 of 3 | SDF testnet 1, SDF testnet 2, SDF testnet 3 |

Source: the quorum sets the validators publish in the history archive of the Stellar Development Foundation (`history.stellar.org`). File: `internal/anchorevidence/trust.go`. The fingerprint is the SHA-256 of the list written in a fixed order (`TrustList.Canonical`); `msnv --anchors` prints it.

## Timestamping authorities

A timestamp token is reported as **qualified** when the certificate that signed it chains, at the date of the token, to one of the authorities below, which are listed on the eIDAS trusted list as identities of a qualified timestamping service. The provenance of each certificate is recorded in the header of `internal/trust/anchors/timestamp-qualified.pem`.

| Authority | SHA-256 of the certificate |
|---|---|
| UANATACA CA1 2021 (valid until 2034-06-03) | `9b083dc45b1bec211f93098f915d3d5ee2d7dfa93720fed4e286b83c1ef4469a` |
| UANATACA CA2 2021 (valid until 2034-06-03) | `15ceab339144d48d352eef1c227f4d2ef4fc1756dead602c22be32d52100e69a` |
| MailStone-TimeStamp Unit1.1 (valid until 2029-05-09) | `760b1669d826ca7d79f77bfa0c9891acc0f696420f814318ce56c5358155f8b8` |

The last one is the unit of MailStone's own qualified timestamping service ("MailStone TimeStamp", French trusted list). The trusted list gives the certificate of the unit itself, so that certificate is pinned, not the authority that issued it.

MailStone also runs an internal timestamping authority, used on the test environments and, in production, as a fallback when the qualified service cannot be reached. Its certificate is self-signed: it can be recognised by name only, which proves nothing. A token it signed is reported as **not qualified**, and it never counts towards the origin.

A token is reported as **recognised** when the certificate that signed it chains, at the date of the token, to the authority below. It issues the certificates of the units of MailStone's timestamping service: the qualified unit listed above, and others that are not on the trusted list, such as the unit of the test environments. A token of one of those others is not reported as a qualified timestamp; it does not count against the origin. Provenance: header of `internal/trust/anchors/timestamp-recognised.pem`.

| Authority | SHA-256 of the certificate |
|---|---|
| Certinomis - Timestamp CA (valid until 2033-10-18) | `e51e998355f742822f6bc4f7aa6342041f031e10f730db6f9a67722b03f36819` |

A token signed by any other authority is reported as unknown to this version, and the origin is then "not established".

## How the origin is decided

| Situation | Origin |
|---|---|
| The proof dossier carries MailStone's seal, and nothing contradicts it | established |
| No seal (the file was saved again by another program), and the anchor evidence or the ledger shows that every anchoring was sent by a MailStone account | established |
| No seal, and neither an anchor evidence nor the ledger shows it for every anchoring | not established |
| The proof dossier is sealed by anyone else | not established |
| An anchoring transaction was sent by another account | not established |
| A timestamp token was signed by an unknown authority | not established |

"Not established" is not "forged": it means this version cannot attribute the proof to MailStone. A newer version may know an anchor this one does not.

## The verifier itself

The anchors protect against a forged proof. They do not protect against a forged Verifier. Download it from the official releases, compare the fingerprint of the file with the `SHA256SUMS` published with the release, and compare the fingerprint of the executable printed in a verification record with the same list.
