# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in MailStone Verifier, **please do not open a public GitHub issue**. Public disclosure before a fix is available puts every user of the tool at risk.

Instead, email **support@mailstone.fr** with:

- A clear description of the issue
- Steps to reproduce (or a proof-of-concept)
- The affected version(s) and platform(s)
- Your assessment of the impact
- Whether you wish to be credited (and how) once the issue is disclosed

We will acknowledge your report within **5 business days**, keep you updated as we investigate, and credit you in the release notes once the fix ships unless you prefer otherwise.

You may also use **GitHub private vulnerability reporting** (the repository's "Security" tab, "Report a vulnerability"): the report is visible to the maintainers only.

## Scope

This policy covers the MailStone Verifier desktop application — the source in this repository. The MailStone platform itself (API, ingestion, anchoring services) is out of scope for this repo; please refer to the contact details on [mailstone.io](https://mailstone.io) for platform issues.

## What MailStone Verifier does — and does not — protect

The Verifier is a **cryptographic auditor that runs on your machine**. It computes SHA-256 hashes, parses RFC 3161 timestamps, reconstructs Merkle proofs and checks electronic seals locally. It does not connect to any MailStone server, does not transmit your files anywhere, and does not require credentials. The one network access is explicit and off by default: reading anchoring transactions from the Stellar ledger by their hash, which is public.

Whether a proof was issued by MailStone is decided against [trust anchors](docs/trust-anchors.md) compiled into the tool. They protect against a forged proof, not against a forged Verifier: check the published `SHA256SUMS.txt`.

- **In scope**: parsing bugs that mis-validate a forged proof, a forged proof attributed to MailStone, a wrong trust anchor, dependency vulnerabilities, code execution from a crafted input, supply-chain integrity of the published binaries.
- **Out of scope**: vulnerabilities in third-party blockchain explorers or TSA authorities, weaknesses in your operating system's WebView component, social-engineering attacks against MailStone customers.

## Supported Versions

Only the latest minor release line receives security updates. Older versions should be upgraded.
