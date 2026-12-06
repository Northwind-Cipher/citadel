---
name: citadel
description: Use when the user wants tamper-evident evidence of a repository's cryptographic posture, an audit trail of post-quantum readiness over time, a CI gate that records its decisions, or to verify a Citadel log or evidence bundle (.citadel/, citadel bundle JSON).
---

# Citadel: cryptographic posture as evidence

Citadel runs BASTION, applies the policy, and seals the result as a record signed with ML-DSA-65 and Ed25519 (both must verify), chained and committed to an RFC 6962 Merkle log in `.citadel/`. Anyone can verify it offline.

Run it with `npx --yes github:Northwind-Cipher/citadel <command>` (Node 24.7 or later).

| Command | Use |
|---|---|
| `citadel init` | Create `.citadel/` and a signing key. The secret stays gitignored. |
| `citadel posture` | Scan, decide, seal a record. |
| `citadel gate` | CI: seal if a key is available, exit 1 when the policy fails. |
| `citadel verify [--pin <fingerprint>]` | Check every signature, the chain, artifacts and the tree head. Also takes a bundle file. |
| `citadel history [--since old-sth.json]` | Records over time; `--since` proves the log only grew. |
| `citadel export --seq <n> -o bundle.json` | One record with its inclusion proof, for an auditor. |
| `citadel report -o posture.html` | Posture history page. |
| `citadel key fingerprint` / `key export` | Fingerprint to publish; secret for `CITADEL_SIGNING_KEY`. |

## Rules

- Never print, commit or paste `.citadel/key.secret.json` or the output of `citadel key export` anywhere except into a CI secret the user is setting up.
- Say exactly what the evidence proves: what was scanned, found and decided, and that records were not altered or removed. It does not prove the scan was complete, and Citadel does not enforce anything at runtime. Do not call it a compliance certification.
- When verification reports `key trust: self-asserted`, tell the user to pin the fingerprint through a separate channel.
- Licence: BUSL-1.1. Free for development, evaluation, personal and open-source use; production use by a business needs a NorthWind Cipher licence.
