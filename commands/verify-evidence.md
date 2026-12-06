---
description: Verify a Citadel log or evidence bundle offline
argument-hint: "[path or bundle.json] [--pin fingerprint]"
allowed-tools: Bash(npx --yes github:Northwind-Cipher/citadel:*)
---
Run `npx --yes github:Northwind-Cipher/citadel verify $ARGUMENTS` (default `.`) and explain each check in plain words: what passed, what failed and what that means. If key trust is self-asserted, explain why pinning the fingerprint matters.
