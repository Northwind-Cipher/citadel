---
description: Seal this repository's cryptographic posture into its Citadel evidence log
argument-hint: "[path]"
allowed-tools: Bash(npx --yes github:Northwind-Cipher/citadel:*)
---
If `<path>/.citadel/citadel.json` does not exist, ask the user before running `npx --yes github:Northwind-Cipher/citadel init <path>`. Then run `npx --yes github:Northwind-Cipher/citadel posture <path>` and report the decision, the counts, and the sealed record number. Remind them to commit `.citadel/` (the secret key is gitignored).

Use <path> = `$ARGUMENTS`, or `.` if that is empty.
