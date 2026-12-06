# Citadel

**Cryptographic posture as evidence.** By [NorthWind Cipher](https://northwind-cipher.netlify.app/).

Citadel runs [BASTION](https://github.com/Northwind-Cipher/bastion) on a repository, applies your cryptography policy, and seals the result into an append-only evidence log in `.citadel/`:

- every record is signed with **ML-DSA-65 and Ed25519**, and both must verify;
- records are hash-chained and committed to an **RFC 6962 Merkle tree** whose signed head covers the whole log;
- each record carries the commit, the counts, the decision and digests of the full assessment and the CycloneDX 1.6 CBOM, which are stored beside it;
- anyone can verify it **offline**: a whole log, or one record exported as a bundle with its inclusion proof.

It is built on the open [cool-nwc](https://www.npmjs.com/package/cool-nwc) evidence core.

> **What it proves and what it does not.** A record proves what was scanned, what was found and what was decided, and that no record was altered or removed afterwards. It does not prove that the scan found everything. Citadel does not enforce anything at runtime. It is evidence for engineers and auditors, not a compliance certification. Status: early release (0.1).

## Quick start

```sh
npm install -g github:Northwind-Cipher/citadel     # Node 24.7+
citadel init                  # creates .citadel/ and a signing key (gitignored)
citadel posture               # scan, decide, seal record 1
git add .citadel && git commit -m "citadel: posture record"
citadel verify                # signatures, chain, artifacts, tree head
```

## Commands

| Command | |
|---|---|
| `citadel init [path]` | Create `.citadel/` and a hybrid signing key. `--key-id`, `--name` |
| `citadel posture [path]` | Scan with BASTION, apply the policy, seal a record. `--policy <file>` |
| `citadel gate [path]` | For CI. Seals a record when a key is available, otherwise decides only. Exit 1 when the policy fails. Refuses to append to a log that does not verify. |
| `citadel verify [path \| bundle.json]` | Offline verification. `--pin <fingerprint>` or `--trust <directory.json>` makes trust independent of the repository. `--json` |
| `citadel history [path]` | Records over time. `--since <old-sth.json>` proves the log only grew since that tree head. |
| `citadel export [path] --seq <n> -o bundle.json` | One record, its assessment, CBOM and inclusion proof. |
| `citadel report [path] -o posture.html` | Posture history page. |
| `citadel key fingerprint` | The fingerprint to publish for verifiers. |
| `citadel key export` | The secret, for the `CITADEL_SIGNING_KEY` CI secret. |

Policy is BASTION's: `bastion.policy.json` in the repository (retired algorithms, `failOn`, expiring waivers).

## Layout

```
.citadel/
  citadel.json          log id, key id, name
  directory.json        public keys
  log.jsonl             one signed entry per line
  sth.json              signed tree head
  records/000001.json   full assessment, policy, decision
  records/000001.cbom.json
  key.secret.json       signing key: gitignored, never commit
```

## Trust

By default `verify` takes the public key from `.citadel/directory.json`, which only shows that the log is self-consistent. Whoever controls the repository could replace the key and re-sign everything. Publish the fingerprint (`citadel key fingerprint`) somewhere else, such as your security page, an auditor's records or a release note. Verifiers then use `--pin`. To show the log was not rewritten, keep an old `sth.json` and run `citadel history --since old-sth.json`.

## GitHub Action

```yaml
- uses: Northwind-Cipher/citadel@main
  with:
    signing-key: ${{ secrets.CITADEL_SIGNING_KEY }}   # omit on pull requests from forks: decides without sealing
    bundle: citadel-bundle.json
- run: |
    git add .citadel && git commit -m "citadel: posture record" && git push
```

## Claude Code plugin

This repository is a Claude Code plugin: the `citadel` skill plus `/posture` and `/verify-evidence`.

```
/plugin marketplace add Northwind-Cipher/claude-plugins
/plugin install citadel@northwind-cipher
```

## Citadel Enterprise

Organisation roll-up across repositories, a dashboard, and policy packs are in Citadel Enterprise. Contact NorthWind Cipher.

## Licence

[Business Source License 1.1](LICENSE). Free for development, testing, evaluation, education, personal projects and open-source repositories. Production use by a business needs a commercial licence from NorthWind Cipher. Converts to Apache 2.0 on 2030-12-07 for this version.
