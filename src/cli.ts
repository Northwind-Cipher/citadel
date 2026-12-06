#!/usr/bin/env node
/**
 * Citadel CLI. Copyright (c) 2026 NorthWind Cipher Private Limited. SPDX-License-Identifier: BUSL-1.1
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import type { KeyDirectory, STH } from "cool-nwc";
import { fingerprint, type Entry } from "./log.js";
import { evaluate, record } from "./posture.js";
import { postureReport } from "./report.js";
import { hasKey, init, KEY_ENV, loadKey, paths, readLines, readMeta, serializeKey } from "./store.js";
import { exportBundle, verifyAppendOnly, verifyBundle, verifyLog, type Bundle, type TrustOptions, type Verdict } from "./verify.js";
import { VERSION } from "./version.js";

const HELP = `Citadel ${VERSION}: cryptographic posture as evidence.

Seals each BASTION assessment and policy decision into a hybrid post-quantum signed (ML-DSA-65 + Ed25519),
append-only log in .citadel/, verifiable offline by anyone. Citadel records and proves; it does not enforce
anything at runtime.

Usage: citadel <command> [path] [options]

Commands
  init [path]                   create .citadel/ and a signing key (the key is gitignored)
  posture [path]                scan, decide, and seal a record        --policy <file>
  gate [path]                   CI: seal a record if a key is available; exit 1 if the policy fails
  verify [path | bundle.json]   verify signatures, chain, artifacts and tree head   --pin <fingerprint>  --trust <directory.json>
  history [path]                list sealed records    --since <old-sth.json> proves the log only grew since then
  export [path]                 evidence bundle for one record   --seq <n>  -o <bundle.json>
  report [path]                 posture history as HTML           -o <file.html>
  key fingerprint|export [path] the key fingerprint to pin, or the secret for ${KEY_ENV} in CI

Exit codes: 0 ok · 1 policy failed or verification failed · 2 usage error
Licence: BUSL-1.1. Free for development, evaluation and open-source projects; production use needs a NorthWind Cipher licence.`;

interface Args { _: string[]; f: Record<string, string | boolean> }
function parse(argv: string[]): Args {
  const a: Args = { _: [], f: {} };
  const bool = new Set(["help", "version", "json"]);
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i]!;
    if (t === "-o") { a.f.out = argv[++i] ?? ""; continue; }
    if (t.startsWith("--")) { const [k, v] = t.slice(2).split("=", 2) as [string, string | undefined]; a.f[k] = v ?? (bool.has(k) ? true : argv[++i] ?? ""); }
    else a._.push(t);
  }
  return a;
}
const str = (v: string | boolean | undefined) => (typeof v === "string" && v ? v : undefined);

export interface CliIO { log?: (s: string) => void; err?: (s: string) => void; now?: Date }

function trust(a: Args): TrustOptions {
  return { fingerprints: str(a.f.pin)?.split(","), directory: str(a.f.trust) ? (JSON.parse(readFileSync(str(a.f.trust)!, "utf8")) as KeyDirectory) : undefined };
}

function printVerdict(v: Verdict, log: (s: string) => void): void {
  log(`${v.ok ? "✓ Verified" : "✕ Verification failed"} · ${v.entries} record${v.entries === 1 ? "" : "s"} · key trust: ${v.trust}`);
  for (const c of v.checks) log(`  ${c.ok ? "✓" : "✕"} ${c.name}: ${c.detail}`);
  for (const k of v.keys) log(`  key ${k.keyId} fingerprint ${k.fingerprint}`);
  if (v.trust === "self-asserted") log("  The key was taken from the evidence itself. Pass --pin <fingerprint> obtained separately to make the check independent.");
}

export async function main(argv = process.argv.slice(2), io: CliIO = {}): Promise<number> {
  const log = io.log ?? ((s: string) => process.stdout.write(s + "\n"));
  const err = io.err ?? ((s: string) => process.stderr.write(s + "\n"));
  const a = parse(argv);
  if (a.f.version) { log(VERSION); return 0; }
  const cmd = a._[0];
  if (!cmd || a.f.help) { log(HELP); return a.f.help ? 0 : 2; }
  const emit = (text: string) => { const o = str(a.f.out); if (o) { writeFileSync(o, text); err(`wrote ${o}`); } else log(text); };

  switch (cmd) {
    case "init": {
      const root = a._[1] ?? ".";
      const r = init(root, { keyId: str(a.f["key-id"]), name: str(a.f.name), now: io.now });
      if (!r.created) { log(`Citadel log already exists (${r.meta.log_id}).`); return 0; }
      log(`Created .citadel/ for ${r.meta.name}\n  log      ${r.meta.log_id}\n  key      ${r.key.keyId}  fingerprint ${fingerprint(r.key.directoryEntry)}\n  secret   .citadel/key.secret.json (gitignored; never commit it)\n\nNext: commit .citadel/, store \`citadel key export\` as the ${KEY_ENV} secret in CI, and publish the fingerprint where verifiers can find it.`);
      return 0;
    }
    case "posture":
    case "gate": {
      const root = a._[1] ?? ".";
      const p = paths(root);
      const opts = { policy: str(a.f.policy), now: io.now };
      const canRecord = existsSync(p.meta) && hasKey(p);
      if (cmd === "posture" && !canRecord) { err(existsSync(p.meta) ? `no signing key: set ${KEY_ENV} or restore .citadel/key.secret.json` : "no Citadel log here: run `citadel init`"); return 2; }
      if (canRecord) {
        const pre = readLines<Entry>(p.log).length ? verifyLog(root) : undefined;
        if (pre && !pre.ok) { printVerdict(pre, err); err("Refusing to append to a log that does not verify."); return 1; }
      }
      const r = canRecord ? record(root, opts) : undefined;
      const ev = r?.evaluation ?? evaluate(root, opts);
      const s = ev.assessment.summary;
      log(`${ev.result.passed ? "✓ Policy passed" : "✕ Policy failed"} · ${s.total} findings: ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low · ${s.urgent} urgent`);
      for (const v of ev.result.violations.slice(0, 20)) log(`  ${v.rule === "retired" ? "retired " : v.finding.risk.padEnd(8)} ${v.finding.info.name.padEnd(20)} ${v.finding.file}:${v.finding.line}`);
      if (ev.result.violations.length > 20) log(`  … ${ev.result.violations.length - 20} more`);
      log(r ? `Sealed record ${r.entry.core.seq} (${r.entry.core.subject.commit?.slice(0, 10) ?? "no commit"}) · signed ML-DSA-65 + Ed25519 · commit .citadel/ to keep it` : "Not sealed: no Citadel log or signing key here (decision only).");
      return cmd === "gate" && !ev.result.passed ? 1 : 0;
    }
    case "verify": {
      const target = a._[1] ?? ".";
      const v = target.endsWith(".json") && existsSync(target) ? verifyBundle(JSON.parse(readFileSync(target, "utf8")) as Bundle, trust(a)) : verifyLog(target, trust(a));
      if (a.f.json) log(JSON.stringify(v, null, 2)); else printVerdict(v, log);
      return v.ok ? 0 : 1;
    }
    case "history": {
      const root = a._[1] ?? ".";
      const p = paths(root);
      const meta = readMeta(p);
      const entries = readLines<Entry>(p.log);
      if (a.f.json) { log(JSON.stringify(entries.map((e) => e.core), null, 2)); }
      else {
        log(`${meta.name} · ${meta.log_id} · ${entries.length} records`);
        for (const e of entries) { const c = e.core; log(`  #${String(c.seq).padEnd(4)} ${c.issued_at.slice(0, 16).replace("T", " ")}  ${(c.subject.commit?.slice(0, 10) ?? "–").padEnd(10)}  ${c.decision.passed ? "pass" : "FAIL"}  ${String(c.summary.critical).padStart(3)} crit ${String(c.summary.high).padStart(3)} high ${String(c.summary.urgent).padStart(3)} urgent`); }
      }
      const since = str(a.f.since);
      if (since) {
        const c = verifyAppendOnly(root, JSON.parse(readFileSync(since, "utf8")) as STH, trust(a));
        log(`${c.ok ? "✓" : "✕"} ${c.name}: ${c.detail}`);
        return c.ok ? 0 : 1;
      }
      return 0;
    }
    case "export": {
      const seq = str(a.f.seq) ? Number(a.f.seq) : undefined;
      emit(JSON.stringify(exportBundle(a._[1] ?? ".", seq), null, 2));
      return 0;
    }
    case "report": {
      const root = a._[1] ?? ".";
      const p = paths(root);
      emit(postureReport(readMeta(p).name, readLines<Entry>(p.log), verifyLog(root, trust(a))));
      return 0;
    }
    case "key": {
      const sub = a._[1];
      const p = paths(a._[2] ?? ".");
      if (sub === "fingerprint") {
        const dir = JSON.parse(readFileSync(p.directory, "utf8")) as KeyDirectory;
        for (const [id, e] of Object.entries(dir)) log(`${id} ${fingerprint(e)}`);
        return 0;
      }
      if (sub === "export") { log(Buffer.from(serializeKey(loadKey(p))).toString("base64")); err(`This is the secret signing key. Store it only as the ${KEY_ENV} CI secret.`); return 0; }
      err("usage: citadel key fingerprint|export [path]");
      return 2;
    }
    default:
      err(`unknown command: ${cmd}\n\n${HELP}`);
      return 2;
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href || process.argv[1]?.endsWith("citadel")) {
  main().then((c) => { process.exitCode = c; }, (e: Error) => { process.stderr.write(`citadel: ${e.message}\n`); process.exitCode = 2; });
}
