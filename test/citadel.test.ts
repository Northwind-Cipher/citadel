import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { generateKeypair, type STH } from "cool-nwc";
import { exportBundle, fingerprint, init, KEY_ENV, paths, readLines, record, serializeKey, signEntry, verifyAppendOnly, verifyBundle, verifyLog, type Entry } from "../src/index.js";
import { main } from "../src/cli.js";

const T = (d: number) => new Date(Date.UTC(2026, 11, d));
const git = (cwd: string, ...a: string[]) => execFileSync("git", a, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();

function repo(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "citadel-"));
  for (const [rel, body] of Object.entries(files)) { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), body); }
  git(root, "init", "-q", "-b", "main"); git(root, "config", "user.email", "ci@example.invalid"); git(root, "config", "user.name", "ci");
  git(root, "add", "."); git(root, "commit", "-qm", "init");
  return root;
}
const WEAK = { "src/a.ts": 'import { createHash } from "node:crypto";\nexport const h = createHash("md5");\nexport const k = createHash("sha256");\n' };

/** Three records: weak, still weak, fixed. */
function history(): string {
  const root = repo(WEAK);
  init(root, { keyId: "test-key", now: T(1) });
  record(root, { now: T(1) });
  record(root, { now: T(2) });
  writeFileSync(join(root, "src/a.ts"), 'import { createHash } from "node:crypto";\nexport const h = createHash("sha256");\n');
  git(root, "commit", "-qam", "fix md5");
  record(root, { now: T(3) });
  return root;
}
const p = (root: string) => paths(root);
const rewrite = (file: string, fn: (s: string) => string) => writeFileSync(file, fn(readFileSync(file, "utf8")));
const failed = (v: ReturnType<typeof verifyLog>) => v.checks.filter((c) => !c.ok).map((c) => c.name);

test("init: key gitignored, public directory and empty log", () => {
  const root = repo(WEAK);
  const r = init(root, { keyId: "k1" });
  assert.equal(r.created, true);
  assert.match(readFileSync(join(root, ".citadel/.gitignore"), "utf8"), /key\.secret\.json/);
  git(root, "add", "-A");
  const staged = git(root, "diff", "--cached", "--name-only");
  assert.ok(staged.includes(".citadel/directory.json") && !staged.includes("key.secret"), staged);
  assert.equal(init(root).created, false, "idempotent");
});

test("posture: sealed records chain, carry the commit and decision, and verify", () => {
  const root = history();
  const es = readLines<Entry>(p(root).log);
  assert.equal(es.length, 3);
  assert.equal(es[0]!.core.prev, null);
  assert.equal(es[0]!.core.decision.passed, false);
  assert.equal(es[2]!.core.decision.passed, true);
  assert.equal(es[2]!.core.subject.commit, git(root, "rev-parse", "HEAD"));
  assert.equal(es[2]!.core.subject.dirty, false, ".citadel/ changes do not count as dirty");
  assert.equal(es[0]!.signature.alg, "ml-dsa-65+ed25519");
  assert.match(es[0]!.core.statement, /does not enforce anything at runtime/);
  const v = verifyLog(root);
  assert.equal(v.ok, true, JSON.stringify(v.checks, null, 2));
  assert.equal(v.trust, "self-asserted");
  const art = JSON.parse(readFileSync(join(root, ".citadel/records/000001.json"), "utf8"));
  assert.ok(art.findings.some((f: { algorithm: string }) => f.algorithm === "md5"));
  assert.equal(JSON.parse(readFileSync(join(root, ".citadel/records/000001.cbom.json"), "utf8")).specVersion, "1.6");
});

test("tamper: edited artifact, edited record, removed or reordered entries, foreign signature", () => {
  let root = history();
  rewrite(join(root, ".citadel/records/000001.json"), (s) => s.replace('"md5"', '"sha256"'));
  assert.deepEqual(failed(verifyLog(root)), ["artifacts", "entry 1 artifact"]);

  root = history();
  rewrite(p(root).log, (s) => s.replace('"passed":false', '"passed":true'));
  const v = verifyLog(root);
  assert.ok(failed(v).includes("entry signatures") && failed(v).includes("tree head covers the log"), JSON.stringify(failed(v)));

  root = history();
  rewrite(p(root).log, (s) => { const l = s.trim().split("\n"); return [l[0], l[2]].join("\n") + "\n"; });
  assert.ok(failed(verifyLog(root)).includes("hash chain"));

  root = history();
  rewrite(p(root).log, (s) => { const l = s.trim().split("\n"); return [l[1], l[0], l[2]].join("\n") + "\n"; });
  assert.ok(failed(verifyLog(root)).includes("hash chain"));

  root = history();
  const es = readLines<Entry>(p(root).log);
  const forged = signEntry({ ...es[2]!.core, summary: { ...es[2]!.core.summary, critical: 0 } }, generateKeypair("test-key"));
  rewrite(p(root).log, (s) => s.trim().split("\n").slice(0, 2).concat(JSON.stringify(forged)).join("\n") + "\n");
  assert.match(verifyLog(root).checks.find((c) => c.name === "entry 3 signature")!.detail, /ML-DSA-65 FAILED, Ed25519 FAILED/);
});

test("trust: pinned fingerprint or directory", () => {
  const root = history();
  const dir = JSON.parse(readFileSync(p(root).directory, "utf8"));
  const fp = fingerprint(dir["test-key"]);
  assert.equal(verifyLog(root, { fingerprints: [fp] }).trust, "pinned");
  assert.equal(verifyLog(root, { fingerprints: [fp] }).ok, true);
  assert.equal(verifyLog(root, { fingerprints: ["0".repeat(32)] }).ok, false);
  // Attacker swaps the carried key and re-signs everything: self-asserted passes, pinned fails.
  const other = repo(WEAK);
  init(other, { keyId: "test-key" });
  const evil = history();
  rmSync(join(evil, ".citadel"), { recursive: true });
  init(evil, { keyId: "test-key" }); record(evil);
  assert.equal(verifyLog(evil).ok, true);
  assert.equal(verifyLog(evil, { fingerprints: [fp] }).ok, false);
  assert.equal(verifyLog(evil, { directory: dir }).ok, false);
});

test("bundle: one record proves itself under the signed tree head", () => {
  const root = history();
  const b = exportBundle(root, 1);
  assert.equal(b.inclusion.length, 2);
  assert.equal(verifyBundle(b).ok, true);
  assert.equal(verifyBundle(JSON.parse(JSON.stringify({ ...b, artifact: { ...(b.artifact as object), findings: [] } }))).ok, false);
  const moved = verifyBundle({ ...b, leaf_index: 1 });
  assert.equal(moved.checks.find((c) => c.name === "inclusion")!.ok, false);
});

test("append-only: an old tree head is a prefix; a rewritten log is caught", () => {
  const root = repo(WEAK);
  init(root, { keyId: "test-key" });
  record(root, { now: T(1) }); record(root, { now: T(2) });
  const old = JSON.parse(readFileSync(p(root).sth, "utf8")) as STH;
  record(root, { now: T(3) });
  assert.equal(verifyAppendOnly(root, old).ok, true);
  // Rewrite history: drop the log and re-record with the same key
  const key = readFileSync(p(root).key, "utf8");
  writeFileSync(p(root).log, "");
  process.env[KEY_ENV] = key;
  try { record(root, { now: T(4) }); record(root, { now: T(5) }); record(root, { now: T(6) }); } finally { delete process.env[KEY_ENV]; }
  assert.equal(verifyLog(root).checks.find((c) => c.name === "artifacts")!.ok, true);
  assert.match(verifyAppendOnly(root, old).detail, /rewritten/);
});

test("cli: init, gate, verify, history, export, report, key", async () => {
  const root = repo(WEAK);
  const out: string[] = [], errs: string[] = [];
  const io = { log: (s: string) => out.push(s), err: (s: string) => errs.push(s) };
  assert.equal(await main(["gate", root], io), 1, "fails without a log too (decision only)");
  assert.match(out.join("\n"), /Not sealed/);
  assert.equal(await main(["init", root, "--key-id", "ci"], io), 0);
  assert.equal(await main(["gate", root], io), 1);
  assert.match(out.join("\n"), /Sealed record 1/);
  writeFileSync(join(root, "src/a.ts"), 'createHash("sha256");\n');
  assert.equal(await main(["gate", root], io), 0);
  out.length = 0;
  assert.equal(await main(["verify", root], io), 0);
  assert.match(out.join("\n"), /✓ Verified · 2 records · key trust: self-asserted/);
  const fp = (await (async () => { out.length = 0; await main(["key", "fingerprint", root], io); return out[0]!.split(" ")[1]!; })());
  assert.equal(await main(["verify", root, "--pin", fp], io), 0);
  const bundle = join(root, "b.json");
  assert.equal(await main(["export", root, "--seq", "1", "-o", bundle], io), 0);
  assert.equal(await main(["verify", bundle, "--pin", fp], io), 0);
  const html = join(root, "r.html");
  assert.equal(await main(["report", root, "-o", html], io), 0);
  const page = readFileSync(html, "utf8");
  assert.match(page, /does not enforce anything at runtime/);
  assert.ok(!/<script/i.test(page));
  // CI: the key comes from the environment
  out.length = 0;
  await main(["key", "export", root], io);
  const secret = out[0]!;
  rmSync(p(root).key);
  assert.equal(await main(["posture", root], io), 2, "no key, posture refuses");
  process.env[KEY_ENV] = secret;
  try { assert.equal(await main(["posture", root], io), 0); } finally { delete process.env[KEY_ENV]; }
  // A tampered log is not appended to
  rewrite(p(root).log, (s) => s.replace('"passed":false', '"passed":true'));
  process.env[KEY_ENV] = secret;
  try { assert.equal(await main(["gate", root], io), 1); } finally { delete process.env[KEY_ENV]; }
  assert.match(errs.join("\n"), /Refusing to append/);
  assert.equal(readLines<Entry>(p(root).log).length, 3);
  assert.equal(serializeKey(generateKeypair("x")).includes("mlDsaSecret"), true);
});
