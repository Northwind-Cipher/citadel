/**
 * Citadel: offline verification. Trusts nothing but the bytes and, optionally, a key pinned out of band.
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { KeyDirectory, Multihash, STH } from "cool-nwc";
import {
  checkConsistency, checkInclusion, digest, fingerprint, leafMh, proveConsistency, proveInclusion, RECORD_TYPE, rootOf, verifyEntrySignature, verifyTreeHead, type Entry,
} from "./log.js";
import { paths, readDirectory, readLines, readMeta, recordName } from "./store.js";

export interface Check { readonly name: string; readonly ok: boolean; readonly detail: string }
export interface Verdict {
  readonly ok: boolean;
  /** "pinned" when the key matched a fingerprint or directory supplied by the verifier; otherwise "self-asserted". */
  readonly trust: "pinned" | "self-asserted";
  readonly keys: ReadonlyArray<{ keyId: string; fingerprint: string }>;
  readonly checks: readonly Check[];
  readonly entries: number;
}

export interface TrustOptions {
  /** Fingerprints (from `citadel key fingerprint`) the verifier already trusts. */
  readonly fingerprints?: readonly string[];
  /** A key directory the verifier already trusts (replaces the one carried with the evidence). */
  readonly directory?: KeyDirectory;
}

function trustDirectory(carried: KeyDirectory, t: TrustOptions, checks: Check[]): { dir: KeyDirectory; trust: Verdict["trust"] } {
  if (t.directory) {
    const mismatch = Object.entries(carried).filter(([id, e]) => t.directory![id] && fingerprint(t.directory![id]!) !== fingerprint(e));
    checks.push({ name: "trusted directory", ok: mismatch.length === 0, detail: mismatch.length ? `carried keys differ from the trusted directory: ${mismatch.map(([id]) => id).join(", ")}` : "using the directory you supplied" });
    return { dir: t.directory, trust: "pinned" };
  }
  if (t.fingerprints?.length) {
    const wanted = new Set(t.fingerprints.map((f) => f.toLowerCase()));
    const dir = Object.fromEntries(Object.entries(carried).filter(([, e]) => wanted.has(fingerprint(e))));
    checks.push({ name: "pinned key", ok: Object.keys(dir).length > 0, detail: Object.keys(dir).length ? `matched ${Object.keys(dir).join(", ")}` : "no carried key matches the pinned fingerprint" });
    return { dir, trust: "pinned" };
  }
  return { dir: carried, trust: "self-asserted" };
}

const keysOf = (d: KeyDirectory) => Object.entries(d).map(([keyId, e]) => ({ keyId, fingerprint: fingerprint(e) }));

/** Verify a whole log directory: every signature, the hash chain, artifacts, and the signed tree head. */
export function verifyLog(root: string, t: TrustOptions = {}): Verdict {
  const p = paths(root);
  const checks: Check[] = [];
  const meta = readMeta(p);
  const carried = readDirectory(p);
  const { dir, trust } = trustDirectory(carried, t, checks);
  const entries = readLines<Entry>(p.log);
  const bad = (name: string, detail: string) => checks.push({ name, ok: false, detail });

  let sigFail = 0, chainFail = 0, artFail = 0;
  entries.forEach((e, i) => {
    const seq = i + 1;
    const s = verifyEntrySignature(e, dir);
    if (!s.ok) { sigFail++; bad(`entry ${seq} signature`, s.detail); }
    if (e.core.type !== RECORD_TYPE || e.core.v !== 1) { chainFail++; bad(`entry ${seq} type`, `${e.core.type} v${e.core.v}`); }
    if (e.core.seq !== seq) { chainFail++; bad(`entry ${seq} sequence`, `says ${e.core.seq}`); }
    if (e.core.log_id !== meta.log_id) { chainFail++; bad(`entry ${seq} log id`, e.core.log_id); }
    const prev = i ? leafMh(entries[i - 1]!) : null;
    if (e.core.prev !== prev) { chainFail++; bad(`entry ${seq} chain`, "previous-entry hash does not match: an entry was removed, reordered or edited"); }
    if (i && Date.parse(e.core.issued_at) < Date.parse(entries[i - 1]!.core.issued_at)) checks.push({ name: `entry ${seq} time`, ok: true, detail: "issued before the previous entry (informational)" });
    const art = join(p.records, `${recordName(seq)}.json`), cb = join(p.records, `${recordName(seq)}.cbom.json`);
    if (!existsSync(art) || digest(JSON.parse(readFileSync(art, "utf8"))) !== e.core.artifact_digest) { artFail++; bad(`entry ${seq} artifact`, existsSync(art) ? "artifact does not match its signed digest" : "artifact missing"); }
    if (!existsSync(cb) || digest(JSON.parse(readFileSync(cb, "utf8"))) !== e.core.cbom_digest) { artFail++; bad(`entry ${seq} CBOM`, existsSync(cb) ? "CBOM does not match its signed digest" : "CBOM missing"); }
  });
  checks.unshift(
    { name: "entry signatures", ok: sigFail === 0, detail: `${entries.length - sigFail}/${entries.length} verify (ML-DSA-65 and Ed25519 both required)` },
    { name: "hash chain", ok: chainFail === 0, detail: chainFail ? `${chainFail} problems` : `${entries.length} entries linked in order` },
    { name: "artifacts", ok: artFail === 0, detail: artFail ? `${artFail} problems` : "every assessment and CBOM matches its signed digest" },
  );
  if (existsSync(p.sth)) {
    const sth = JSON.parse(readFileSync(p.sth, "utf8")) as STH;
    const sig = verifyTreeHead(sth, dir);
    const root = rootOf(entries);
    checks.push({ name: "tree head signature", ok: sig.ok, detail: sig.detail });
    checks.push({ name: "tree head covers the log", ok: sth.tree_size === entries.length && sth.root_hash === root && sth.log_id === meta.log_id, detail: sth.tree_size === entries.length ? (sth.root_hash === root ? `size ${sth.tree_size}, root ${root.slice(10, 26)}…` : "root does not match the entries") : `tree head covers ${sth.tree_size} entries, log has ${entries.length}` });
  } else checks.push({ name: "tree head", ok: entries.length === 0, detail: "sth.json missing" });
  return { ok: checks.every((c) => c.ok), trust, keys: keysOf(carried), checks, entries: entries.length };
}

/** Prove the current log extends an older tree head (append-only). */
export function verifyAppendOnly(root: string, older: STH, t: TrustOptions = {}): Check {
  const p = paths(root);
  const { dir } = trustDirectory(readDirectory(p), t, []);
  const entries = readLines<Entry>(p.log);
  if (!verifyTreeHead(older, dir).ok) return { name: "append-only", ok: false, detail: "the older tree head's signature does not verify" };
  if (older.tree_size > entries.length) return { name: "append-only", ok: false, detail: `older tree head has ${older.tree_size} entries, the log now has ${entries.length}` };
  const proof = proveConsistency(entries, older.tree_size);
  const ok = older.tree_size === 0 || checkConsistency(older.tree_size, entries.length, older.root_hash, rootOf(entries), proof);
  return { name: "append-only", ok, detail: ok ? `entries 1-${older.tree_size} are unchanged; ${entries.length - older.tree_size} appended since ${older.timestamp.slice(0, 10)}` : "the log was rewritten since that tree head" };
}

export interface Bundle {
  readonly format: "citadel.bundle.v1";
  readonly directory: KeyDirectory;
  readonly sth: STH;
  readonly entry: Entry;
  readonly leaf_index: number;
  readonly inclusion: readonly Multihash[];
  readonly artifact: unknown;
  readonly cbom: unknown;
  readonly statement: string;
}

export function exportBundle(root: string, seq?: number): Bundle {
  const p = paths(root);
  const entries = readLines<Entry>(p.log);
  if (!entries.length) throw new Error("the log is empty: run `citadel posture` first");
  const n = seq ?? entries.length;
  if (n < 1 || n > entries.length) throw new Error(`no entry ${n}; the log has ${entries.length}`);
  const sth = JSON.parse(readFileSync(p.sth, "utf8")) as STH;
  const entry = entries[n - 1]!;
  return {
    format: "citadel.bundle.v1",
    directory: readDirectory(p),
    sth,
    entry,
    leaf_index: n - 1,
    inclusion: proveInclusion(entries.slice(0, sth.tree_size), n - 1),
    artifact: JSON.parse(readFileSync(join(p.records, `${recordName(n)}.json`), "utf8")),
    cbom: JSON.parse(readFileSync(join(p.records, `${recordName(n)}.cbom.json`), "utf8")),
    statement: entry.core.statement,
  };
}

/** Verify a single exported entry: its signature, its artifacts, and its inclusion under a signed tree head. */
export function verifyBundle(b: Bundle, t: TrustOptions = {}): Verdict {
  const checks: Check[] = [];
  if (b.format !== "citadel.bundle.v1") return { ok: false, trust: "self-asserted", keys: [], checks: [{ name: "format", ok: false, detail: String(b.format) }], entries: 0 };
  const { dir, trust } = trustDirectory(b.directory, t, checks);
  const s = verifyEntrySignature(b.entry, dir);
  checks.push({ name: "entry signature", ok: s.ok, detail: s.detail });
  checks.push({ name: "assessment", ok: digest(b.artifact) === b.entry.core.artifact_digest, detail: "matches the signed digest" });
  checks.push({ name: "CBOM", ok: digest(b.cbom) === b.entry.core.cbom_digest, detail: "matches the signed digest" });
  const h = verifyTreeHead(b.sth, dir);
  checks.push({ name: "tree head signature", ok: h.ok, detail: h.detail });
  const inc = checkInclusion(b.entry, b.leaf_index, b.sth.tree_size, b.inclusion, b.sth.root_hash);
  checks.push({ name: "inclusion", ok: inc && b.sth.log_id === b.entry.core.log_id, detail: inc ? `entry ${b.leaf_index + 1} of ${b.sth.tree_size} under root ${b.sth.root_hash.slice(10, 26)}…` : "the entry is not in the signed tree" });
  for (const c of checks) if (!c.ok && c.name === "assessment") (c as { detail: string }).detail = "does not match the signed digest";
  for (const c of checks) if (!c.ok && c.name === "CBOM") (c as { detail: string }).detail = "does not match the signed digest";
  return { ok: checks.every((c) => c.ok), trust, keys: keysOf(b.directory), checks, entries: 1 };
}
