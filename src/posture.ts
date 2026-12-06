/**
 * Citadel: seal a BASTION assessment and policy decision into the log.
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { assess, check, loadPolicy, scan, toCbom, VERSION as BASTION_VERSION, DEFAULT_POLICY, type AssessOptions, type Assessment, type CheckResult, type Policy } from "@northwind-cipher/bastion";
import { digest, leafMh, plain, RECORD_TYPE, signEntry, STATEMENT, treeHead, type Entry, type PostureCore } from "./log.js";
import { appendLine, loadKey, paths, readLines, readMeta, recordName, type Paths } from "./store.js";
import { VERSION } from "./version.js";

export interface PostureArtifact {
  readonly type: "citadel.posture.artifact.v1";
  readonly seq: number;
  readonly options: Assessment["options"];
  readonly policy: Policy;
  readonly scanned_files: number;
  readonly findings: ReadonlyArray<{ id: string; algorithm: string; risk: string; usage: string; file: string; line: number; bits?: number; curve?: string; urgent: boolean }>;
  readonly violations: ReadonlyArray<{ rule: string; id: string; algorithm: string; risk: string; file: string; line: number }>;
  readonly waived: ReadonlyArray<{ id: string; reason: string; expires?: string }>;
  readonly expired_waivers: ReadonlyArray<{ reason: string; expires?: string }>;
}

function gitInfo(root: string): { commit: string | null; dirty: boolean | null } {
  try {
    const run = (...a: string[]) => execFileSync("git", a, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    const commit = run("rev-parse", "HEAD");
    const dirty = run("status", "--porcelain", "--", ".", ":(exclude).citadel").length > 0;
    return { commit, dirty };
  } catch { return { commit: null, dirty: null }; }
}

export function resolvePolicy(root: string, file?: string): Policy {
  const p = file ?? (existsSync(join(root, "bastion.policy.json")) ? join(root, "bastion.policy.json") : undefined);
  return { ...DEFAULT_POLICY, ...loadPolicy(p) };
}

export interface Evaluation { assessment: Assessment; result: CheckResult; policy: Policy }

/** Scan and decide, without recording. */
export function evaluate(root: string, o: { policy?: string; assess?: AssessOptions; now?: Date } = {}): Evaluation {
  const assessment = assess(scan(root, { ignore: [".citadel/**"] }), { ...o.assess, now: o.now });
  const policy = resolvePolicy(root, o.policy);
  return { assessment, policy, result: check(assessment, policy, o.now) };
}

export interface Recorded { entry: Entry; artifact: PostureArtifact; evaluation: Evaluation }

export function record(root: string, o: { policy?: string; assess?: AssessOptions; now?: Date } = {}): Recorded {
  const p: Paths = paths(root);
  const meta = readMeta(p);
  const key = loadKey(p);
  if (key.keyId !== meta.key_id) throw new Error(`signing key ${key.keyId} does not match this log's key ${meta.key_id}`);
  const entries = readLines<Entry>(p.log);
  const now = o.now ?? new Date();
  const ev = evaluate(root, o);
  const { assessment: a, result: r, policy } = ev;
  const seq = entries.length + 1;
  const artifact: PostureArtifact = plain({
    type: "citadel.posture.artifact.v1",
    seq,
    options: a.options,
    policy,
    scanned_files: a.scan.scannedFiles,
    findings: a.findings.map((f) => ({ id: f.id, algorithm: f.algorithm, risk: f.risk, usage: f.usage, file: f.file, line: f.line, bits: f.bits, curve: f.curve, urgent: f.urgent })),
    violations: r.violations.map((v) => ({ rule: v.rule, id: v.finding.id, algorithm: v.finding.algorithm, risk: v.finding.risk, file: v.finding.file, line: v.finding.line })),
    waived: r.waived.map((w) => ({ id: w.finding.id, reason: w.waiver.reason, expires: w.waiver.expires })),
    expired_waivers: r.expiredWaivers.map((w) => ({ reason: w.reason, expires: w.expires })),
  });
  const cbom = plain(toCbom(a, { name: meta.name, serial: `urn:uuid:00000000-0000-4000-8000-${String(seq).padStart(12, "0")}` }));
  const s = a.summary;
  const core: PostureCore = {
    v: 1, type: RECORD_TYPE, log_id: meta.log_id, seq, issued_at: now.toISOString(),
    prev: entries.length ? leafMh(entries[entries.length - 1]!) : null,
    subject: { name: meta.name, ...gitInfo(p.root) },
    tools: { bastion: BASTION_VERSION, citadel: VERSION },
    summary: { critical: s.critical, high: s.high, medium: s.medium, low: s.low, none: s.none, total: s.total, quantumVulnerable: s.quantumVulnerable, urgent: s.urgent },
    decision: { passed: r.passed, violations: r.violations.length, waived: r.waived.length, expired_waivers: r.expiredWaivers.length, fail_on: policy.failOn ?? "high", policy_digest: digest(policy) },
    artifact_digest: digest(artifact),
    cbom_digest: digest(cbom),
    statement: STATEMENT,
  };
  const entry = signEntry(core, key);
  writeFileSync(join(p.records, `${recordName(seq)}.json`), JSON.stringify(artifact, null, 2) + "\n");
  writeFileSync(join(p.records, `${recordName(seq)}.cbom.json`), JSON.stringify(cbom, null, 2) + "\n");
  appendLine(p.log, entry);
  writeFileSync(p.sth, JSON.stringify(treeHead(meta.log_id, [...entries, entry], key, now), null, 2) + "\n");
  return { entry, artifact, evaluation: ev };
}

export const readArtifact = (p: Paths, seq: number): unknown => JSON.parse(readFileSync(join(p.records, `${recordName(seq)}.json`), "utf8"));
export const readCbom = (p: Paths, seq: number): unknown => JSON.parse(readFileSync(join(p.records, `${recordName(seq)}.cbom.json`), "utf8"));
