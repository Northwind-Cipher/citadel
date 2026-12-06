/**
 * Citadel: the evidence log. Entries are hybrid-signed (ML-DSA-65 + Ed25519, both must verify) and committed
 * to an RFC 6962 Merkle tree whose head is signed too. Built on the open cool-nwc evidence core.
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 */
import {
  canonicalCbor, consistencyProof, hybridSign, hybridVerify, inclusionProof, leafHash, merkleRoot, mhSha256, multihashDigest, multihashFromDigest,
  verifyConsistency, verifyInclusion, type DirectoryEntry, type KeyDirectory, type KeyPair, type Multihash, type SignatureBlock, type STH, type STHCore,
} from "cool-nwc";
import type { Risk } from "@northwind-cipher/bastion";

export const RECORD_TYPE = "citadel.posture.v1";
export const STATEMENT = "Records the result of a static cryptography scan and the policy decision made on it. It does not enforce anything at runtime.";

export interface PostureCore {
  readonly v: 1;
  readonly type: typeof RECORD_TYPE;
  readonly log_id: string;
  readonly seq: number;
  readonly issued_at: string;
  /** Leaf hash of the previous entry; null for the first. */
  readonly prev: Multihash | null;
  readonly subject: { readonly name: string; readonly commit: string | null; readonly dirty: boolean | null };
  readonly tools: { readonly bastion: string; readonly citadel: string };
  readonly summary: Readonly<Record<Risk, number>> & { readonly total: number; readonly quantumVulnerable: number; readonly urgent: number };
  readonly decision: { readonly passed: boolean; readonly violations: number; readonly waived: number; readonly expired_waivers: number; readonly fail_on: Risk; readonly policy_digest: Multihash };
  readonly artifact_digest: Multihash;
  readonly cbom_digest: Multihash;
  readonly statement: string;
}

export interface Entry { readonly core: PostureCore; readonly signature: SignatureBlock }

/** Remove undefined and normalise through JSON so the bytes hashed now are the bytes hashed by a verifier later. */
export const plain = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
export const digest = (v: unknown): Multihash => mhSha256(canonicalCbor(plain(v)));

export function signEntry(core: PostureCore, key: KeyPair): Entry {
  const c = plain(core);
  return { core: c, signature: hybridSign(canonicalCbor(c), key) };
}
export const entryLeaf = (e: Entry): Uint8Array => leafHash(canonicalCbor(plain(e)));
export const leafMh = (e: Entry): Multihash => multihashFromDigest(entryLeaf(e));

export function verifyEntrySignature(e: Entry, dir: KeyDirectory): { ok: boolean; detail: string } {
  const entry: DirectoryEntry | undefined = dir[e.signature.key_id];
  if (!entry) return { ok: false, detail: `unknown key ${e.signature.key_id}` };
  const r = hybridVerify(canonicalCbor(plain(e.core)), e.signature, entry);
  return { ok: r.ok, detail: `ML-DSA-65 ${r.mlDsaOk ? "ok" : "FAILED"}, Ed25519 ${r.ed25519Ok ? "ok" : "FAILED"}` };
}

export function treeHead(logId: string, entries: readonly Entry[], key: KeyPair, now = new Date()): STH {
  const core: STHCore = { log_id: logId, tree_size: entries.length, root_hash: multihashFromDigest(merkleRoot(entries.map(entryLeaf))), timestamp: now.toISOString() };
  return { ...core, signature: hybridSign(canonicalCbor(core), key), witnesses: [] };
}
const sthCore = (s: STH): STHCore => ({ log_id: s.log_id, tree_size: s.tree_size, root_hash: s.root_hash, timestamp: s.timestamp });

export function verifyTreeHead(s: STH, dir: KeyDirectory): { ok: boolean; detail: string } {
  const entry = dir[s.signature.key_id];
  if (!entry) return { ok: false, detail: `unknown key ${s.signature.key_id}` };
  const r = hybridVerify(canonicalCbor(sthCore(s)), s.signature, entry);
  return { ok: r.ok, detail: `ML-DSA-65 ${r.mlDsaOk ? "ok" : "FAILED"}, Ed25519 ${r.ed25519Ok ? "ok" : "FAILED"}` };
}

export const rootOf = (entries: readonly Entry[]): Multihash => multihashFromDigest(merkleRoot(entries.map(entryLeaf)));

export function proveInclusion(entries: readonly Entry[], index: number): Multihash[] {
  return inclusionProof(entries.map(entryLeaf), index).map(multihashFromDigest);
}
export function checkInclusion(e: Entry, index: number, size: number, path: readonly Multihash[], root: Multihash): boolean {
  try { return verifyInclusion(entryLeaf(e), index, size, path.map(multihashDigest), multihashDigest(root)); } catch { return false; }
}
export function proveConsistency(entries: readonly Entry[], fromSize: number): Multihash[] {
  return consistencyProof(entries.map(entryLeaf), fromSize).map(multihashFromDigest);
}
export function checkConsistency(fromSize: number, toSize: number, fromRoot: Multihash, toRoot: Multihash, proof: readonly Multihash[]): boolean {
  if (fromSize === toSize) return fromRoot === toRoot && proof.length === 0;
  try { return verifyConsistency(fromSize, toSize, multihashDigest(fromRoot), multihashDigest(toRoot), proof.map(multihashDigest)); } catch { return false; }
}

/** SHA-256 over the canonical directory entry: a short value to pin a key out of band. */
export const fingerprint = (e: DirectoryEntry): string => mhSha256(canonicalCbor(plain(e))).slice("mh:sha256:".length, "mh:sha256:".length + 32);
