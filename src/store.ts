/**
 * Citadel: on-disk layout.
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 *   .citadel/
 *     directory.json      public keys (commit)
 *     log.jsonl           append-only signed entries, one per line (commit)
 *     sth.json            signed tree head over the log (commit)
 *     records/000001.json assessment, policy and decision for entry 1 (commit)
 *     records/000001.cbom.json
 *     key.secret.json     the signing key (never commit; .citadel/.gitignore excludes it)
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { generateKeypair, type DirectoryEntry, type KeyDirectory, type KeyPair } from "cool-nwc";

export const DIR = ".citadel";
export const KEY_ENV = "CITADEL_SIGNING_KEY";

export interface Paths { root: string; dir: string; directory: string; log: string; sth: string; records: string; key: string; meta: string }
export function paths(root: string): Paths {
  const dir = join(resolve(root), DIR);
  return { root: resolve(root), dir, directory: join(dir, "directory.json"), log: join(dir, "log.jsonl"), sth: join(dir, "sth.json"), records: join(dir, "records"), key: join(dir, "key.secret.json"), meta: join(dir, "citadel.json") };
}

export interface Meta { readonly log_id: string; readonly key_id: string; readonly created: string; readonly name: string }

interface StoredKey { keyId: string; mlDsaSecret: string; mlDsaPublic: string; ed25519Secret: string; ed25519Public: string }
const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");
const u8 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));

export function serializeKey(k: KeyPair): string {
  const s: StoredKey = { keyId: k.keyId, mlDsaSecret: b64(k.mlDsaSecret), mlDsaPublic: b64(k.mlDsaPublic), ed25519Secret: b64(k.ed25519Secret), ed25519Public: b64(k.ed25519Public) };
  return JSON.stringify(s);
}
export function parseKey(text: string): KeyPair {
  const raw = text.trim().startsWith("{") ? text : Buffer.from(text.trim(), "base64").toString("utf8");
  const s = JSON.parse(raw) as StoredKey;
  const entry: DirectoryEntry = { ml_dsa_pub: `base64:${s.mlDsaPublic}`, ed25519_pub: `base64:${s.ed25519Public}` };
  return { keyId: s.keyId, mlDsaSecret: u8(s.mlDsaSecret), mlDsaPublic: u8(s.mlDsaPublic), ed25519Secret: u8(s.ed25519Secret), ed25519Public: u8(s.ed25519Public), directoryEntry: entry };
}

export function init(root: string, opts: { keyId?: string; name?: string; now?: Date } = {}): { meta: Meta; key: KeyPair; created: boolean } {
  const p = paths(root);
  if (existsSync(p.meta)) return { meta: readMeta(p), key: loadKey(p), created: false };
  mkdirSync(p.records, { recursive: true });
  const keyId = opts.keyId ?? `citadel-${new Date().getUTCFullYear()}-${Math.random().toString(16).slice(2, 8)}`;
  const key = generateKeypair(keyId);
  const meta: Meta = { log_id: `citadel:${keyId}`, key_id: keyId, created: (opts.now ?? new Date()).toISOString(), name: opts.name ?? p.root.split(/[\\/]/).pop() ?? "repository" };
  writeFileSync(join(p.dir, ".gitignore"), "key.secret.json\n*.secret.json\n");
  writeFileSync(p.key, serializeKey(key) + "\n", { mode: 0o600 });
  const dir: KeyDirectory = { [keyId]: key.directoryEntry };
  writeFileSync(p.directory, JSON.stringify(dir, null, 2) + "\n");
  writeFileSync(p.meta, JSON.stringify(meta, null, 2) + "\n");
  writeFileSync(p.log, "");
  return { meta, key, created: true };
}

export function readMeta(p: Paths): Meta {
  if (!existsSync(p.meta)) throw new Error(`no Citadel log in ${p.root}: run \`citadel init\``);
  return JSON.parse(readFileSync(p.meta, "utf8")) as Meta;
}
export const readDirectory = (p: Paths): KeyDirectory => JSON.parse(readFileSync(p.directory, "utf8")) as KeyDirectory;

/** The signing key: CITADEL_SIGNING_KEY (JSON or base64 JSON) first, then .citadel/key.secret.json. */
export function loadKey(p: Paths): KeyPair {
  const env = process.env[KEY_ENV];
  if (env) return parseKey(env);
  if (existsSync(p.key)) return parseKey(readFileSync(p.key, "utf8"));
  throw new Error(`no signing key: set ${KEY_ENV} or restore ${p.key}`);
}
export function hasKey(p: Paths): boolean { return !!process.env[KEY_ENV] || existsSync(p.key); }

export function readLines<T>(file: string): T[] {
  if (!existsSync(file)) return [];
  return readFileSync(file, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as T);
}
export const appendLine = (file: string, v: unknown) => appendFileSync(file, JSON.stringify(v) + "\n");
export const recordName = (seq: number) => String(seq).padStart(6, "0");
