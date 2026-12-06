/**
 * Citadel: posture history as one self-contained HTML page.
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 */
import type { Risk } from "@northwind-cipher/bastion";
import type { Entry } from "./log.js";
import type { Verdict } from "./verify.js";

const esc = (s: unknown) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const LEVELS: readonly Risk[] = ["critical", "high", "medium", "low", "none"];
const LABEL: Record<Risk, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", none: "Resistant" };
const COLOR: Record<Risk, string> = { critical: "#dc3c3d", high: "#f18a59", medium: "#fbb315", low: "#9a9a9a", none: "#0aac23" };

function bar(s: Entry["core"]["summary"], label: string): string {
  const parts = LEVELS.filter((r) => s[r]);
  if (!parts.length) return `<div class="bar empty" role="img" aria-label="${esc(label)}: no findings"></div>`;
  return `<div class="bar" role="img" aria-label="${esc(`${label}: ${parts.map((r) => `${s[r]} ${LABEL[r].toLowerCase()}`).join(", ")}`)}">${parts.map((r) => `<span class="seg" style="flex:${s[r]};background:${COLOR[r]}" title="${esc(`${s[r]} ${LABEL[r].toLowerCase()}`)}"></span>`).join("")}</div>`;
}

export function postureReport(name: string, entries: readonly Entry[], verdict: Verdict): string {
  const last = entries[entries.length - 1]?.core;
  const first = entries[0]?.core;
  const delta = (k: "critical" | "high" | "urgent") => (first && last ? last.summary[k] - first.summary[k] : 0);
  const sign = (n: number) => (n > 0 ? `+${n}` : String(n));
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(name)}: cryptographic posture</title>
<style>
  :root { --ink:#16181d; --ink-2:#4a4f5a; --ink-3:#767c88; --line:#e3e5e9; --surface:#fff; --paper:#f6f7f9; --accent:#1f3a5f; }
  @media (prefers-color-scheme: dark) { :root { --ink:#eceef2; --ink-2:#b5bac4; --ink-3:#8b919c; --line:#2c2f36; --surface:#191919; --paper:#111214; --accent:#8fb3e0; } }
  body { margin:0; background:var(--paper); color:var(--ink); font:15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
  main { max-width:1040px; margin:0 auto; padding:48px 32px; }
  .eyebrow { color:var(--accent); font-size:12px; letter-spacing:.08em; text-transform:uppercase; font-weight:600; }
  h1 { font-size:30px; margin:8px 0; } h2 { font-size:18px; margin:36px 0 12px; }
  .meta { color:var(--ink-3); font-size:13px; }
  .tiles { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-top:24px; }
  .tile, .panel { background:var(--surface); border:1px solid var(--line); border-radius:10px; padding:16px; }
  .tile .k { color:var(--ink-2); font-size:13px; } .tile .v { font-size:28px; font-weight:650; font-variant-numeric:tabular-nums; } .tile .d { color:var(--ink-3); font-size:12px; }
  .legend { display:flex; flex-wrap:wrap; gap:16px; margin-bottom:12px; }
  .chip { display:inline-flex; align-items:center; gap:6px; font-size:13px; color:var(--ink-2); } .chip i { width:10px; height:10px; border-radius:3px; display:inline-block; }
  .bar { display:flex; gap:2px; height:12px; min-width:140px; } .bar.empty { background:var(--line); border-radius:4px; } .seg { min-width:3px; }
  .seg:first-child { border-radius:4px 0 0 4px; } .seg:last-child { border-radius:0 4px 4px 0; } .seg:only-child { border-radius:4px; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  th { text-align:left; color:var(--ink-3); font-weight:500; font-size:12px; text-transform:uppercase; letter-spacing:.04em; padding:8px; border-bottom:1px solid var(--line); }
  td { padding:8px; border-bottom:1px solid var(--line); } td.n, th.n { text-align:right; font-variant-numeric:tabular-nums; }
  code { font-size:12px; color:var(--ink-2); }
  ul { color:var(--ink-2); font-size:13px; padding-left:18px; }
  .ok { color:var(--ink-2); } .bad { font-weight:600; }
</style></head><body><main>
<div class="eyebrow">Citadel · cryptographic posture evidence</div>
<h1>${esc(name)}</h1>
<div class="meta">${entries.length} sealed record${entries.length === 1 ? "" : "s"} · verification ${verdict.ok ? "passed" : "FAILED"} · key trust ${verdict.trust} · ${verdict.keys.map((k) => `${esc(k.keyId)} <code>${esc(k.fingerprint)}</code>`).join(", ")}</div>
<section class="tiles">
  <div class="tile"><div class="k">Latest decision</div><div class="v">${last ? (last.decision.passed ? "✓ Pass" : "✕ Fail") : "–"}</div><div class="d">${last ? `${last.decision.violations} violations, ${last.decision.waived} waived` : "no records"}</div></div>
  <div class="tile"><div class="k">Critical</div><div class="v">${last?.summary.critical ?? 0}</div><div class="d">${sign(delta("critical"))} since the first record</div></div>
  <div class="tile"><div class="k">High</div><div class="v">${last?.summary.high ?? 0}</div><div class="d">${sign(delta("high"))} since the first record</div></div>
  <div class="tile"><div class="k">Urgent</div><div class="v">${last?.summary.urgent ?? 0}</div><div class="d">${sign(delta("urgent"))} since the first record</div></div>
</section>
<h2>Record history</h2>
<div class="panel">
  <div class="legend">${LEVELS.map((r) => `<span class="chip"><i style="background:${COLOR[r]}"></i>${LABEL[r]}</span>`).join("")}</div>
  <table><thead><tr><th class="n">#</th><th>Sealed</th><th>Commit</th><th>Risk mix</th>${LEVELS.slice(0, 4).map((r) => `<th class="n">${LABEL[r]}</th>`).join("")}<th>Decision</th></tr></thead><tbody>
${[...entries].reverse().map((e) => { const c = e.core; return `  <tr><td class="n">${c.seq}</td><td>${esc(c.issued_at.slice(0, 16).replace("T", " "))}</td><td><code>${esc(c.subject.commit ? c.subject.commit.slice(0, 10) : "–")}${c.subject.dirty ? " +changes" : ""}</code></td><td>${bar(c.summary, `record ${c.seq}`)}</td>${LEVELS.slice(0, 4).map((r) => `<td class="n">${c.summary[r]}</td>`).join("")}<td>${c.decision.passed ? `<span class="ok">✓ pass</span>` : `<span class="bad">✕ ${c.decision.violations} violations</span>`}</td></tr>`; }).join("\n")}
  </tbody></table>
</div>
<h2>Verification</h2>
<div class="panel"><table><tbody>
${verdict.checks.map((c) => `  <tr><td>${c.ok ? "✓" : "✕"} ${esc(c.name)}</td><td class="meta">${esc(c.detail)}</td></tr>`).join("\n")}
</tbody></table></div>
<h2>What this evidence shows</h2>
<ul>
  <li>Each record seals a BASTION static scan of the repository and the policy decision made on it, signed with ML-DSA-65 and Ed25519 (both must verify) and committed to an append-only Merkle log.</li>
  <li>It proves what was scanned, what was found and what was decided, and that no record has been changed or removed since. It does not prove the scan found everything, and it does not enforce anything at runtime.</li>
  <li>Key trust is “${verdict.trust}”. ${verdict.trust === "pinned" ? "The signing key matched one you supplied." : "Pin the fingerprint above through a separate channel to make it independent of this repository."}</li>
  <li>Anyone can re-check this offline: <code>citadel verify --pin ${esc(verdict.keys[0]?.fingerprint ?? "<fingerprint>")}</code>.</li>
</ul>
</main></body></html>
`;
}
