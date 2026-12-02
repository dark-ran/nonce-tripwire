// 하네스: Overwatch core의 collectSnapshot(실제 RPC로 스냅숏) + diffSnapshots(규칙 함수, rules.ts)를 직접 호출. Postgres·pnpm·indexer 미사용.
import { collectSnapshot } from "../repos/Overwatch/packages/core/src/collect";
import { diffSnapshots } from "../repos/Overwatch/packages/core/src/rules";
import { decodeNonce } from "../repos/Overwatch/packages/core/src/decoders/nonce";
import { encode } from "../repos/Overwatch/packages/core/src/base58";
import bs58 from "bs58";
const RPC = process.env.RPC ?? "https://api.mainnet-beta.solana.com";
let last = 0;
async function rpc(method: string, params: unknown[]) {
  for (let i = 0; i < 6; i++) {
    const w = Math.max(0, last + (process.env.RPC ? 0 : 600) - Date.now()); await new Promise((r) => setTimeout(r, w)); last = Date.now();
    const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    if (r.status === 429) { await new Promise((r) => setTimeout(r, 3000)); continue; }
    const j: any = await r.json(); if (j.error) throw new Error(JSON.stringify(j.error)); return j.result;
  }
  throw new Error("429 retries exhausted");
}
const b64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));
const toAcc = (address: string, v: any) => (v ? { address, owner: v.owner, lamports: v.lamports, data: b64(v.data[0]) } : null);
const reader = (failNonceGpa: boolean) => ({
  getSlot: () => rpc("getSlot", []),
  async getMultipleAccounts(a: string[], slice?: any) {
    const out: any[] = [];
    for (let i = 0; i < a.length; i += 100) { const r = await rpc("getMultipleAccounts", [a.slice(i, i + 100), { encoding: "base64", ...(slice ? { dataSlice: slice } : {}) }]); r.value.forEach((v: any, k: number) => out.push(toAcc(a[i + k]!, v))); }
    return out;
  },
  async getProgramAccounts(program: string, filters: any[], slice?: any) {
    const f = filters.map((x) => (x.memcmp ? { memcmp: { offset: x.memcmp.offset, bytes: x.memcmp.bytes, encoding: "base58" } } : x));
    const r = await rpc("getProgramAccounts", [program, { encoding: "base64", filters: f, ...(slice ? { dataSlice: slice } : {}) }]);
    return r.map((x: any) => toAcc(x.pubkey, x.account));
  },
});
const mkcfg = (addr: string): any => ({ slug: "drift", name: "Drift", category: "perps", website: "https://drift.trade", docs_sources: [], programs: [{ id: "dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH", label: "Drift program" }], multisigs: [{ address: addr, vault_index: 0, role: "admin" }], admin_accounts: [], admin_limits: [], collateral_mints: [], oracles: [], verified: false, source: "config", network: "mainnet" });

import { readFileSync, appendFileSync, existsSync } from "node:fs";
// 같은 표본(Drift + 활동 표본 40 + 독립 표본 50)에 Overwatch 규칙을 하네스로 적용. prev = nonce 스캔 없는 스냅숏, next = nonce 스캔 스냅숏(공정 조건: 이전 스냅숏 있음).
const EV = existsSync("../../eval/") ? "../../eval/" : "../../NonceTripwire/eval/"; // 공개 저장소: comparison/harness → ../../eval/, 작업 폴더에서만: ../../NonceTripwire/eval/
const OUT = EV + "compare_overwatch_raw.jsonl";
const rows: [string, string][] = [["drift", "2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88"]];
for (const [tag, f] of [["first40", "fp_runs_active.jsonl"], ["indep50", "fp_runs_indep.jsonl"]]) for (const l of readFileSync(EV + f, "utf8").split("\n")) if (l.includes('"level"')) rows.push([tag!, JSON.parse(l).multisig]);
const done = new Set(existsSync(OUT) ? readFileSync(OUT, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l).multisig) : []);
const warns: string[] = [];
for (const [tag, addr] of rows) {
  if (done.has(addr)) continue;
  const t0 = Date.now(); let row: any;
  try {
    const cfg = mkcfg(addr); warns.length = 0; const warn = (m: string) => warns.push(m);
    const prev = await collectSnapshot(reader(false), cfg, { scanNonces: false, scanProposals: false, warn });
    const next = await collectSnapshot(reader(false), cfg, { scanNonces: true, scanProposals: false, warn });
    const now = new Date().toISOString();
    const evs = diffSnapshots(prev.snapshot, next.snapshot, { history: [], slot: next.snapshot.slot, blockTime: now, now, name: "X" });
    const sev: Record<string, number> = {}; for (const e of evs) sev[e.severity] = (sev[e.severity] ?? 0) + 1;
    const m = next.snapshot.multisigs[0];
    row = { set: tag, multisig: addr, ok: true, nonceScan: next.nonceScan, nonces: next.snapshot.nonces.length, threshold: m?.threshold ?? null, members: m?.members.length ?? null, events: evs.length, severities: sev, top: evs.some((e: any) => e.severity === "CRITICAL") ? "CRITICAL" : evs.some((e: any) => e.severity === "HIGH") ? "HIGH" : evs.length ? evs[0]!.severity : "none", warns: warns.slice(0, 3), secs: Math.round((Date.now() - t0) / 1000) };
  } catch (e: any) { row = { set: tag, multisig: addr, ok: false, error: String(e?.message ?? e).slice(0, 300), secs: Math.round((Date.now() - t0) / 1000) }; }
  appendFileSync(OUT, JSON.stringify(row) + "\n"); console.log(addr, row.ok ? row.top : "FAIL", row.secs);
}
