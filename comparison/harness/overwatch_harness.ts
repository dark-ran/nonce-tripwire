// 하네스: Overwatch core의 collectSnapshot(실제 RPC로 스냅숏) + diffSnapshots(규칙 함수, rules.ts)를 직접 호출. Postgres·pnpm·indexer 미사용.
import { collectSnapshot } from "../repos/Overwatch/packages/core/src/collect";
import { diffSnapshots } from "../repos/Overwatch/packages/core/src/rules";
import { decodeNonce } from "../repos/Overwatch/packages/core/src/decoders/nonce";
import { encode } from "../repos/Overwatch/packages/core/src/base58";
import bs58 from "bs58";
const RPC = "https://api.mainnet-beta.solana.com";
let last = 0;
async function rpc(method: string, params: unknown[]) {
  for (let i = 0; i < 6; i++) {
    const w = Math.max(0, last + 600 - Date.now()); await new Promise((r) => setTimeout(r, w)); last = Date.now();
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
const cfg: any = { slug: "drift", name: "Drift", category: "perps", website: "https://drift.trade", docs_sources: [], programs: [{ id: "dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH", label: "Drift program" }], multisigs: [{ address: "2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88", vault_index: 0, role: "admin" }], admin_accounts: [], admin_limits: [], collateral_mints: [], oracles: [], verified: false, source: "config", network: "mainnet" };
const warn = (m: string) => console.log("WARN", m);
const mode = process.argv[2] ?? "scan"; // scan = 실제 System gPA 시도, known = 알려진 nonce 주소 2개를 decodeNonce로 주입
const prev = await collectSnapshot(reader(false), cfg, { scanNonces: false, scanProposals: false, warn });
let next;
if (mode === "scan") next = await collectSnapshot(reader(false), cfg, { scanNonces: true, scanProposals: false, warn });
else {
  const accs = await reader(false).getMultipleAccounts(["7s7s6saC5LHZoLyBXLM3pCjpWaA7meyQdP8NiH9ktAeC", "EmYEryTDXtuVCxrjNqJXbiwr4hfiJajd4g5P58vvhQnc"]);
  const nonces = accs.map((a: any) => decodeNonce(a.address, a.data)).filter(Boolean);
  next = await collectSnapshot(reader(false), cfg, { nonces, scanProposals: false, warn });
}
console.log("mode", mode, "nonceScan", next.nonceScan, "nonces", JSON.stringify(next.snapshot.nonces));
console.log("multisig", JSON.stringify(next.snapshot.multisigs.map((m: any) => ({ a: m.address, thr: m.threshold, members: m.members.length, tl: m.timeLockSec, cfgAuth: m.configAuthority }))));
const now = new Date().toISOString();
const evs = diffSnapshots(prev.snapshot, next.snapshot, { history: [], slot: next.snapshot.slot, blockTime: now, now, name: "Drift" });
console.log("EVENTS", evs.length);
for (const e of evs) console.log(JSON.stringify(e));
const evs0 = diffSnapshots(null, next.snapshot, { history: [], slot: next.snapshot.slot, blockTime: now, now, name: "Drift" });
console.log("EVENTS(prev=null, 첫 관측)", evs0.length);
