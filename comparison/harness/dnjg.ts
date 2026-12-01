import { decodeMultisig, findVaultIndex } from "../repos/Overwatch/packages/core/src/decoders/squads";
import { decodeNonce } from "../repos/Overwatch/packages/core/src/decoders/nonce";
import { PublicKey } from "@solana/web3.js";
const RPC = "https://api.mainnet-beta.solana.com"; let last = 0;
async function rpc(method: string, params: unknown[]): Promise<any> {
  for (let i = 0; i < 8; i++) { await new Promise((r) => setTimeout(r, Math.max(0, last + 600 - Date.now()))); last = Date.now();
    const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    if (r.status === 429) { await new Promise((r) => setTimeout(r, 3000)); continue; }
    const j: any = await r.json(); if (j.error) return { error: j.error }; return j.result; } throw new Error("429"); }
const KEY = "DNJGLJqV6kd43S2gepkbGFHi4mumdHeaiUb8AA6memqS";
const acc = await rpc("getAccountInfo", [KEY, { encoding: "base64" }]);
console.log("KEY account", JSON.stringify({ owner: acc.value?.owner, lamports: acc.value?.lamports }));
const gpa = await rpc("getProgramAccounts", ["11111111111111111111111111111111", { encoding: "base64", filters: [{ dataSize: 80 }, { memcmp: { offset: 8, bytes: KEY } }] }]);
console.log("nonce accounts with authority=KEY:", Array.isArray(gpa) ? gpa.map((x: any) => x.pubkey) : JSON.stringify(gpa));
for (const m of ["6mEY2i82Axh16G3T8WzcbXiAjpipp5WT5QqWdHs6SHiw", "AZTvQJTWmH9Yn88hR8CQFfeF8xYkr1xa71rHnP4DMdC6"]) {
  const a = await rpc("getAccountInfo", [m, { encoding: "base64" }]);
  const d = decodeMultisig(m, new Uint8Array(Buffer.from(a.value.data[0], "base64")), 0, "admin") as any;
  console.log("MS", m, "thr", d.threshold, "members", d.members.map((x: any) => x.key + ":" + x.permissions).join(","), "tl", d.timeLockSec, "cfgAuth", d.configAuthority);
  const vault = PublicKey.findProgramAddressSync([Buffer.from("multisig"), new PublicKey(m).toBuffer(), Buffer.from("vault"), Buffer.from([0])], new PublicKey("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf"))[0].toBase58();
  console.log(" vault0", vault);
  const lam = await rpc("getBalance", [vault]); console.log(" vault sol lamports", lam.value);
  const tok = await rpc("getTokenAccountsByOwner", [vault, { programId: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA" }, { encoding: "jsonParsed" }]);
  console.log(" spl tokens", (tok.value ?? []).map((t: any) => t.account.data.parsed.info.mint + "=" + t.account.data.parsed.info.tokenAmount.uiAmountString).join(" | "));
  const sg = await rpc("getSignaturesForAddress", [vault, { limit: 5 }]); console.log(" vault recent sigs", Array.isArray(sg) ? sg.map((s: any) => new Date(s.blockTime * 1000).toISOString().slice(0, 10) + " " + (s.err ? "err" : "ok")).join(", ") : JSON.stringify(sg));
  const pg = await rpc("getProgramAccounts", ["BPFLoaderUpgradeab1e11111111111111111111111", { encoding: "base64", dataSlice: { offset: 0, length: 0 }, filters: [{ memcmp: { offset: 13, bytes: vault } }] }]);
  console.log(" programs with upgrade authority = vault:", Array.isArray(pg) ? pg.map((x: any) => x.pubkey) : JSON.stringify(pg).slice(0, 150));
}
const sigs = await rpc("getSignaturesForAddress", [KEY, { limit: 40 }]);
console.log("KEY sigs", sigs.length, "newest", new Date(sigs[0].blockTime * 1000).toISOString(), "oldest(in 40)", new Date(sigs.at(-1).blockTime * 1000).toISOString());
const prog = new Map<string, number>(); let adv = 0, payer = 0, n = 0; const rows: string[] = [];
for (const s of sigs.slice(0, 25)) {
  const t = await rpc("getTransaction", [s.signature, { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 }]); if (!t || t.error) continue; n++;
  const ins = t.transaction.message.instructions; const keys = t.transaction.message.accountKeys;
  const isAdv = ins[0]?.program === "system" && ins[0]?.parsed?.type === "advanceNonce"; if (isAdv) adv++;
  const fee = keys[0].pubkey === KEY; if (fee) payer++;
  const ps = [...new Set(ins.map((i: any) => i.program ?? i.programId))]; ps.forEach((p: any) => prog.set(p, (prog.get(p) ?? 0) + 1));
  rows.push(new Date(t.blockTime * 1000).toISOString().slice(0, 16) + " adv=" + isAdv + " feePayer=" + fee + " " + ps.join("+"));
}
console.log("txs parsed", n, "advanceNonce-first", adv, "keyIsFeePayer", payer); console.log([...prog.entries()].map(([k, v]) => k + ":" + v).join(" ")); console.log(rows.join("\n"));
