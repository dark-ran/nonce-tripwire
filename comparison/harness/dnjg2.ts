const RPC = "https://api.mainnet-beta.solana.com"; let last = 0;
async function rpc(method: string, params: unknown[]): Promise<any> {
  for (let i = 0; i < 8; i++) { await new Promise((r) => setTimeout(r, Math.max(0, last + 600 - Date.now()))); last = Date.now();
    const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    if (r.status === 429) { await new Promise((r) => setTimeout(r, 3000)); continue; }
    const j: any = await r.json(); if (j.error) return { error: j.error }; return j.result; } throw new Error("429"); }
const KEY = "DNJGLJqV6kd43S2gepkbGFHi4mumdHeaiUb8AA6memqS";
for (const n of ["3iEjjF8My2gckHxzZ5RCfWVfm8zWhsG9ENu1wTPzXo9o", "FWGGpYPdh8EiBnCWbLGhNuYKYjtADs4P16BuPqHwLcRz"]) {
  const a = await rpc("getAccountInfo", [n, { encoding: "base64" }]);
  const sg = await rpc("getSignaturesForAddress", [n, { limit: 1000 }]);
  console.log("NONCE", n, "lamports", a.value.lamports, "sigs", sg.length, "oldest", new Date(sg.at(-1).blockTime * 1000).toISOString(), "newest", new Date(sg[0].blockTime * 1000).toISOString());
  const oldest = await rpc("getTransaction", [sg.at(-1).signature, { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 }]);
  console.log(" create tx feePayer", oldest.transaction.message.accountKeys[0].pubkey, "ix", oldest.transaction.message.instructions.map((i: any) => i.program + ":" + (i.parsed?.type ?? "")).join(","));
  const adv = [];
  for (const s of sg.slice(0, 6)) { const t = await rpc("getTransaction", [s.signature, { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 }]); const i0 = t.transaction.message.instructions[0]; adv.push(new Date(t.blockTime*1000).toISOString().slice(0,16) + " first=" + i0.program + ":" + (i0.parsed?.type ?? "") + " signer0=" + t.transaction.message.accountKeys[0].pubkey.slice(0,6) + " progs=" + [...new Set(t.transaction.message.instructions.map((i:any)=>i.program ?? i.programId.slice(0,6)))].join("+")); }
  console.log(adv.join("\n"));
}
// 최근 Squads 거래 한 건씩 상세
for (const v of ["4ALvpVPs28UvVDXsNamng248U2vNXFgrciWBjVpgSsNT", "6Az6KtiDt5ZNMzgxvzE7K2nwrEum9Ry7Kmdjnzv3PsMw"]) {
  const sg = await rpc("getSignaturesForAddress", [v, { limit: 20 }]);
  console.log("VAULT", v, "20sigs span", new Date(sg.at(-1).blockTime*1000).toISOString(), "->", new Date(sg[0].blockTime*1000).toISOString());
  for (const s of sg.slice(0, 3)) { const t = await rpc("getTransaction", [s.signature, { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 }]); console.log(" ", (t.meta.logMessages||[]).filter((l:string)=>/Program log: (Instruction|Memo)|invoke \[1\]/.test(l)).slice(0,8).join(" | ").slice(0,400)); }
}
// KEY 의 system 전송 상대
const sg = await rpc("getSignaturesForAddress", [KEY, { limit: 8 }]);
for (const s of sg.slice(0,4)) { const t = await rpc("getTransaction", [s.signature, { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 }]); const p = t.transaction.message.instructions.filter((i:any)=>i.program==="system"||i.program==="spl-memo").map((i:any)=>JSON.stringify(i.parsed).slice(0,200)); console.log("KEYTX", new Date(t.blockTime*1000).toISOString().slice(0,16), p.join(" ; ")); }
