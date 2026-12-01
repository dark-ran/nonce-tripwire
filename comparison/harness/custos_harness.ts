// 하네스: custos-nox 판정 함수(detectors, registry.dispatch)를 실제 메인넷 계정 데이터로 직접 호출
import { Connection, PublicKey } from "@solana/web3.js";
import { dispatch } from "../repos/custos-nox/src/registry.js";
import { PrivilegedNonceDetector } from "../repos/custos-nox/src/detectors/privileged-nonce.js";
import { SquadsMultisigWeakeningDetector } from "../repos/custos-nox/src/detectors/multisig-weakening.js";
import { SignerSetChangeDetector } from "../repos/custos-nox/src/detectors/signer-set-change.js";
import { makeStaleNonceExecutionDetector } from "../repos/custos-nox/src/detectors/stale-nonce-execution.js";
import { SquadsTimelockRemovalDetector } from "../repos/custos-nox/src/detectors/timelock-removal.js";
const conn = new Connection("https://api.mainnet-beta.solana.com", "confirmed");
const SYS = new PublicKey("11111111111111111111111111111111");
const SQ = new PublicKey("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf");
const items: [string, PublicKey][] = [
  ["2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88", SQ],
  ["7s7s6saC5LHZoLyBXLM3pCjpWaA7meyQdP8NiH9ktAeC", SYS],
  ["EmYEryTDXtuVCxrjNqJXbiwr4hfiJajd4g5P58vvhQnc", SYS],
];
const detectors = [PrivilegedNonceDetector, SquadsMultisigWeakeningDetector, SignerSetChangeDetector, SquadsTimelockRemovalDetector, makeStaleNonceExecutionDetector()];
for (const [a, prog] of items) {
  const info = await conn.getAccountInfo(new PublicKey(a));
  await new Promise((r) => setTimeout(r, 700));
  const data = Buffer.from(info!.data);
  for (const [label, prev] of [["previousData=null(첫 관측)", null], ["previousData=자기자신(변화 없음)", data]] as const) {
    const alerts = await dispatch({ kind: "account_change", program: prog, account: new PublicKey(a), data, previousData: prev, slot: 0, signature: null, timestamp: Math.floor(Date.now() / 1000), cluster: "mainnet" }, detectors);
    console.log(`## ${a} ${label} -> alerts=${alerts.length}`);
    for (const al of alerts) console.log(JSON.stringify({ detector: al.detector, severity: al.severity, subject: al.subject, context: al.context }));
  }
}
