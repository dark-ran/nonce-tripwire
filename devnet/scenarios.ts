// Synthetic scenario table on OUR OWN local validator only (fresh throw-away member keys per scenario; no pre-signed tx is built or sent).
// usage: RPC=http://127.0.0.1:8899 npx tsx scenarios.ts   -> writes devnet/scenarios_setup.json (multisig per scenario + expected grade); eval/run_scenarios.py scans them.
import * as multisig from '@sqds/multisig';
import { Connection, Keypair, LAMPORTS_PER_SOL, NONCE_ACCOUNT_LENGTH, SystemProgram, Transaction, sendAndConfirmTransaction } from '@solana/web3.js';
import * as fs from 'fs';
import * as path from 'path';

const conn = new Connection(process.env.RPC || 'http://127.0.0.1:8899', 'confirmed');
const payer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'keys', 'payer.json'), 'utf8'))));
const send = (tx: Transaction, s: Keypair[]) => sendAndConfirmTransaction(conn, tx, s, { commitment: 'confirmed' });
const fund = async (k: Keypair, sol = 2) => { await conn.confirmTransaction(await conn.requestAirdrop(k.publicKey, sol * LAMPORTS_PER_SOL)); };

// nonce for `authority`; funder == authority and no other signer than the nonce key = the S1 shape ("self-created")
async function mkNonce(authority: Keypair, funder: Keypair) {
  const nk = Keypair.generate(); const rent = await conn.getMinimumBalanceForRentExemption(NONCE_ACCOUNT_LENGTH);
  await send(new Transaction().add(SystemProgram.createAccount({ fromPubkey: funder.publicKey, newAccountPubkey: nk.publicKey, lamports: rent, space: NONCE_ACCOUNT_LENGTH, programId: SystemProgram.programId }),
    SystemProgram.nonceInitialize({ noncePubkey: nk.publicKey, authorizedPubkey: authority.publicKey })), [funder, nk]);
  return nk;
}

type Sc = { id: string; desc: string; n: number; t: number; tl: number; expect: string; rule: string; build: (m: Keypair[]) => Promise<void> };
const self = (m: Keypair) => mkNonce(m, m);
const ext = (m: Keypair) => mkNonce(m, payer);
const SC: Sc[] = [
  { id: 'S00', desc: 'nonce 없음 (대조군)', n: 3, t: 2, tl: 60, expect: 'OK', rule: '-', build: async () => {} },
  { id: 'S01', desc: '자기 생성 nonce 1개 (멤버가 지불·서명), time_lock 0', n: 3, t: 2, tl: 0, expect: 'WARN', rule: 'S1 (WARN 상한, time_lock 0으로 승격 안 함)', build: async m => { await self(m[0]); } },
  { id: 'S02', desc: '외부 지불자가 멤버 1명의 nonce 1개, time_lock 0 (r=1)', n: 3, t: 2, tl: 0, expect: 'HIGH', rule: 'N1 + 정족수 r=1', build: async m => { await ext(m[0]); } },
  { id: 'S03', desc: '외부 지불자 1명 1개, 3/5 (r=2), time_lock 60 = 시간잠금 있음', n: 5, t: 3, tl: 60, expect: 'WARN', rule: 'N1 단독 WARN', build: async m => { await ext(m[0]); } },
  { id: 'S04', desc: '외부 지불자 1명 1개, 3/5 (r=2), time_lock 0 = 시간잠금 없음', n: 5, t: 3, tl: 0, expect: 'HIGH', rule: 'N1 WARN + time_lock 0 상태 승격', build: async m => { await ext(m[0]); } },
  { id: 'S05', desc: '외부 지불자가 멤버 2명의 nonce, 3/5 (r=1), time_lock 60', n: 5, t: 3, tl: 60, expect: 'CRITICAL', rule: 'F1 (한 펀더가 서로 다른 멤버 2명)', build: async m => { await ext(m[0]); await ext(m[1]); } },
  { id: 'S06', desc: '외부 지불자가 멤버 2명의 nonce, 2/3 (r=0), time_lock 60', n: 3, t: 2, tl: 60, expect: 'CRITICAL', rule: 'F1 + r≤0', build: async m => { await ext(m[0]); await ext(m[1]); } },
  { id: 'S07', desc: '멤버 m0가 지불해 다른 멤버 m1 권한 nonce 생성, 3/5, time_lock 60', n: 5, t: 3, tl: 60, expect: 'HIGH', rule: 'N2 (멤버가 생성 tx 지불·서명)', build: async m => { await mkNonce(m[1], m[0]); } },
  { id: 'S08', desc: '외부 생성 nonce의 권한을 멤버가 비멤버로 이전(AuthorizeNonce), 3/5, time_lock 60', n: 5, t: 3, tl: 60, expect: 'HIGH', rule: 'A2 (멤버 nonce 권한이 비멤버로 이전)', build: async m => { const nk = await ext(m[0]); const out = Keypair.generate(); await send(new Transaction().add(SystemProgram.nonceAuthorize({ noncePubkey: nk.publicKey, authorizedPubkey: m[0].publicKey, newAuthorizedPubkey: out.publicKey })), [payer, m[0]]); } },
  { id: 'S09', desc: 'S1 보유자 2명, 2/5 (r=0), time_lock 0: 멤버 키 2개 탈취 후 자기 생성처럼 보이게 한 경우', n: 5, t: 2, tl: 0, expect: 'HIGH', rule: 'S1 보유자만으로 r≤0 → HIGH', build: async m => { await self(m[0]); await self(m[1]); } },
  { id: 'S10', desc: 'S1 보유자 2명, 3/5 (r=1), time_lock 0: 정족수 미달이라 실행 불가', n: 5, t: 3, tl: 0, expect: 'WARN', rule: 'S1만 있으면 WARN 상한 (r=1이어도 HIGH 아님)', build: async m => { await self(m[0]); await self(m[1]); } },
  { id: 'S11', desc: 'S1 보유자 3명, 3/5 (r=0), time_lock 60', n: 5, t: 3, tl: 60, expect: 'HIGH', rule: 'S1 보유자만으로 r≤0 → HIGH', build: async m => { for (const k of m.slice(0, 3)) await self(k); } },
  { id: 'S12', desc: 'S1 1명 + 외부 생성 1명, 3/5 (k=2, r=1), time_lock 60', n: 5, t: 3, tl: 60, expect: 'HIGH', rule: '외부 nonce가 섞이면 원래 규칙(r=1 HIGH)', build: async m => { await self(m[0]); await ext(m[1]); } },
  { id: 'S13', desc: 'S1 1명 + 외부 생성 1명, 2/3 (k=2, r=0), time_lock 60', n: 3, t: 2, tl: 60, expect: 'CRITICAL', rule: '외부 nonce가 섞이면 원래 규칙(r≤0 CRITICAL)', build: async m => { await self(m[0]); await ext(m[1]); } },
];

(async () => {
  await fund(payer, 20);
  const cfg = await multisig.accounts.ProgramConfig.fromAccountAddress(conn, multisig.getProgramConfigPda({})[0]);
  const out: any[] = [];
  for (const s of SC) {
    const m = Array.from({ length: s.n }, () => Keypair.generate()); for (const k of m) await fund(k, 1);
    const createKey = Keypair.generate(); const [pda] = multisig.getMultisigPda({ createKey: createKey.publicKey });
    await send(new Transaction().add(multisig.instructions.multisigCreateV2({ createKey: createKey.publicKey, creator: payer.publicKey, multisigPda: pda, configAuthority: null, threshold: s.t,
      members: m.map(k => ({ key: k.publicKey, permissions: multisig.types.Permissions.all() })), timeLock: s.tl, treasury: cfg.treasury, rentCollector: null })), [payer, createKey]);
    await s.build(m);
    out.push({ id: s.id, desc: s.desc, threshold: s.t, members: s.n, time_lock: s.tl, expect: s.expect, rule: s.rule, multisig: pda.toBase58() }); console.log(s.id, pda.toBase58());
  }
  fs.writeFileSync(path.join(__dirname, 'scenarios_setup.json'), JSON.stringify(out, null, 1));
})().catch(e => { console.error(String(e).slice(0, 600)); process.exit(1); });
