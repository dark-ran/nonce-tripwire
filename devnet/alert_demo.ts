// Alert-delivery demo on OUR OWN local test multisig (local validator only). usage: RPC=http://127.0.0.1:8899 npx tsx alert_demo.ts setup | attack
import * as multisig from '@sqds/multisig';
import { Connection, Keypair, LAMPORTS_PER_SOL, NONCE_ACCOUNT_LENGTH, SystemProgram, Transaction, sendAndConfirmTransaction } from '@solana/web3.js';
import * as fs from 'fs';
import * as path from 'path';

const RPC = process.env.RPC || 'http://127.0.0.1:8899';
const conn = new Connection(RPC, 'confirmed');
const load = (n: string) => Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'keys', n + '.json'), 'utf8'))));
const [payer, m1, m2, m3] = ['payer', 'm1', 'm2', 'm3'].map(load);
const STATE = path.join(__dirname, 'state_alert_demo.json'), EVENTS = path.join(__dirname, 'demo_events.jsonl'), RECV = path.join(__dirname, 'webhook_received.jsonl');
const sleep = (s: number) => new Promise(r => setTimeout(r, s * 1000));
const send = (tx: Transaction, signers: Keypair[]) => sendAndConfirmTransaction(conn, tx, signers, { commitment: 'confirmed' });
const nRecv = () => (fs.existsSync(RECV) ? fs.readFileSync(RECV, 'utf8').trim().split('\n').filter(Boolean).length : 0);

async function createNonce(authority: Keypair, funder: Keypair) {
  const nk = Keypair.generate(); const rent = await conn.getMinimumBalanceForRentExemption(NONCE_ACCOUNT_LENGTH);
  const sig = await send(new Transaction().add(SystemProgram.createAccount({ fromPubkey: funder.publicKey, newAccountPubkey: nk.publicKey, lamports: rent, space: NONCE_ACCOUNT_LENGTH, programId: SystemProgram.programId }),
    SystemProgram.nonceInitialize({ noncePubkey: nk.publicKey, authorizedPubkey: authority.publicKey })), [funder, nk]);
  return { nonce: nk.publicKey.toBase58(), sig, confirmed_ms: Date.now() };
}

async function setup() {
  for (const f of [EVENTS, RECV]) fs.rmSync(f, { force: true });
  await conn.confirmTransaction(await conn.requestAirdrop(payer.publicKey, 20 * LAMPORTS_PER_SOL));
  const createKey = Keypair.generate(); const [msPda] = multisig.getMultisigPda({ createKey: createKey.publicKey });
  const cfg = await multisig.accounts.ProgramConfig.fromAccountAddress(conn, multisig.getProgramConfigPda({})[0]);
  const perms = multisig.types.Permissions.all();
  await send(new Transaction().add(multisig.instructions.multisigCreateV2({ createKey: createKey.publicKey, creator: payer.publicKey, multisigPda: msPda, configAuthority: null, threshold: 2,
    members: [m1, m2, m3].map(k => ({ key: k.publicKey, permissions: perms })), timeLock: 5, treasury: cfg.treasury, rentCollector: null })), [payer, createKey]);
  fs.writeFileSync(STATE, JSON.stringify({ multisig: msPda.toBase58() }));
  console.log(msPda.toBase58());
}

async function attack() {  // preparation only: an outside payer creates member-authority nonces (no pre-signed tx is built or sent)
  for (const [step, member] of [['nonce_for_m1', m1], ['nonce_for_m2', m2]] as const) {
    const before = nRecv(); const e = { step, member: member.publicKey.toBase58(), payer: payer.publicKey.toBase58(), ...(await createNonce(member, payer)) };
    fs.appendFileSync(EVENTS, JSON.stringify(e) + '\n'); console.log(JSON.stringify(e));
    for (let i = 0; i < 60 && nRecv() === before; i++) await sleep(2);
  }
}
({ setup, attack } as any)[process.argv[2]]().catch((e: any) => { console.error(String(e).slice(0, 400)); process.exit(1); });
