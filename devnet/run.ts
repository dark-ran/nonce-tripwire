// Reproduction on OUR OWN test multisig only. Defensive: shows that replacing a member voids that member's pre-signed durable-nonce tx.
// usage: RPC=http://127.0.0.1:8899 npx tsx run.ts setup | rest
import * as multisig from '@sqds/multisig';
import { Connection, Keypair, LAMPORTS_PER_SOL, NONCE_ACCOUNT_LENGTH, PublicKey, SYSVAR_CLOCK_PUBKEY, SystemProgram, Transaction, TransactionMessage, sendAndConfirmTransaction } from '@solana/web3.js';
import * as fs from 'fs';
import * as path from 'path';
import { spawnSync } from 'child_process';

const RPC = process.env.RPC || 'http://127.0.0.1:8899';
const conn = new Connection(RPC, 'confirmed');
const KEYS = path.join(__dirname, '..', 'keys');
const STATE = path.join(__dirname, 'state.json');
const ALERTS = path.join(__dirname, 'alerts.jsonl');
const LOG = path.join(__dirname, 'run_log.jsonl');
const load = (n: string) => Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(path.join(KEYS, n + '.json'), 'utf8'))));
const [payer, m1, m2, m3, newm] = ['payer', 'm1', 'm2', 'm3', 'newm'].map(load);
const RUN = process.env.RUN || ''; const SUF = RUN ? '_run' + RUN : ''; const RUNDIR = RUN ? 'runs' : '.'; if (RUN) fs.mkdirSync(path.join(__dirname, 'runs'), { recursive: true });
const sleep = (s: number) => new Promise(r => setTimeout(r, s * 1000));
const log = (o: any) => { fs.appendFileSync(LOG, JSON.stringify({ t: new Date().toISOString(), ...o }) + '\n'); console.log(JSON.stringify(o)); };
const send = (tx: Transaction, signers: Keypair[]) => sendAndConfirmTransaction(conn, tx, signers, { commitment: 'confirmed' });

async function fund(kp: Keypair, sol: number) {
  if (RPC.includes('127.0.0.1') || RPC.includes('localhost')) { await conn.confirmTransaction(await conn.requestAirdrop(kp.publicKey, sol * LAMPORTS_PER_SOL)); }
  else await send(new Transaction().add(SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: kp.publicKey, lamports: sol * LAMPORTS_PER_SOL })), [payer]);
}

async function waitAlert(level: string, sec: number, after = 0): Promise<any> {
  const end = Date.now() + sec * 1000;
  while (Date.now() < end) {
    if (fs.existsSync(ALERTS)) {
      const hit = fs.readFileSync(ALERTS, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)).slice(after).find(a => a.level === level);
      if (hit) return hit;
    }
    await sleep(2);
  }
  return null;
}
const nAlerts = () => (fs.existsSync(ALERTS) ? fs.readFileSync(ALERTS, 'utf8').trim().split('\n').filter(Boolean).length : 0);

async function createNonce(authority: Keypair | PublicKey, funder: Keypair) {
  const nk = Keypair.generate(); const auth = authority instanceof Keypair ? authority.publicKey : authority;
  const rent = await conn.getMinimumBalanceForRentExemption(NONCE_ACCOUNT_LENGTH);
  const tx = new Transaction().add(SystemProgram.createAccount({ fromPubkey: funder.publicKey, newAccountPubkey: nk.publicKey, lamports: rent, space: NONCE_ACCOUNT_LENGTH, programId: SystemProgram.programId }),
    SystemProgram.nonceInitialize({ noncePubkey: nk.publicKey, authorizedPubkey: auth }));
  await send(tx, [funder, nk]);
  return nk.publicKey;
}

async function sendConfig(msPda: PublicKey, proposer: Keypair, approvers: Keypair[], actions: any[], waitTimeLock: number) {
  const ms = await multisig.accounts.Multisig.fromAccountAddress(conn, msPda);
  const idx = BigInt(ms.transactionIndex.toString()) + 1n;
  const tx = new Transaction().add(
    multisig.instructions.configTransactionCreate({ multisigPda: msPda, transactionIndex: idx, creator: proposer.publicKey, actions }),
    multisig.instructions.proposalCreate({ multisigPda: msPda, transactionIndex: idx, creator: proposer.publicKey }));
  await send(tx, [proposer]);
  for (const a of approvers) await send(new Transaction().add(multisig.instructions.proposalApprove({ multisigPda: msPda, transactionIndex: idx, member: a.publicKey })), [a]);
  if (waitTimeLock) await sleep(waitTimeLock);
  const sig = await send(new Transaction().add(multisig.instructions.configTransactionExecute({ multisigPda: msPda, transactionIndex: idx, member: approvers[0].publicKey })), [approvers[0]]);
  return { idx: Number(idx), sig };
}

// durable-nonce transaction signed ONLY by `member` (fee payer = member): create + propose + approve a (harmless, 1 lamport) vault transaction at a fixed index
async function presign(msPda: PublicKey, member: Keypair, nonceAcct: PublicKey, index: bigint): Promise<string> {
  const nonce = await conn.getNonce(nonceAcct, 'confirmed'); if (!nonce) throw new Error('nonce missing');
  const vault = multisig.getVaultPda({ multisigPda: msPda, index: 0 })[0];
  const msg = new TransactionMessage({ payerKey: vault, recentBlockhash: nonce.nonce, instructions: [SystemProgram.transfer({ fromPubkey: vault, toPubkey: payer.publicKey, lamports: 1 })] });
  const tx = new Transaction();
  tx.add(SystemProgram.nonceAdvance({ noncePubkey: nonceAcct, authorizedPubkey: member.publicKey }),
    multisig.instructions.vaultTransactionCreate({ multisigPda: msPda, transactionIndex: index, creator: member.publicKey, vaultIndex: 0, ephemeralSigners: 0, transactionMessage: msg, memo: 'presigned-test' }),
    multisig.instructions.proposalCreate({ multisigPda: msPda, transactionIndex: index, creator: member.publicKey }),
    multisig.instructions.proposalApprove({ multisigPda: msPda, transactionIndex: index, member: member.publicKey }));
  tx.recentBlockhash = nonce.nonce; tx.feePayer = member.publicKey; tx.sign(member);
  return tx.serialize().toString('base64');
}

async function submit(b64: string, label: string) {
  let sig = '';
  try { sig = await conn.sendRawTransaction(Buffer.from(b64, 'base64'), { skipPreflight: true }); } catch (e: any) { log({ label, submitted: false, error: String(e).slice(0, 300) }); return { ok: false, err: String(e) }; }
  for (let i = 0; i < 30; i++) { const st = (await conn.getSignatureStatuses([sig])).value[0]; if (st && st.confirmationStatus) break; await sleep(1); }
  const tx = await conn.getTransaction(sig, { commitment: 'confirmed', maxSupportedTransactionVersion: 0 });
  const err = tx?.meta?.err ?? null; const lines = (tx?.meta?.logMessages || []).filter(l => /Error|failed|rror Code/.test(l)).slice(-4);
  log({ label, submitted: true, sig, ok: !err, err, key_logs: lines }); return { ok: !err, err, lines };
}

async function setup() {
  fs.rmSync(ALERTS, { force: true }); fs.rmSync(LOG, { force: true });
  for (const k of [payer, m1, m2, m3, newm]) if (k !== payer) { /* funded below */ }
  await fund(payer, 100);
  for (const k of [m1, m2, m3]) await fund(k, 2);
  const createKey = Keypair.generate(); const [msPda] = multisig.getMultisigPda({ createKey: createKey.publicKey });
  const cfg = await multisig.accounts.ProgramConfig.fromAccountAddress(conn, multisig.getProgramConfigPda({})[0]);
  const perms = multisig.types.Permissions.all();
  const sig = await send(new Transaction().add(multisig.instructions.multisigCreateV2({ createKey: createKey.publicKey, creator: payer.publicKey, multisigPda: msPda, configAuthority: null, threshold: 2,
    members: [m1, m2, m3].map(k => ({ key: k.publicKey, permissions: perms })), timeLock: 5, treasury: cfg.treasury, rentCollector: null })), [payer, createKey]);
  fs.writeFileSync(STATE, JSON.stringify({ multisig: msPda.toBase58(), rpc: RPC }, null, 1));
  log({ step: 'setup', multisig: msPda.toBase58(), threshold: 2, members: 3, time_lock: 5, sig });
}

async function rest() {
  const msPda = new PublicKey(JSON.parse(fs.readFileSync(STATE, 'utf8')).multisig);
  const res: any = {};
  // stage 1: nonce accounts whose authority is member m1, created and paid by an outsider (payer) -> expect HIGH (k=1, r=1)
  let a0 = nAlerts();
  const n_x = await createNonce(m1, payer), n_y = await createNonce(m1, payer);
  log({ step: 'stage1 nonces for m1', n_x: n_x.toBase58(), n_y: n_y.toBase58() });
  res.stage1 = await waitAlert('HIGH', 90, a0); log({ step: 'stage1 watcher', alert: res.stage1 && res.stage1.codes });
  // stage 2: time_lock 5 -> 0 through a normal config proposal (m2 proposes, m2+m3 approve)
  a0 = nAlerts();
  const c1 = await sendConfig(msPda, m2, [m2, m3], [{ __kind: 'SetTimeLock', newTimeLock: 0 }], 6);
  log({ step: 'stage2 time_lock->0', ...c1 });
  res.stage2 = await waitAlert('WARN', 90, a0); log({ step: 'stage2 watcher', alert: res.stage2 && res.stage2.codes });
  // stage 3: SAME funder creates a nonce for a second member m2 -> F1 + k=2=threshold -> CRITICAL
  a0 = nAlerts();
  const n_m2 = await createNonce(m2, payer); log({ step: 'stage3 nonce for m2', n_m2: n_m2.toBase58() });
  res.stage3 = await waitAlert('CRITICAL', 90, a0); log({ step: 'stage3 watcher', alert: res.stage3 && res.stage3.codes });

  // ---- pre-signed transaction experiments (member m1 signs at "attack prep" time) ----
  let ms = await multisig.accounts.Multisig.fromAccountAddress(conn, msPda); let ti = BigInt(ms.transactionIndex.toString());
  log({ step: 'before experiments', transactionIndex: Number(ti), staleTransactionIndex: Number(ms.staleTransactionIndex.toString()) });
  // Test X: index consumption. m1 pre-signs for index ti+1; someone else then uses that index; m1 is STILL a member.
  const P_X = await presign(msPda, m1, n_x, ti + 1n);
  const unrelated = await sendConfig(msPda, m3, [m3, m2], [{ __kind: 'SetTimeLock', newTimeLock: 0 }], 0); // harmless no-op config proposal consumes index ti+1
  log({ step: 'unrelated proposal consumed index', ...unrelated });
  res.testX = await submit(P_X, 'TEST X: pre-signed create at consumed index, m1 still member');
  // Test Y: membership. m1 pre-signs for the index AFTER the replacement proposal; then m1 is replaced by newm.
  ms = await multisig.accounts.Multisig.fromAccountAddress(conn, msPda); ti = BigInt(ms.transactionIndex.toString());
  const n_z = await createNonce(m3, payer); // positive control nonce, authority m3 (stays a member)
  const P_Y = await presign(msPda, m1, n_y, ti + 2n);          // replacement config proposal will take ti+1, P_Y targets ti+2
  const P_Z = await presign(msPda, m3, n_z, ti + 2n);          // control: same shape, signed by a member that is NOT removed
  a0 = nAlerts();
  const rep = await sendConfig(msPda, m2, [m2, m3], [{ __kind: 'RemoveMember', oldMember: m1.publicKey }, { __kind: 'AddMember', newMember: { key: newm.publicKey, permissions: multisig.types.Permissions.all() } }], 0);
  log({ step: 'replacement executed (m1 removed, newm added)', ...rep });
  ms = await multisig.accounts.Multisig.fromAccountAddress(conn, msPda);
  log({ step: 'state after replacement', members: ms.members.map(m => m.key.toBase58()), transactionIndex: Number(ms.transactionIndex.toString()), staleTransactionIndex: Number(ms.staleTransactionIndex.toString()), timeLock: ms.timeLock });
  res.testY = await submit(P_Y, 'TEST Y: m1 pre-signed create after m1 was replaced');
  res.testZ = await submit(P_Z, 'CONTROL Z: same shape, signed by remaining member m3');
  await sleep(45);
  log({ step: 'watcher alerts after replacement', alerts: fs.readFileSync(ALERTS, 'utf8').trim().split('\n').slice(a0).map(l => { const a = JSON.parse(l); return a.level + ' ' + a.codes.join(',') + ': ' + a.messages.join(' | '); }) });
  fs.writeFileSync(path.join(__dirname, 'summary.json'), JSON.stringify(res, null, 1));
}


// ---------- extra tests on a CONTROLLED multisig (config_authority set); our own test multisig only ----------
async function trySend(ixs: any[], signers: Keypair[], label: string) {
  const tx = new Transaction().add(...ixs); tx.feePayer = signers[0].publicKey;
  tx.recentBlockhash = (await conn.getLatestBlockhash()).blockhash; tx.sign(...signers);
  return submit(tx.serialize().toString('base64'), label);
}
async function presignApprove(msPda: PublicKey, member: Keypair, nonceAcct: PublicKey, index: bigint): Promise<string> {
  const nonce = await conn.getNonce(nonceAcct, 'confirmed'); if (!nonce) throw new Error('nonce missing');
  const tx = new Transaction().add(SystemProgram.nonceAdvance({ noncePubkey: nonceAcct, authorizedPubkey: member.publicKey }),
    multisig.instructions.proposalApprove({ multisigPda: msPda, transactionIndex: index, member: member.publicKey }));
  tx.recentBlockhash = nonce.nonce; tx.feePayer = member.publicKey; tx.sign(member);
  return tx.serialize().toString('base64');
}
async function vaultProposal(msPda: PublicKey, creator: Keypair, index: bigint, approvers: Keypair[], label: string) {
  const vault = multisig.getVaultPda({ multisigPda: msPda, index: 0 })[0];
  const msg = new TransactionMessage({ payerKey: vault, recentBlockhash: (await conn.getLatestBlockhash()).blockhash, instructions: [SystemProgram.transfer({ fromPubkey: vault, toPubkey: payer.publicKey, lamports: 1 })] });
  const r = [await trySend([multisig.instructions.vaultTransactionCreate({ multisigPda: msPda, transactionIndex: index, creator: creator.publicKey, vaultIndex: 0, ephemeralSigners: 0, transactionMessage: msg, memo: 'extra-test' }),
    multisig.instructions.proposalCreate({ multisigPda: msPda, transactionIndex: index, creator: creator.publicKey })], [creator], label + ' create+propose')];
  for (const a of approvers) r.push(await trySend([multisig.instructions.proposalApprove({ multisigPda: msPda, transactionIndex: index, member: a.publicKey })], [a], label + ' approve by ' + a.publicKey.toBase58().slice(0, 6)));
  return r;
}
async function extra() {
  const res: any = {};
  await fund(payer, 100); for (const k of [m1, m2, m3, newm]) await fund(k, 2);
  const createKey = Keypair.generate(); const [msPda] = multisig.getMultisigPda({ createKey: createKey.publicKey });
  const cfg = await multisig.accounts.ProgramConfig.fromAccountAddress(conn, multisig.getProgramConfigPda({})[0]);
  const perms = multisig.types.Permissions.all();
  // controlled multisig: config_authority = payer, threshold 2/3, time_lock 0
  await send(new Transaction().add(multisig.instructions.multisigCreateV2({ createKey: createKey.publicKey, creator: payer.publicKey, multisigPda: msPda, configAuthority: payer.publicKey, threshold: 2,
    members: [m1, m2, m3].map(k => ({ key: k.publicKey, permissions: perms })), timeLock: 0, treasury: cfg.treasury, rentCollector: null })), [payer, createKey]);
  const vault = multisig.getVaultPda({ multisigPda: msPda, index: 0 })[0];
  await send(new Transaction().add(SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: vault, lamports: 0.01 * LAMPORTS_PER_SOL })), [payer]);
  log({ step: 'extra setup (controlled multisig)', multisig: msPda.toBase58(), config_authority: payer.publicKey.toBase58(), threshold: 2, members: 3, time_lock: 0 });
  // (a1) config PROPOSAL RemoveMember on a controlled multisig must fail with NotSupportedForControlled (6020)
  res.a1 = await trySend([multisig.instructions.configTransactionCreate({ multisigPda: msPda, transactionIndex: 1n, creator: m2.publicKey, actions: [{ __kind: 'RemoveMember', oldMember: m1.publicKey }] })], [m2], 'A1 config proposal RemoveMember(m1) on controlled multisig');
  // prepare: pre-signed approvals by m1 (and controls by m3), proposals at index 1 (Approved before replacement), 2 (Active, exists before), 3 (does not exist yet)
  const nm1 = [await createNonce(m1, payer), await createNonce(m1, payer)], nm3 = [await createNonce(m3, payer), await createNonce(m3, payer)];
  log({ step: 'extra nonces', m1: nm1.map(x => x.toBase58()), m3: nm3.map(x => x.toBase58()) });
  const p2 = await presignApprove(msPda, m1, nm1[0], 2n), p2c = await presignApprove(msPda, m3, nm3[0], 2n);
  const p3 = await presignApprove(msPda, m1, nm1[1], 3n), p3c = await presignApprove(msPda, m3, nm3[1], 3n);
  res.setup1 = await vaultProposal(msPda, m2, 1n, [m2, m1], 'P1 (will be Approved by m2+m1 before replacement)');
  res.setup2 = await vaultProposal(msPda, m2, 2n, [], 'P2 (Active, exists before replacement)');
  await sleep(25); // System GPA reads finalized state by default: wait until the new nonce accounts are finalized
  // tripwire scan on the live controlled multisig: does the draft branch to direct commands?
  const out = path.join(__dirname, RUNDIR, 'extra_scan' + SUF + '.json');
  const sp = spawnSync('python3', ['-m', 'tripwire', 'scan', msPda.toBase58(), '--rpc', RPC, '--history', '5', '--json', out], { cwd: path.join(__dirname, '..'), encoding: 'utf8' });
  const rep = JSON.parse(fs.readFileSync(out, 'utf8'));
  res.scan = { exit: sp.status, level: rep.level, quorum: rep.quorum, remediation_fn: rep.remediation.filter((x: any) => x.kind === 'replace_member' || x.kind === 'restore_time_lock').map((x: any) => x.id.split(':')[0] + ' -> ' + x.call.fn) };
  log({ step: 'A3 tripwire scan of controlled multisig', ...res.scan });
  // (a2) config_authority direct commands: remove m1 and add newm
  res.a2 = [await trySend([multisig.instructions.multisigRemoveMember({ multisigPda: msPda, configAuthority: payer.publicKey, oldMember: m1.publicKey })], [payer], 'A2 direct multisigRemoveMember(m1) by config_authority'),
    await trySend([multisig.instructions.multisigAddMember({ multisigPda: msPda, configAuthority: payer.publicKey, rentPayer: payer.publicKey, newMember: { key: newm.publicKey, permissions: perms } })], [payer], 'A2 direct multisigAddMember(newm)')];
  const ms = await multisig.accounts.Multisig.fromAccountAddress(conn, msPda);
  log({ step: 'state after direct replacement', members: ms.members.map(m => m.key.toBase58()), transactionIndex: Number(ms.transactionIndex.toString()), staleTransactionIndex: Number(ms.staleTransactionIndex.toString()) });
  // (b1) existing proposal (index 2, now stale): removed member's pre-signed approve vs control (m3)
  res.b1 = await submit(p2, 'B1 m1 pre-signed approve on EXISTING proposal 2 after m1 removed');
  res.b1c = await submit(p2c, 'B1 control: m3 pre-signed approve on same (stale) proposal 2');
  // (b2) fresh proposal created after replacement (index 3, not stale)
  res.setup3 = await vaultProposal(msPda, m2, 3n, [], 'P3 (created after replacement)');
  res.b2 = await submit(p3, 'B2 m1 pre-signed approve on fresh proposal 3 after m1 removed');
  res.b2c = await submit(p3c, 'B2 control: m3 pre-signed approve on fresh proposal 3');
  // (c) proposal 1 was Approved (with m1's approval) before replacement; execute it afterwards
  const { instruction } = await multisig.instructions.vaultTransactionExecute({ connection: conn, multisigPda: msPda, transactionIndex: 1n, member: m2.publicKey });
  res.c = await trySend([instruction], [m2], 'C execute proposal 1 (Approved before replacement, now stale, m1 gone)');
  fs.writeFileSync(path.join(__dirname, RUNDIR, 'extra_summary' + SUF + '.json'), JSON.stringify(res, null, 1));
}

// ---------- time_lock > 0 tests (own test multisigs on the local validator only) ----------
const chainTime = async () => Number((await conn.getAccountInfo(SYSVAR_CLOCK_PUBKEY))!.data.readBigInt64LE(32));
const propKind = async (msPda: PublicKey, idx: number) => { const p = await multisig.accounts.Proposal.fromAccountAddress(conn, multisig.getProposalPda({ multisigPda: msPda, transactionIndex: BigInt(idx) })[0]); return { kind: (p.status as any).__kind as string, ts: Number((p.status as any).timestamp?.toString() ?? 0) }; };
const elapsed = async (msPda: PublicKey, idx: number) => (await chainTime()) - (await propKind(msPda, idx)).ts;
async function waitElapsed(msPda: PublicKey, idx: number, sec: number) { while ((await elapsed(msPda, idx)) < sec) await sleep(2); }
const brief = (r: any) => r.ok ? 'OK' : ((r.lines || []).join(' ').match(/Error Code: (\w+)\. Error Number: (\d+)/)?.slice(1, 3).join(' (') + ')' || JSON.stringify(r.err));
async function execVault(msPda: PublicKey, idx: number, member: Keypair, label: string) {
  const { instruction } = await multisig.instructions.vaultTransactionExecute({ connection: conn, multisigPda: msPda, transactionIndex: BigInt(idx), member: member.publicKey });
  return trySend([instruction], [member], label);
}
async function timelock(controlled: boolean) {
  const TL = 60, RAISE = controlled ? 100 : 130, res: any = {}; // plain: the raise itself needs a config proposal (60 s wait), so RAISE must exceed that
  const e4 = Keypair.generate(), e5 = Keypair.generate();
  await fund(payer, 100); for (const k of [m1, m2, m3, newm, e4, e5]) await fund(k, 3);
  const createKey = Keypair.generate(); const [msPda] = multisig.getMultisigPda({ createKey: createKey.publicKey });
  const cfg = await multisig.accounts.ProgramConfig.fromAccountAddress(conn, multisig.getProgramConfigPda({})[0]);
  const perms = multisig.types.Permissions.all();
  await send(new Transaction().add(multisig.instructions.multisigCreateV2({ createKey: createKey.publicKey, creator: payer.publicKey, multisigPda: msPda, configAuthority: controlled ? payer.publicKey : null, threshold: 2,
    members: [m1, m2, m3, e4, e5].map(k => ({ key: k.publicKey, permissions: perms })), timeLock: TL, treasury: cfg.treasury, rentCollector: null })), [payer, createKey]);
  const vault = multisig.getVaultPda({ multisigPda: msPda, index: 0 })[0];
  await send(new Transaction().add(SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: vault, lamports: 0.01 * LAMPORTS_PER_SOL })), [payer]);
  const type = controlled ? 'controlled' : 'plain';
  log({ step: 'timelock setup', type, multisig: msPda.toBase58(), threshold: 2, members: 5, time_lock: TL, config_authority: controlled ? payer.publicKey.toBase58() : null, attacker_held: [m1.publicKey.toBase58(), m3.publicKey.toBase58()], honest: [m2, e4, e5].map(k => k.publicKey.toBase58()) });
  const NA = controlled ? 5 : 4; // attacker proposals P1..PNA (index = number); P5 only for the lowering test on controlled
  const nA: PublicKey[] = [], nB: PublicKey[] = []; for (let i = 0; i < NA; i++) { nA.push(await createNonce(m1, payer)); nB.push(await createNonce(m3, payer)); }
  const pre: string[][] = []; // attacker's pre-signed pair per proposal: m1 create+propose+approve, m3 approve
  for (let i = 0; i < NA; i++) pre.push([await presign(msPda, m1, nA[i], BigInt(i + 1)), await presignApprove(msPda, m3, nB[i], BigInt(i + 1))]);
  for (let i = 0; i < NA; i++) { const a = await submit(pre[i][0], `P${i + 1} attacker presign #1 (m1 create+propose+approve)`); const b = await submit(pre[i][1], `P${i + 1} attacker presign #2 (m3 approve)`); res['setup_P' + (i + 1)] = [brief(a), brief(b), (await propKind(msPda, i + 1)).kind]; }
  const rec = async (key: string, idx: number, fn: () => Promise<any>) => { const ms = await multisig.accounts.Multisig.fromAccountAddress(conn, msPda); const before = { elapsed_s: await elapsed(msPda, idx), time_lock_now: ms.timeLock, proposal_before: (await propKind(msPda, idx)).kind }; const r = await fn(); res[key] = { result: brief(r), ...before, proposal_after: (await propKind(msPda, idx)).kind }; log({ step: key, ...res[key] }); }; // elapsed = chain seconds since the proposal's last status change
  // (a) execute during the time lock window
  await rec('a_execute_P1_in_window_by_m1', 1, () => execVault(msPda, 1, m1, 'a: attacker m1 executes P1 inside time lock'));
  // (d-low, controlled only) lower time_lock to 0 by direct command, then execute P5 inside the original window
  if (controlled) {
    await trySend([multisig.instructions.multisigSetTimeLock({ multisigPda: msPda, configAuthority: payer.publicKey, timeLock: 0 })], [payer], 'd-low: SetTimeLock 0 (direct)');
    await rec('d_lower_to0_then_execute_P5_by_m1', 5, () => execVault(msPda, 5, m1, 'd-low: attacker m1 executes P5 after time_lock lowered to 0'));
    await trySend([multisig.instructions.multisigSetTimeLock({ multisigPda: msPda, configAuthority: payer.publicKey, timeLock: TL })], [payer], 'd-low: restore SetTimeLock 60 (direct)');
  }
  // (b) honest members cancel Approved P2 (threshold 2 cancel votes) inside the window
  const c1 = await trySend([multisig.instructions.proposalCancel({ multisigPda: msPda, transactionIndex: 2n, member: m2.publicKey })], [m2], 'b: m2 proposalCancel P2');
  const c2 = await trySend([multisig.instructions.proposalCancel({ multisigPda: msPda, transactionIndex: 2n, member: e4.publicKey })], [e4], 'b: e4 proposalCancel P2');
  res.b_cancel_votes = [brief(c1), brief(c2), (await propKind(msPda, 2)).kind];
  await rec('b_execute_P2_after_cancel_in_window_by_m1', 2, () => execVault(msPda, 2, m1, 'b: m1 executes cancelled P2 (in window)'));
  // extra: cancel on an ACTIVE (not yet approved) proposal
  const act = NA + 1; await vaultProposal(msPda, m2, BigInt(act), [], 'P-active (create+propose only)');
  res.active_cancel_attempt = brief(await trySend([multisig.instructions.proposalCancel({ multisigPda: msPda, transactionIndex: BigInt(act), member: m2.publicKey })], [m2], 'cancel on ACTIVE proposal by m2'));
  log({ step: 'active proposal cancel attempt', result: res.active_cancel_attempt });
  // tripwire scan while Approved proposals exist (GPA reads finalized state: wait)
  await sleep(12);
  const out = path.join(__dirname, RUNDIR, 'timelock_scan_' + type + SUF + '.json');
  const sp = spawnSync('python3', ['-m', 'tripwire', 'scan', msPda.toBase58(), '--rpc', RPC, '--history', '5', '--json', out], { cwd: path.join(__dirname, '..'), encoding: 'utf8' });
  const rep = JSON.parse(fs.readFileSync(out, 'utf8'));
  res.scan = { exit: sp.status, level: rep.level, quorum: rep.quorum, remediation: rep.remediation.map((x: any) => x.id) };
  log({ step: 'tripwire scan during time lock', ...res.scan });
  // (c): replace m1 and m3 (remove both, add newm). Plain multisig: a config proposal is needed and executing it makes every older proposal stale
  const replActs = [{ __kind: 'RemoveMember', oldMember: m1.publicKey }, { __kind: 'RemoveMember', oldMember: m3.publicKey }, { __kind: 'AddMember', newMember: { key: newm.publicKey, permissions: perms } }];
  const approveBy = async (i: number, who: Keypair[]) => { for (const a of who) await send(new Transaction().add(multisig.instructions.proposalApprove({ multisigPda: msPda, transactionIndex: BigInt(i), member: a.publicKey })), [a]); };
  const configProp = async (i: number, acts: any[], label: string) => {
    await send(new Transaction().add(multisig.instructions.configTransactionCreate({ multisigPda: msPda, transactionIndex: BigInt(i), creator: m2.publicKey, actions: acts }), multisig.instructions.proposalCreate({ multisigPda: msPda, transactionIndex: BigInt(i), creator: m2.publicKey })), [m2]);
    await approveBy(i, [m2, e4]); await waitElapsed(msPda, i, TL + 1);
    return brief(await trySend([multisig.instructions.configTransactionExecute({ multisigPda: msPda, transactionIndex: BigInt(i), member: m2.publicKey })], [m2], label));
  };
  let nextIdx = act + 1;
  if (controlled) {
    for (const a of [multisig.instructions.multisigRemoveMember({ multisigPda: msPda, configAuthority: payer.publicKey, oldMember: m1.publicKey }), multisig.instructions.multisigRemoveMember({ multisigPda: msPda, configAuthority: payer.publicKey, oldMember: m3.publicKey }),
      multisig.instructions.multisigAddMember({ multisigPda: msPda, configAuthority: payer.publicKey, rentPayer: payer.publicKey, newMember: { key: newm.publicKey, permissions: perms } })]) await trySend([a], [payer], 'direct config command');
  } else res.config_exec_replace = await configProp(nextIdx++, replActs, 'config execute (replacement)');
  const ms2 = await multisig.accounts.Multisig.fromAccountAddress(conn, msPda);
  res.state_after_replacement = { members: ms2.members.map(m => m.key.toBase58().slice(0, 6)), timeLock: ms2.timeLock, stale: Number(ms2.staleTransactionIndex.toString()) }; log({ step: 'state after replacement', ...res.state_after_replacement });
  // (c) P3 was Approved before the replacement; time lock (still 60) has passed. Removed attacker key vs honest member. Controls: P1 not cancelled, P2 cancelled.
  await waitElapsed(msPda, 3, TL + 1);
  await rec('c_replaced_execute_P3_by_removed_m1', 3, () => execVault(msPda, 3, m1, 'c: removed m1 executes P3'));
  await rec('c_replaced_execute_P3_by_honest_m2', 3, () => execVault(msPda, 3, m2, 'c: honest m2 executes P3'));
  await rec('control_execute_P1_after_window_by_m2', 1, () => execVault(msPda, 1, m2, 'control: m2 executes P1 after window'));
  await rec('control_execute_P2_cancelled_after_window_by_m2', 2, () => execVault(msPda, 2, m2, 'control: m2 executes cancelled P2 after window'));
  // (d) raise time_lock to RAISE while a fresh proposal P_late is Approved (approved before the raise, 60 s would have been enough)
  const late = nextIdx++; await vaultProposal(msPda, m2, BigInt(late), [m2, e4], 'P-late (honest members, approved before the raise)');
  if (controlled) { await waitElapsed(msPda, late, TL + 1); res.d_waited_past_old_time_lock = true; await trySend([multisig.instructions.multisigSetTimeLock({ multisigPda: msPda, configAuthority: payer.publicKey, timeLock: RAISE })], [payer], 'd-raise: SetTimeLock direct'); }
  else res.config_exec_raise = await configProp(nextIdx++, [{ __kind: 'SetTimeLock', newTimeLock: RAISE }], 'config execute (raise time_lock)');
  await rec('d_raise_execute_Plate_after_60s_but_before_raise_by_m2', late, () => execVault(msPda, late, m2, 'd-raise: m2 executes P-late before RAISE s'));
  await waitElapsed(msPda, late, RAISE + 1);
  await rec('d_raise_execute_Plate_after_raise_by_m2', late, () => execVault(msPda, late, m2, 'd-raise: m2 executes P-late after RAISE s'));
  res.meta = { type, multisig: msPda.toBase58(), time_lock: TL, raise: RAISE };
  fs.writeFileSync(path.join(__dirname, RUNDIR, 'timelock_summary_' + type + SUF + '.json'), JSON.stringify(res, null, 1));
}

(async () => { const c = process.argv[2]; if (c === 'timelock') return timelock(process.argv[3] === 'controlled'); if (c === 'extra') return extra();  if (c === 'setup') await setup(); else if (c === 'rest') await rest(); else console.log('usage: setup | rest'); })().catch(e => { console.error(e); process.exit(1); });
