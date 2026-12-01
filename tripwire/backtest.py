"""Replay of frozen Drift data (fixtures/drift) in time order. No network.

This is a REPLAY, not a live run: it only contains accounts/transactions present in the frozen files. A live
getProgramAccounts at each moment would have returned exactly the nonce accounts that existed then; the fixtures
hold only the two nonce accounts found by the post-incident analysis, so other member nonces (if any) are unknown.
"""
import glob, json, os
from . import report, squads
from .nonce import tx_events
from .rules import Engine
from .util import utc_full

FIX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'fixtures', 'drift')
MS = '2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88'


def load_txs(fix=FIX):
    out = []
    for f in glob.glob(os.path.join(fix, 'tx_*.json')):
        r = json.load(open(f)).get('result')
        if r: out.append(r)
    return sorted(out, key=lambda r: (r['blockTime'], r['slot']))


def _err_name(err):
    try:
        c = err['InstructionError'][1]['Custom']; return f"{squads.ERRORS.get(c, '?')} ({c})"
    except Exception: return str(err)


def run(fix=FIX):
    eng, tl, idx = Engine(MS), [], 0
    created, failed_seen = None, set()
    for tx in load_txs(fix):
        for ev in tx_events(tx, MS, include_failed=True):
            t, row = ev['type'], {'ts': ev['ts'], 'sig': ev['sig'], 'kind': ev['type']}
            if ev.get('failed'):
                if ev['sig'] in failed_seen: continue
                failed_seen.add(ev['sig'])
                logs = [l for l in tx['meta']['logMessages'] if 'Error Code' in l]
                row.update(kind='failed_tx', label=f"FAILED {t} -> {_err_name(tx['meta']['err'])}: " + (logs[0].split('Error Code:')[1].split('. Error Message:')[0].strip() + ' / ' + logs[0].split('Error Message:')[1].strip() if logs else '')
                           + ' | actions: ' + '; '.join(squads.action_summary(a) for a in ev.get('actions', [])))
                tl.append(row); continue
            if t == 'nonce_init': row['label'] = f"InitializeNonce {ev['nonce']} authority={ev['authority']} payer={ev['payer']}"; row['post_hoc'] = created is None
            elif t == 'ms_create':
                created = ev['ts']; row['label'] = f"multisig created threshold={ev['threshold']}/{len(ev['members'])} time_lock={ev['time_lock']}s config_authority={ev['config_authority']}"
            elif t == 'nonce_advance': row['label'] = f"AdvanceNonce {ev['nonce']} by {ev['authority']} + Squads ops {ev['squads_ops']}"
            elif t == 'squads_op': row['label'] = 'Squads ' + ','.join(ev['ops'])
            elif t == 'ms_config': row['label'] = 'config ' + '; '.join(squads.action_summary(a) for a in ev['actions'])
            else: row['label'] = t
            if t == 'ms_config' and ev.get('proposed') or 'vaultTransactionCreate' in ev.get('ops', []) or 'vaultTransactionCreate' in ev.get('squads_ops', []):
                idx += 1; row['transaction_index'] = idx
                row['label'] += f" [transaction_index={idx}, inferred by counting successful creates]"
            tl.append(row)
            eng.feed(ev)
    final = squads.multisig_from_rpc_account(json.load(open(os.path.join(fix, 'acct_multisig.json')))['result']['value'])
    alerts = eng.alerts
    first = lambda lv: next((a for a in alerts if a['level'] in lv), None)
    u1 = next((a for a in alerts if 'U1' in a['codes']), None)
    m = {'mode': 'replay', 'source': 'fixtures/drift (frozen public-RPC responses)',
         'first_alert': first(('WARN', 'HIGH', 'CRITICAL')), 'first_high': first(('HIGH', 'CRITICAL')), 'first_critical': first(('CRITICAL',)), 'first_u1': u1,
         'index_check': {'inferred_last_index': idx, 'account_transaction_index': final['transactionIndex'], 'consistent': idx == final['transactionIndex']},
         'final_account': {'threshold': final['threshold'], 'time_lock': final['timeLock'], 'config_authority': final['configAuthority']}}
    crt = [r for r in tl if r.get('transaction_index')]
    atk = next((r for r in tl if r['kind'] == 'nonce_advance' and r.get('transaction_index')), None)
    if atk:
        prev = next((r for r in crt if r['transaction_index'] == atk['transaction_index'] - 1), None)
        m['attack_proposal'] = {'transaction_index': atk['transaction_index'], 'ts': atk['ts'], 'previous_index': prev and prev['transaction_index'], 'previous_ts': prev and prev['ts'],
                                'gap_seconds': prev and atk['ts'] - prev['ts']}
    if u1:
        for k in ('first_alert', 'first_high', 'first_critical'):
            if m[k]: m[k + '_lead_seconds'] = u1['ts'] - m[k]['ts']
    tl.sort(key=lambda r: r['ts'])
    return report.build(eng, tl, m), eng


def fmt_dur(s):
    d, r = divmod(int(s), 86400); h, r = divmod(r, 3600)
    return f"{d}d {h}h {r // 60}m {r % 60}s"


def render(rep, out=print):
    m = rep['meta']
    out('=== Nonce Tripwire backtest: Drift (REPLAY of frozen data; no network) ===')
    out(f"{'time (UTC)':<20} {'kind':<12} event")
    for r in rep['timeline']:
        if r['kind'] == 'squads_op': continue
        out(f"{utc_full(r['ts']):<20} {r['kind']:<12} {r['label']}" + ('   [before any watched multisig: post-hoc mark only, no alert]' if r.get('post_hoc') else ''))
    out('--- alerts ---')
    report.console({**rep, 'nonces': [], 'remediation': []}, out)
    for k, n in (('first_alert', 'first alert'), ('first_high', 'first HIGH+'), ('first_critical', 'first CRITICAL')):
        if m.get(k): out(f"{n}: {utc_full(m[k]['ts'])} [{m[k]['level']}] -> {fmt_dur(m[k + '_lead_seconds'])} before the U1 attack tx ({utc_full(m['first_u1']['ts'])})")
    a = m.get('attack_proposal')
    if a: out(f"attack proposal transaction_index={a['transaction_index']} at {utc_full(a['ts'])}; previous index {a['previous_index']} created {utc_full(a['previous_ts'])} ({a['gap_seconds']}s earlier)")
    out(f"index check: {m['index_check']}")
    out('--- remediation drafts (not sent) ---')
    for r in rep['remediation']: out(f"[{r['severity']}] {r['id']}: {r['explanation_en']}")
