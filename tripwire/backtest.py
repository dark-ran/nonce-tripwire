"""Replay of frozen Drift data (fixtures/drift) in time order. No network.

This is a REPLAY, not a live run: it only contains accounts/transactions present in the frozen files. A live
getProgramAccounts at each moment would have returned exactly the nonce accounts that existed then; the fixtures
hold only the five nonce accounts found by the post-incident analysis, so other member nonces (if any) are unknown.
"""
import glob, json, os
from . import report, squads
from .nonce import tx_events
from .rules import Engine
from .util import utc_full

FIX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'fixtures', 'drift')
MS = '2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88'
MS_OLD = '61ApQqLoWVfTuzua9c22SWMj78RGv77x6Z2kzcJVGNjP'  # Drift's Security Council multisig before the admin handover to MS (vault E1admb... was the Drift admin)
HANDOVER = '9zJGhyotEes1'  # signature prefix: MS_OLD executed Drift update_admin -> vault of MS (on-chain "migration")
PRESS_MIGRATION_UTC = 1774569600  # 2026-03-27 00:00 UTC: the date the Drift thread / BlockSec / Range / QuillAudits give for the migration (no on-chain event found that day)


def load_txs(fix=FIX):
    out = []
    for f in glob.glob(os.path.join(fix, 'tx_*.json')):
        r = json.load(open(f)).get('result')
        if r: out.append(r)
    return sorted(out, key=lambda r: (r.get('blockTime') or 0, r['slot']))


def _err_name(err):
    try:
        c = err['InstructionError'][1]['Custom']; return f"{squads.ERRORS.get(c, '?')} ({c})"
    except Exception: return str(err)


def _first(alerts, lv): return next((a for a in alerts if a['level'] in lv), None)


def run_old(fix=FIX):
    """Same replay for the multisig that was Drift's admin until 2026-03-26 01:46 UTC. Its account is the current one; no config
    instruction touched it in 03-20..03-26 (docs/reproduce.md), so it is also the 03-24 state. Nonce events only (no U1: the attack ran on MS)."""
    ms = squads.multisig_from_rpc_account(json.load(open(os.path.join(fix, 'acct_multisig_old.json')))['result']['value'])
    eng = Engine(MS_OLD, [m['key'] for m in ms['members']], ms['threshold'], ms['timeLock'], ms['configAuthority'], masks={m['key']: m['mask'] for m in ms['members']})
    rows = []
    for tx in load_txs(fix):
        for ev in tx_events(tx, MS_OLD):
            if ev['type'] != 'nonce_init': continue
            eng.feed(ev); rows.append({'ts': ev['ts'], 'nonce': ev['nonce'], 'authority': ev['authority'], 'member': ev['authority'] in eng.members})
    return {'multisig': MS_OLD, 'threshold': ms['threshold'], 'time_lock': ms['timeLock'], 'members': sorted(eng.members), 'nonce_inits': rows,
            'first_high': _first(eng.alerts, ('HIGH', 'CRITICAL')), 'first_critical': _first(eng.alerts, ('CRITICAL',)), 'level': eng.level}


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
    old = run_old(fix) if os.path.exists(os.path.join(fix, 'acct_multisig_old.json')) else None
    if u1:
        if old:
            for k in ('first_high', 'first_critical'):
                if old[k]: old[k + '_lead_seconds'] = u1['ts'] - old[k]['ts']
            m['old_multisig'] = old
        hp = glob.glob(os.path.join(fix, f'tx_{HANDOVER[:6]}*.json'))
        if hp:
            hts = json.load(open(hp[0]))['result']['blockTime']
            m['handover'] = {'ts': hts, 'sig': HANDOVER, 'first_high_lead_seconds': u1['ts'] - max(hts, m['first_high']['ts']), 'first_critical_lead_seconds': u1['ts'] - m['first_critical']['ts']}
        m['press_migration'] = {'ts': PRESS_MIGRATION_UTC, 'first_high_lead_seconds_upper': u1['ts'] - PRESS_MIGRATION_UTC, 'first_high_lead_seconds_lower': u1['ts'] - PRESS_MIGRATION_UTC - 86400}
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
    h, o, pm = m.get('handover'), m.get('old_multisig'), m.get('press_migration')
    if h: out(f"lead from on-chain admin handover ({utc_full(h['ts'])}): first HIGH {fmt_dur(h['first_high_lead_seconds'])}, first CRITICAL {fmt_dur(h['first_critical_lead_seconds'])}")
    if pm: out(f"lead from press-reported migration date 03-27 (00:00 UTC upper, 24h later lower): first HIGH {fmt_dur(pm['first_high_lead_seconds_lower'])} .. {fmt_dur(pm['first_high_lead_seconds_upper'])}")
    if o: out(f"old multisig {o['multisig']} (t={o['threshold']}/{len(o['members'])}): first HIGH {utc_full(o['first_high']['ts'])} ({fmt_dur(o['first_high_lead_seconds'])} before), first CRITICAL {utc_full(o['first_critical']['ts'])} ({fmt_dur(o['first_critical_lead_seconds'])} before)")
    out(f"index check: {m['index_check']}")
    out('--- remediation drafts (not sent) ---')
    for r in rep['remediation']: out(f"[{r['severity']}] {r['id']}: {r['explanation_en']}")
