"""Tripwire scan (history=0, same as eval/fp_sample.py) over the same 91 multisigs, on the same day as the nonce-guard / Overwatch runs.
Drift is run twice: history=0 (comparable to the sample) and the full default scan. Output eval/compare_tripwire_raw.jsonl (resumable).
usage: python3 eval/run_tripwire_sample.py RPC_URL"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.dirname(HERE))
from tripwire import scan
from tripwire.rpc import RPC
from run_nonceguard_sample import sample, DRIFT
OUT = os.path.join(HERE, 'compare_tripwire_raw.jsonl')
NONCE = ('N1', 'N2', 'F1', 'A2', 'U1', 'S1', 'P')
def sig_summary(eng):  # final signals by group (level >= WARN counted per signal; INFO listed apart): nonce signals vs config (C*) signals
    s = [v for v in eng.signals().values()]
    g = lambda f: [v for v in s if f(v[1])]
    top = lambda l: max([v[0] for v in l] or ['OK'], key=lambda x: ['OK', 'INFO', 'WARN', 'HIGH', 'CRITICAL'].index(x))
    n, c = g(lambda x: x in NONCE), g(lambda x: x.startswith('C'))
    return {'nonce_n': sum(v[0] != 'INFO' for v in n), 'nonce_lvl': top(n), 'cfg_n': sum(v[0] != 'INFO' for v in c), 'cfg_info': sum(v[0] == 'INFO' for v in c), 'cfg_lvl': top(c), 'by_code': {k: sum(1 for v in s if v[1] == k and v[0] != 'INFO') for k in sorted({v[1] for v in s})}}
rpc = RPC(url=sys.argv[1], cache_dir=os.path.join(os.path.dirname(HERE), '.cache'))
done = {(r['multisig'], r['history']) for r in map(json.loads, open(OUT))} if os.path.exists(OUT) else set()
jobs = [(t, a, 0) for t, a in sample()] + [('drift', DRIFT, 100)]
for tag, addr, hist in jobs:
    if (addr, hist) in done: continue
    try:
        eng, info = scan.scan(rpc, addr, history=hist, days=30, ms_history=0 if hist == 0 else 50)
        if info.get('gpa_error'): raise RuntimeError(info['gpa_error'])
        row = {'set': tag, 'multisig': addr, 'history': hist, 'ok': True, 'level': eng.level, 'alerts': len(eng.alerts), 'critical': sum(1 for a in eng.alerts if a['level'] == 'CRITICAL'), 'k': eng.quorum()[0], 'threshold': eng.threshold, 'codes': sorted({c for a in eng.alerts for c in a['codes']}), 'sig': sig_summary(eng)}
    except Exception as e: row = {'set': tag, 'multisig': addr, 'history': hist, 'ok': False, 'error': str(e)[:200]}
    open(OUT, 'a').write(json.dumps(row) + '\n'); print(addr, hist, row.get('level', 'FAIL'), flush=True)
