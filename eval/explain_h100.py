"""For every multisig with Tripwire h100 alerts, print each alert (level, codes, message) + scan info flags, from the RPC cache (re-reads only what is missing, <=2 req/s). Output eval/compare_h100_explain.json."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.dirname(HERE))
from tripwire import scan
from tripwire.rpc import RPC
rpc = RPC(url=sys.argv[1], cache_dir=os.path.join(os.path.dirname(HERE), '.cache'))
out = {}
for r in map(json.loads, open(os.path.join(HERE, 'compare_tripwire_h100_raw.jsonl'))):
    if not r.get('alerts') or r['set'] == 'drift': continue
    if set(r['codes']) == {'C5'}:  # C5-only (live spending limit, time_lock 0) is one rule: explain 3 examples, not all 40
        if sum(1 for v in out.values() if set(v['codes']) == {'C5'}) >= 3: continue
    eng, info = scan.scan(rpc, r['multisig'], history=100, days=30, ms_history=50)
    out[r['multisig']] = {'codes': r['codes'], 'level': eng.level, 'time_lock': eng.time_lock, 'alerts': [{'level': a['level'], 'codes': a['codes'], 'messages': a['messages']} for a in eng.alerts], 'info': {k: v for k, v in info.items() if k not in ('rpc',)}}
    print(r['multisig'], eng.level, flush=True)
json.dump(out, open(os.path.join(HERE, 'compare_h100_explain.json'), 'w'), indent=1, ensure_ascii=False, default=str)
