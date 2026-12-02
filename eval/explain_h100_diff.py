"""Why did the proxy run (official + publicnode) differ from a direct official-RPC rescan? For the 4 nonce accounts of 6mEY2i82.../AZTvQJTW... and the 2 Drift nonces:
getAccountInfo (still exists?) + oldest signature + creation tx, asked of BOTH RPCs. Mainnet read only, <=2 req/s per RPC. Output eval/compare_h100_diff.json"""
import json, os, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
RPCS = {'official': 'https://api.mainnet-beta.solana.com', 'publicnode': 'https://solana-rpc.publicnode.com'}
NONCES = ['3iEjjF8My2gckHxzZ5RCfWVfm8zWhsG9ENu1wTPzXo9o', 'FWGGpYPdh8EiBnCWbLGhNuYKYjtADs4P16BuPqHwLcRz', '7s7s6saC5LHZoLyBXLM3pCjpWaA7meyQdP8NiH9ktAeC', 'EmYEryTDXtuVCxrjNqJXbiwr4hfiJajd4g5P58vvhQnc']
def call(url, m, p):
    time.sleep(0.7)
    for i in range(5):
        try:
            r = urllib.request.Request(url, json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': m, 'params': p}).encode(), {'Content-Type': 'application/json', 'User-Agent': 'nonce-tripwire-eval'})
            j = json.loads(urllib.request.urlopen(r, timeout=60).read())
            return j.get('result') if 'error' not in j else {'error': j['error'].get('message', '')[:120]}
        except Exception as e: time.sleep(2 ** i); err = str(e)[:80]
    return {'error': err}
out = {}
for n in NONCES:
    o = out[n] = {}
    for name, url in RPCS.items():
        ai = call(url, 'getAccountInfo', [n, {'encoding': 'base64'}])
        sigs = call(url, 'getSignaturesForAddress', [n, {'limit': 1000}])
        row = {'account_exists': (ai or {}).get('value') is not None if isinstance(ai, dict) and 'error' not in ai else ai}
        if isinstance(sigs, list):
            row['n_sigs'] = len(sigs); old = sigs[-1]['signature'] if sigs else None
            row['oldest_sig'] = old; row['oldest_time'] = sigs[-1].get('blockTime') if sigs else None
            if old:
                tx = call(url, 'getTransaction', [old, {'encoding': 'json', 'maxSupportedTransactionVersion': 0}])
                row['oldest_tx'] = 'null' if tx is None else ('error:' + tx['error'] if 'error' in tx else 'ok')
        else: row['sigs'] = sigs
        o[name] = row
    print(n, json.dumps(o), flush=True)
json.dump(out, open(os.path.join(HERE, 'compare_h100_diff.json'), 'w'), indent=1)
