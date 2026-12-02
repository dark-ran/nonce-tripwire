"""False-positive measurement on a random sample of real Squads v4 multisigs (mainnet, public RPC, <=2 req/s).

Step 1: getProgramAccounts(Squads, memcmp discriminator 'Multisig', dataSlice length 0) -> all multisig addresses.
Step 2: random sample (fixed seed); getMultipleAccounts -> keep real multisigs with >=2 members.
Step 3: per multisig: last signature time (active in last DAYS?), then scan (member live nonces via System GPA, creation lookup).
Only multisigs actually scanned are counted. Results append to eval/fp_runs.jsonl; eval/fp_result.md is rebuilt from it.
usage: python eval/fp_sample.py [--n 300] [--budget-min 40] [--days 30] [--seed 1] | --report-only
"""
import argparse, base64, collections, hashlib, json, os, random, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.dirname(HERE))
from tripwire import scan, squads
from tripwire.rpc import RPC
from tripwire.util import b58e

RUNS, OUT = os.path.join(HERE, 'fp_runs.jsonl'), os.path.join(HERE, 'fp_result.md')
ARUNS = os.path.join(HERE, 'fp_runs_active.jsonl')
IRUNS = os.path.join(HERE, 'fp_runs_indep.jsonl')


def recent_active(rpc, want, budget_s):
    """Distinct multisigs touched by the newest successful Squads program transactions (paged getSignaturesForAddress -> decoded instruction accounts)."""
    from tripwire.nonce import tx_instructions
    found, seen, before, t0, ntx = [], set(), None, time.time(), 0
    while len(found) < want and time.time() - t0 < budget_s:
        sigs = rpc.signatures(squads.SQUADS, limit=1000, before=before)
        if not sigs: break
        before = sigs[-1]['signature']
        for sg in sigs:
            if sg.get('err'): continue
            if len(found) >= want or time.time() - t0 > budget_s: break
            tx = rpc.tx(sg['signature']); ntx += 1
            if not tx: continue
            _, ixs = tx_instructions(tx)
            for _, prog, d, acc in ixs:
                if prog == squads.SQUADS:
                    x = squads.decode_ix(d, acc); m = x and x['accounts'].get('multisig')
                    if m and m not in seen: seen.add(m); found.append(m)
    print('discovery: txs read', ntx, 'distinct multisigs', len(found), flush=True)
    return found


def prior_addresses():
    """Every multisig scanned in earlier runs (random, active, before/after S1): the independent sample must not contain any of them."""
    out = set()
    for f in ('fp_runs.jsonl', 'fp_runs_active.jsonl'):  # the pre-S1 run scanned the same addresses as fp_runs_active.jsonl
        p = os.path.join(HERE, f)
        if os.path.exists(p): out |= {r['multisig'] for r in map(json.loads, open(p)) if 'multisig' in r}
    return out


def list_multisigs(rpc):
    disc = b58e(hashlib.sha256(b'account:Multisig').digest()[:8])
    r = rpc.call('getProgramAccounts', [squads.SQUADS, {'encoding': 'base64', 'dataSlice': {'offset': 0, 'length': 0}, 'filters': [{'memcmp': {'offset': 0, 'bytes': disc}}]}])
    return [x['pubkey'] for x in r]


def report(path=None, title='random sample of ALL multisig accounts'):
    path = path or RUNS
    rows = [json.loads(l) for l in open(path)] if os.path.exists(path) else []
    if not rows: return
    meta = rows[0]['meta']; rows = [r for r in rows if 'level' in r]
    lv = collections.Counter(r['level'] for r in rows); act = [r for r in rows if r['active']]
    la = collections.Counter(r['level'] for r in act)
    codes = collections.Counter(c for r in rows for c in r['codes'])
    L = [f'## {title}', '',
         f"- run date: {meta['date']} UTC, seed {meta['seed']}, RPC: public mainnet-beta (<=2 req/s)",
         f"- population: {meta['population']} Squads Multisig accounts (getProgramAccounts count at run time)",
         f"- scanned multisigs (>=2 members, scan finished): **{len(rows)}**; skipped (single member / error): {meta.get('skipped', 'not recorded')}",
         f"- active = at least one transaction in the last {meta['days']} days: {len(act)} of {len(rows)}", '',
         '| posture | all scanned | active only |', '|---|---|---|']
    for k in ('OK', 'INFO', 'WARN', 'HIGH', 'CRITICAL'): L.append(f'| {k} | {lv.get(k, 0)} | {la.get(k, 0)} |')
    L += ['', f"alert codes seen (multisigs): {dict(codes)}", '',
          f"time_lock==0 multisigs in sample: {sum(1 for r in rows if r['time_lock'] == 0)} of {len(rows)} (this is a state; it alone raises nothing)", '',
          'Multisigs with any member-held nonce (details):', '', '| multisig | level | threshold/members | k | codes | active |', '|---|---|---|---|---|---|']
    for r in rows:
        if r['level'] not in ('OK',): L.append(f"| {r['multisig']} | {r['level']} | {r['threshold']}/{r['members']} | {r['k']} | {','.join(r['codes'])} | {r['active']} |")
    return L


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--n', type=int, default=300); ap.add_argument('--budget-min', type=float, default=40)
    ap.add_argument('--days', type=int, default=30); ap.add_argument('--seed', type=int, default=1); ap.add_argument('--report-only', action='store_true'); ap.add_argument('--discover-min', type=float, default=15); ap.add_argument('--active', action='store_true', help='sample multisigs seen in the newest program transactions')
    ap.add_argument('--independent', action='store_true', help='new activity sample (like --active) that excludes every multisig already scanned in earlier runs; output fp_runs_indep.jsonl')
    ap.add_argument('--rescan', help='re-scan exactly the multisigs of this earlier run file (jsonl) with the current rules; output goes to fp_runs_active.jsonl')
    a = ap.parse_args()
    if a.report_only: return write_all()
    rpc = RPC(cache_dir=os.path.join(os.path.dirname(HERE), '.cache'))
    global RUNS
    if a.rescan:
        RUNS = ARUNS; allm = [r['multisig'] for r in map(json.loads, open(a.rescan)) if 'level' in r]; a.n = len(allm); print('rescan', len(allm), flush=True)
    elif a.active or a.independent:
        RUNS = IRUNS if a.independent else ARUNS
        used = prior_addresses() if a.independent else set()
        allm = [m for m in recent_active(rpc, int(a.n * 1.8) + 40, a.discover_min * 60) if m not in used]; print('active candidates', len(allm), 'excluded earlier', len(used), flush=True)
    else:
        allm = list_multisigs(rpc); print('population', len(allm), flush=True); random.Random(a.seed).shuffle(allm)
    open(RUNS, 'w').write(json.dumps({'meta': {'date': time.strftime('%Y-%m-%d %H:%M', time.gmtime()), 'seed': a.seed, 'population': len(allm) if not (a.active or a.rescan or a.independent) else ('n/a (newest Squads program txs, excluding every multisig of the earlier runs)' if a.independent else 'n/a (newest Squads program txs; rescan = same addresses as the earlier run)'), 'days': a.days}}) + '\n')
    t0, done, skipped, cut = time.time(), 0, 0, time.time() - a.days * 86400
    for addr in allm:
        if done >= a.n or time.time() - t0 > a.budget_min * 60: break
        try:
            ms = scan.load_multisig(rpc, addr)
            if len(ms['members']) < 2: skipped += 1; continue
            s = rpc.signatures(addr, limit=1)
            active = bool(s and (s[0].get('blockTime') or 0) >= cut)
            eng, info = scan.scan(rpc, addr, history=0, days=a.days, ms_history=0)
            if info.get('gpa_error'): raise RuntimeError(info['gpa_error'])
            row = {'multisig': addr, 'level': eng.level, 'threshold': ms['threshold'], 'members': len(ms['members']), 'time_lock': ms['timeLock'], 'k': eng.quorum()[0],
                   'codes': sorted({c for al in eng.alerts for c in al['codes']}), 'active': active}
        except Exception as e:
            skipped += 1; print('skip', addr, str(e)[:120], flush=True); row = None
        if row:
            done += 1; open(RUNS, 'a').write(json.dumps(row) + '\n')
            if done % 10 == 0: print(done, 'scanned', round(time.time() - t0), 's', flush=True)
    rows = open(RUNS).read().split('\n'); m = json.loads(rows[0]); m['meta']['skipped'] = skipped
    open(RUNS, 'w').write(json.dumps(m) + '\n' + '\n'.join(rows[1:]))
    write_all()


def write_all():
    L = ['# False-positive measurement (mainnet Squads v4, measured values only)', '']
    for path, title in ((os.path.join(HERE, 'fp_runs.jsonl'), 'random sample of ALL multisig accounts'), (os.path.join(HERE, 'archive', 'fp_runs_active_before_S1.jsonl'), 'BEFORE (S1 도입 전; rules v2, no S1): multisigs seen in the newest Squads program transactions (activity-biased)'), (ARUNS, 'AFTER (rules v2.1 with S1): the same multisigs re-scanned'), (IRUNS, 'INDEPENDENT SAMPLE (rules v2.1 as is, none of these multisigs was scanned or used to tune a rule before)')):
        r = report(path, title)
        if r: L += r + ['']
    L += ['## Method and limits', '',
          '- Detection uses getProgramAccounts on the System program (80-byte accounts, authority = member). Only live nonces are visible; closed ones are not.',
          '- Member signature history (AuthorizeNonce/AdvanceNonce) and multisig history were NOT read here (history=0): A2, U1 and C-events cannot appear in this table.',
          '- First table is uniform random over all Multisig accounts (mostly dormant/test); second table is biased to multisigs active right now and to the busiest ones.',
          '- A WARN/HIGH here means a member key is the authority of a live nonce account; it was not investigated whether it is benign or spam.']
    ap = os.path.join(HERE, 'fp_analysis.md')
    if os.path.exists(ap): L += ['', '## Analysis, S1 re-measurement, independent sample', '', 'See `eval/fp_analysis.md` (single copy; not repeated here). ' + 'The Tripwire / nonce-guard / Overwatch comparison on 91 multisigs is `eval/compare_sample.md`.']
    open(OUT, 'w').write('\n'.join(L) + '\n'); print('\n'.join(L))


if __name__ == '__main__': main()
