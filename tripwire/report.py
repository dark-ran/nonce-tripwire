"""JSON report + console table."""
import datetime, json
from .rules import LEVELS
from .util import utc_full
from . import remediation


def build(engine, timeline=(), meta=None, whitelist=()):
    state = {'threshold': engine.threshold, 'time_lock': engine.time_lock, 'members': sorted(engine.members), 'config_authority': engine.config_authority, 'masks': engine.masks}
    nonces = []
    for n in engine.nonces.values():
        nonces.append({**n, 'self_created': engine.self_created(n), 'member_held': n['authority'] in engine.members, 'whitelisted': n['nonce'] in engine.whitelist})
    return {'tool': 'nonce-tripwire', 'multisig': engine.multisig, 'generated_at': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
            'level': engine.level, 'quorum': dict(zip(('k', 'r'), engine.quorum()[:2])), 'min_removals': engine.min_removals(), 'state': state, 'alerts': engine.alerts, 'nonces': nonces, 'proposals': engine.proposals, 'spending_limits': engine.spending_limits, 'timeline': list(timeline),
            'remediation': remediation.drafts(state, nonces, whitelist, multisig=engine.multisig, proposals=engine.proposals) if engine.level in ('WARN', 'HIGH', 'CRITICAL') else [],
            'meta': meta or {}}


def console(rep, out=print):
    s = rep['state']
    q = rep.get('quorum', {})
    out(f"Multisig {rep['multisig']}  posture={rep['level']}  threshold={s['threshold']} time_lock={s['time_lock']}s members={len(s['members'])} k={q.get('k')} r={q.get('r')} min_removals={rep.get('min_removals')}")
    out(f"{'time (UTC)':<20} {'level':<9} {'codes':<10} message")
    for a in rep['alerts']:
        out(f"{utc_full(a['ts']):<20} {a['level']:<9} {','.join(a['codes']):<10} {a['messages'][0]}")
        for m in a['messages'][1:]: out(f"{'':<41}{m}")
    if rep['nonces']:
        out('Nonce accounts:')
        for n in rep['nonces']:
            out(f"  {n['nonce']}  authority={n['authority']}  member_held={n['member_held']}  self_created={n.get('self_created')}  alive={n['alive']}  whitelisted={n['whitelisted']}")
    if rep.get('spending_limits'):
        out('Spending limits (spend without proposal):')
        for l in rep['spending_limits']: out(f"  {l['address']}  mint={l.get('mint')} amount={l.get('amount')} period={l.get('period')} members={len(l.get('members') or [])} destinations={len(l.get('destinations') or [])}")
    mt = rep.get('meta') or {}
    hint = '' if mt.get('full_history') else ' (use --full-history to read the whole --days window)'
    lim = 'at 5000 signatures (--full-history cap)' if mt.get('full_history') else f"at --history={mt.get('history_per_member')}"
    if mt.get('history_truncated'): out(f"WARNING: member history truncated {lim} for {len(mt['history_truncated'])} member(s): older AuthorizeNonce/AdvanceNonce are not covered; spam signatures can push older evidence out of the window{hint}")
    if mt.get('ms_history_truncated'): out(f'WARNING: multisig history truncated: config changes inside --days may be missing{hint}')
    if mt.get('tx_unavailable'): out(f"WARNING: {len(mt['tx_unavailable'])} transaction(s) could not be read (getTransaction returned null or an unsupported version): AuthorizeNonce/AdvanceNonce in them are not covered")
    if mt.get('decode_failed'): out(f"WARNING: {len(mt['decode_failed'])} Squads transaction(s) could not be decoded (decode_failed): config changes / proposals in them are not covered")
    for r in rep['remediation']:
        out(f"[draft:{r['severity']}] {r['id']}: {r['explanation_en']}")


def dump(rep, path):
    with open(path, 'w') as f: json.dump(rep, f, indent=1, ensure_ascii=False)
