"""Scan / watch against a live RPC.

Live member nonces come from getProgramAccounts(System, dataSize=80, memcmp offset 8 = member key): the authority of
InitializeNonce/AuthorizeNonce sits in instruction data, so signature history of the member does NOT reveal creation.
Member history is still read for what it does show: AuthorizeNonce/AdvanceNonce (member signs) -> A2, U1.
"""
import time
from urllib.parse import urlsplit
from . import squads
from .nonce import decode_nonce_account, tx_events
from .rpc import RPCError
from .util import SYS, mask_urls, b58e
from .rules import Engine
import base64, hashlib


def load_multisig(rpc, addr):
    acc = rpc.account(addr)
    if not acc: raise ValueError('계정 없음: Squads 멀티시그 주소가 아님 (account not found: not a Squads multisig address)')
    if acc['owner'] != squads.SQUADS: raise ValueError(f'{addr} is not a Squads v4 multisig account')
    return squads.multisig_from_rpc_account(acc)


def engine_from(ms, addr, whitelist=()):
    return Engine(addr, [m['key'] for m in ms['members']], ms['threshold'], ms['timeLock'], ms['configAuthority'], whitelist,
                  masks={m['key']: m['mask'] for m in ms['members']}, rent_collector=ms.get('rentCollector'))


def all_signatures(rpc, addr, until=None, page=1000, cap=5000, min_time=None):
    """Newest-first signatures, following `before` pages to the end (or until `until`, or until a page reaches a blockTime before `min_time`). Returns (sigs, complete); stops at `cap` entries."""
    out, cursor = [], None
    while True:
        got = rpc.signatures(addr, limit=page, before=cursor, until=until)
        out += got
        if len(got) < page: return out, True
        if min_time and (got[-1].get('blockTime') or min_time) < min_time: return out, True
        if len(out) >= cap: return out, False
        cursor = got[-1]['signature']


def _creation(rpc, nonce, cap=5000):
    """Creation tx of a nonce account = oldest successful signature. Returns (event or None, unknown): unknown=True when the history is longer than `cap`
    or the creation transaction cannot be decoded."""
    sigs, complete = all_signatures(rpc, nonce, cap=cap)
    sigs = [x for x in sigs if not x.get('err')]
    if not complete or not sigs: return None, True
    for e in tx_events(rpc.tx(sigs[-1]['signature'])):
        if e['type'] == 'nonce_init' and e['nonce'] == nonce: return e, False
    return None, True


def discover_nonces(rpc, eng, members, info):
    """GPA per member -> nonce_state (+creation info for new nonces)."""
    known = set(eng.nonces)  # creation lookup only once per nonce
    info['_gpa_seen'] = seen = set()  # nonces the chain returned in this round (watch re-checks the others individually)
    for m in members:
        try: accs = rpc.nonces_by_authority(m)
        except RPCError as e:
            info['gpa_error'] = mask_urls(e)[:300]; return False
        for a in accs:
            d = decode_nonce_account(base64.b64decode(a['account']['data'][0]))
            if not d['initialized']: continue
            seen.add(a['pubkey'])
            ev = {'type': 'nonce_state', 'nonce': a['pubkey'], 'authority': d['authority'], 'alive': True, 'ts': int(time.time()), 'gpa': True}
            if a['pubkey'] not in known:
                c, ev['creation_unknown'] = _creation(rpc, a['pubkey'])
                if c: ev.update(ts=c['ts'], created_ts=c['ts'], created_sig=c['sig'], payer=c['payer'], signers=c['signers'], init_authority=c['authority'])
            eng.feed(ev)
    return True


def refresh_nonce(rpc, eng, n):
    """Re-read one nonce account (getAccountInfo): current authority and liveness replace what history/an older snapshot said."""
    acc = rpc.account(n['nonce']); ev = {'type': 'nonce_state', 'nonce': n['nonce'], 'authority': n['authority'], 'alive': False, 'ts': int(time.time())}
    if acc and acc['owner'] == SYS:
        try:
            d = decode_nonce_account(base64.b64decode(acc['data'][0]))
            if d['initialized']: ev.update(authority=d['authority'], alive=True, gpa=True)  # read from the chain: history must not overwrite it
        except ValueError: pass  # not an 80-byte nonce account (closed and reused): alive stays False
    eng.feed(ev)


def _tx(rpc, sg):
    """getTransaction result, or None when it has no usable meta (treated as unavailable like a null answer)."""
    tx = rpc.tx(sg)
    return None if isinstance(tx, dict) and not tx.get('meta') else tx


def _trunc(info, key, what):
    if info is not None: info.setdefault(key, []).append(what)


NULL_TX_TRIES = 3  # watch: a signature whose getTransaction answers null is retried this many polls, then recorded in info['tx_unavailable']


def member_history(rpc, eng, members, limit, since=None, seen=None, info=None, pending=None, min_time=None, config=False):
    """AuthorizeNonce / AdvanceNonce signed by members; events fed oldest first. With `since` (watch) every signature newer than it is read (paged).
    With `min_time` (scan --full-history) every signature newer than that time is read (paged, cap 5000 per member) instead of `limit` signatures.
    config=True (watch; `members` then also lists the multisig address): proposals and spending-limit add/remove of this multisig are fed as live events (no observe_only).
    A signature is marked `seen` only after it was processed; on an RPC error the events already collected are still fed, then the error propagates."""
    evs, tried = [], set()

    def process(sg):
        if sg in tried: return  # same transaction listed under two members
        tried.add(sg); tx = _tx(rpc, sg)
        if tx is None and pending is not None:  # not yet visible / pruned: do NOT mark seen, retry next poll
            pending[sg] = pending.get(sg, 0) + 1
            if pending[sg] < NULL_TX_TRIES: return
            _trunc(info, 'tx_unavailable', sg)
        elif tx is None: _trunc(info, 'tx_unavailable', sg)  # scan: no retry, but the gap is reported
        if pending is not None: pending.pop(sg, None)
        for e in tx_events(tx, eng.multisig, include_failed=False):  # eng.multisig: only Squads calls on THIS multisig count for U1
            if e['type'] == 'decode_failed': _trunc(info, 'decode_failed', sg)
            if e['type'] in ('nonce_authorize', 'nonce_advance', 'nonce_withdraw'): evs.append(e)
            elif config and e['type'] == 'ms_config':  # applied changes of state fields are already reported by the snapshot diff of _poll: only proposals and spending limits are new here
                acts = e['actions'] if e.get('proposed') else [a for a in e['actions'] if a['variant'] in ('AddSpendingLimit', 'RemoveSpendingLimit')]
                if acts: evs.append({**e, 'actions': acts})
        if seen is not None: seen.add(sg)
    try:
        for m in members:
            if since and since.get(m):
                sigs, complete = all_signatures(rpc, m, until=since[m])
                if not complete: _trunc(info, 'history_truncated', m)
            elif min_time:
                sigs, complete = all_signatures(rpc, m, min_time=min_time)
                if not complete: _trunc(info, 'history_truncated', m)
                sigs = [x for x in sigs if (x.get('blockTime') or min_time) >= min_time]
            else:
                sigs = rpc.signatures(m, limit=limit)
                if len(sigs) >= limit: _trunc(info, 'history_truncated', m)  # older signatures exist beyond --history
            for s in sigs:
                if seen is not None and s['signature'] in seen: continue
                if s.get('err'):
                    if seen is not None: seen.add(s['signature'])
                else: process(s['signature'])
        for sg in list(pending or ()):  # null answers of earlier polls (their signatures are older than `since` now)
            if seen is None or sg not in seen: process(sg)
    finally:
        for e in sorted(evs, key=lambda e: (e['ts'], e['slot'])): eng.feed(e)


LIVE_PAST = ('AddSpendingLimit', 'RemoveSpendingLimit', 'SetRentCollector')


def multisig_history(rpc, eng, addr, limit, days, info=None, full=False):
    cut = time.time() - days * 86400; evs = []
    if full:
        sigs, complete = all_signatures(rpc, addr, min_time=cut)
        if not complete: _trunc(info, 'ms_history_truncated', addr)
    else: sigs = rpc.signatures(addr, limit=limit)
    if not full and len(sigs) >= limit and (sigs[-1].get('blockTime') or 0) >= cut: _trunc(info, 'ms_history_truncated', addr)  # the window of `days` is not fully covered
    for s in sigs:
        if (s.get('blockTime') or 0) < cut or s.get('err'): continue
        tx = _tx(rpc, s['signature'])
        if tx is None: _trunc(info, 'tx_unavailable', s['signature']); continue
        for e in tx_events(tx, addr):
            if e['type'] == 'decode_failed': _trunc(info, 'decode_failed', s['signature'])
            if e['type'] != 'ms_config': continue
            live = [a for a in e['actions'] if a['variant'] in LIVE_PAST]  # C5-C7 have no before-value to compare: the event itself is the risk, so it counts as real
            rest = [a for a in e['actions'] if a['variant'] not in LIVE_PAST]
            if live: evs.append({**e, 'actions': live, 'history': True})
            if rest: evs.append({**e, 'actions': rest, 'observe_only': True})
    for e in sorted(evs, key=lambda e: (e['ts'], e['slot'])): eng.feed(e)


def refresh_spending_limits(rpc, eng, addr, info):
    """Current SpendingLimit accounts of the multisig (getProgramAccounts on Squads: discriminator + multisig at offset 8) -> state event. False on RPC failure (info['gpa_error'], like the nonce GPA)."""
    disc = b58e(hashlib.sha256(b'account:SpendingLimit').digest()[:8])
    try:
        accs = rpc.call('getProgramAccounts', [squads.SQUADS, {'encoding': 'base64', 'filters': [{'memcmp': {'offset': 0, 'bytes': disc}}, {'memcmp': {'offset': 8, 'bytes': addr}}]}])
        limits = []
        for a in accs:
            d, _ = squads._read_acct('SpendingLimit', base64.b64decode(a['account']['data'][0]))
            limits.append({'address': a['pubkey'], 'mint': d['mint'], 'amount': d['amount'], 'period': d['period']['variant'], 'vault_index': d['vaultIndex'],
                           'members': d['members'], 'destinations': d['destinations']})
    except (RPCError, ValueError, KeyError) as e:  # ValueError: an undecodable account must not pass as "no limits"
        info.setdefault('gpa_error', 'spending limits: ' + mask_urls(e)[:280]); return False
    eng.feed({'type': 'spending_limits', 'ts': int(time.time()), 'sig': None, 'limits': sorted(limits, key=lambda l: l['address'])})
    return True


def proposals(rpc, addr):
    """Active and Approved proposals of a multisig: getProgramAccounts(Squads, Proposal discriminator + multisig + status variant byte at offset 48)."""
    import hashlib
    from .util import b58e
    disc = b58e(hashlib.sha256(b'account:Proposal').digest()[:8]); out = []
    for variant in (1, 3):  # Active, Approved
        for a in rpc.call('getProgramAccounts', [squads.SQUADS, {'encoding': 'base64', 'filters': [
                {'memcmp': {'offset': 0, 'bytes': disc}}, {'memcmp': {'offset': 8, 'bytes': addr}}, {'memcmp': {'offset': 48, 'bytes': b58e(bytes([variant]))}}]}]):
            p, _ = squads._read_acct('Proposal', base64.b64decode(a['account']['data'][0]))
            st = p['status']
            out.append({'proposal': a['pubkey'], 'transaction_index': p['transactionIndex'], 'status': st['variant'], 'timestamp': st.get('timestamp'),
                        'approved': p['approved'], 'cancelled': p['cancelled']})
    return sorted(out, key=lambda x: x['transaction_index'])


def scan(rpc, addr, whitelist=(), history=100, days=30, ms_history=50, full_history=False):
    getattr(rpc, 'check_connect', lambda: None)()  # unreachable host -> RPCConnectError in seconds, not a minute of retries
    info = {'rpc': urlsplit(rpc.url).hostname, 'history_per_member': history, 'days': days, 'full_history': full_history}
    ms = load_multisig(rpc, addr)
    eng = engine_from(ms, addr, whitelist)
    members = [m['key'] for m in ms['members']]
    info['gpa_ok'] = discover_nonces(rpc, eng, members, info)
    cut = time.time() - days * 86400 if full_history else None
    if history or full_history: member_history(rpc, eng, members, history, info=info, min_time=cut)
    if ms_history or full_history: multisig_history(rpc, eng, addr, ms_history, days, info=info, full=full_history)
    # liveness/authority check of nonces seen only through history (GPA-found ones were just read from the chain)
    for n in list(eng.nonces.values()):
        if n['authority'] is not None and not n.get('verified') and not n.get('auth_confirmed'):
            n['verified'] = True; refresh_nonce(rpc, eng, n)
    try: eng.proposals = proposals(rpc, addr)
    except RPCError as e: info['proposals_error'] = mask_urls(e)[:300]
    info['gpa_ok'] = refresh_spending_limits(rpc, eng, addr, info) and info['gpa_ok']
    info['creation_unknown'] = sum(1 for n in eng.nonces.values() if n['creation_unknown'])
    info.pop('_gpa_seen', None)
    info['rpc_calls'] = rpc.calls
    return eng, info
