"""Scan / watch against a live RPC.

Live member nonces come from getProgramAccounts(System, dataSize=80, memcmp offset 8 = member key): the authority of
InitializeNonce/AuthorizeNonce sits in instruction data, so signature history of the member does NOT reveal creation.
Member history is still read for what it does show: AuthorizeNonce/AdvanceNonce (member signs) -> A2, U1.
"""
import time
from . import squads
from .nonce import decode_nonce_account, tx_events
from .rpc import RPCError
from .rules import Engine
import base64


def load_multisig(rpc, addr):
    acc = rpc.account(addr)
    if not acc or acc['owner'] != squads.SQUADS: raise ValueError(f'{addr} is not a Squads v4 multisig account')
    return squads.multisig_from_rpc_account(acc)


def engine_from(ms, addr, whitelist=(), slack=0):
    return Engine(addr, [m['key'] for m in ms['members']], ms['threshold'], ms['timeLock'], ms['configAuthority'], whitelist, slack,
                  masks={m['key']: m['mask'] for m in ms['members']})


def _creation(rpc, nonce, max_sigs=1000):
    """Creation tx of a nonce account: oldest signature of the account (None if history too long)."""
    sigs = rpc.signatures(nonce, limit=max_sigs)
    if not sigs or len(sigs) >= max_sigs: return None
    tx = rpc.tx(sigs[-1]['signature'])
    for e in tx_events(tx):
        if e['type'] == 'nonce_init' and e['nonce'] == nonce: return e
    return None


def discover_nonces(rpc, eng, members, info):
    """GPA per member -> nonce_state (+creation info for new nonces)."""
    known = set(eng.nonces)  # creation lookup only once per nonce
    for m in members:
        try: accs = rpc.nonces_by_authority(m)
        except RPCError as e:
            info['gpa_error'] = str(e)[:300]; return False
        for a in accs:
            d = decode_nonce_account(base64.b64decode(a['account']['data'][0]))
            if not d['initialized']: continue
            ev = {'type': 'nonce_state', 'nonce': a['pubkey'], 'authority': d['authority'], 'alive': True, 'ts': int(time.time())}
            if a['pubkey'] not in known:
                c = _creation(rpc, a['pubkey'])
                if c: ev.update(ts=c['ts'], created_ts=c['ts'], created_sig=c['sig'], payer=c['payer'], signers=c['signers'], init_authority=c['authority'])
            eng.feed(ev)
    return True


def member_history(rpc, eng, members, limit, since=None, seen=None):
    """AuthorizeNonce / AdvanceNonce signed by members; events fed oldest first."""
    evs = []
    for m in members:
        for s in rpc.signatures(m, limit=limit, until=since.get(m) if since else None):
            if seen is not None:
                if s['signature'] in seen: continue
                seen.add(s['signature'])
            if s.get('err'): continue
            for e in tx_events(rpc.tx(s['signature']), include_failed=False):
                if e['type'] in ('nonce_authorize', 'nonce_advance', 'nonce_withdraw'): evs.append(e)
    for e in sorted(evs, key=lambda e: (e['ts'], e['slot'])): eng.feed(e)


def multisig_history(rpc, eng, addr, limit, days):
    cut = time.time() - days * 86400; evs = []
    for s in rpc.signatures(addr, limit=limit):
        if (s.get('blockTime') or 0) < cut or s.get('err'): continue
        for e in tx_events(rpc.tx(s['signature']), addr):
            if e['type'] == 'ms_config': e['observe_only'] = True; evs.append(e)
    for e in sorted(evs, key=lambda e: (e['ts'], e['slot'])): eng.feed(e)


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


def scan(rpc, addr, whitelist=(), slack=0, history=100, days=30, ms_history=50):
    info = {'rpc': rpc.url if 'key' not in rpc.url.lower() else '<redacted>', 'history_per_member': history, 'days': days}
    ms = load_multisig(rpc, addr)
    eng = engine_from(ms, addr, whitelist, slack)
    members = [m['key'] for m in ms['members']]
    info['gpa_ok'] = discover_nonces(rpc, eng, members, info)
    if history: member_history(rpc, eng, members, history)
    if ms_history: multisig_history(rpc, eng, addr, ms_history, days)
    # liveness check of nonces seen only through history
    for n in list(eng.nonces.values()):
        if n['authority'] is not None and not n.get('verified'):
            acc = rpc.account(n['nonce']); n['verified'] = True
            if not acc or acc['owner'] != '11111111111111111111111111111111' or acc['space'] != 80: eng.feed({'type': 'nonce_state', 'nonce': n['nonce'], 'authority': n['authority'], 'alive': False, 'ts': int(time.time())})
    try: eng.proposals = proposals(rpc, addr)
    except RPCError as e: info['proposals_error'] = str(e)[:300]
    info['rpc_calls'] = rpc.calls
    return eng, info
