"""Spending limits / rent_collector on the real paths: scan --days window, GPA state, watch polls of the multisig address, diff_state, URL masking of errors."""
import base64, hashlib, struct, time
from tripwire import nonce, scan, squads, watch
from tripwire.rpc import RPCError
from tripwire.rules import Engine
from tripwire.util import b58e

M1, M2, M3 = ['M1' + '1' * 30, 'M2' + '1' * 30, 'M3' + '1' * 30]
ADD = {'variant': 'AddSpendingLimit', 'mint': 'MINT', 'amount': 5, 'members': [M1], 'destinations': []}
RENT = {'variant': 'SetRentCollector', 'newRentCollector': 'RC'}
LOWER = {'variant': 'SetTimeLock', 'newTimeLock': 10}
def eng(time_lock=3600): return Engine('MS', [M1, M2, M3], 2, time_lock, 'x')


class HistRPC:
    """One multisig signature; tx_events is replaced by `events`."""
    url = 'http://h'; calls = 0
    def __init__(self, bt=None): self.bt = bt or int(time.time())
    def signatures(self, addr, limit=1000, before=None, until=None): return [{'signature': 'sg1', 'blockTime': self.bt, 'err': None}]
    def tx(self, sg): return {'meta': {'err': None}}


def run_history(monkeypatch, actions, time_lock=3600, **kw):
    e = eng(time_lock)
    monkeypatch.setattr(scan, 'tx_events', lambda tx, addr: [{'type': 'ms_config', 'ts': int(time.time()), 'slot': 1, 'sig': 'sg1', 'multisig': addr, 'proposed': False, 'actions': actions}])
    scan.multisig_history(HistRPC(), e, 'MS', 50, 30, info={}, **kw)
    return e


def test_scan_window_reports_spending_limit_and_rent_collector_as_real_events(monkeypatch):
    e = run_history(monkeypatch, [ADD, RENT, LOWER])
    by = {c['code']: c for c in e.c_events}
    assert not by['C5']['past'] and not by['C7']['past'] and 'C1' not in by  # SetTimeLock stays observe_only: the first past value has no before-value
    assert e.level == 'WARN' and 'C5' in e.alerts[-1]['codes']
    assert run_history(monkeypatch, [ADD], time_lock=0).level == 'HIGH'
    assert e.rent_collector is None  # a past event never rewrites the state


def test_tx_without_meta_is_unavailable_not_a_crash():
    assert nonce.tx_events({'meta': None, 'slot': 1, 'transaction': {}}) == []
    info = {}; scan.multisig_history(type('R', (HistRPC,), {'tx': lambda s, sg: {'meta': None}})(), eng(), 'MS', 50, 30, info=info)
    assert info['tx_unavailable'] == ['sg1']


def limit_account(multisig, amount=7, members=(b58e(bytes([1]) * 32),), destinations=()):
    from tripwire.util import b58d
    b = hashlib.sha256(b'account:SpendingLimit').digest()[:8] + b58d(multisig).rjust(32, b'\0') + bytes(32) + bytes([0]) + bytes(32) + struct.pack('<Q', amount) + bytes([1])
    b += struct.pack('<QqB', amount, 0, 255) + struct.pack('<I', len(members)) + b''.join(b58d(m) for m in members) + struct.pack('<I', len(destinations))
    return {'pubkey': 'LIM1', 'account': {'data': [base64.b64encode(b).decode(), 'base64']}}


class GpaRPC:
    url = 'http://h'; calls = 0
    def __init__(self, res): self.res = res
    def call(self, m, p):
        if isinstance(self.res, Exception): raise self.res
        self.seen = p; return self.res


def test_existing_spending_limit_is_state_event_and_listed(monkeypatch):
    from tripwire.util import b58e
    ms = b58e(bytes([7]) * 32)
    for tl, want in ((3600, 'INFO'), (0, 'INFO')):  # an existing limit is a normal Squads feature: INFO whatever time_lock is
        e = eng(tl); r = GpaRPC([limit_account(ms)]); info = {}
        assert scan.refresh_spending_limits(r, e, ms, info) is True
        assert r.seen[1]['filters'][1]['memcmp'] == {'offset': 8, 'bytes': ms}
        assert e.level == want and e.alerts[-1]['codes'] == ['C5'] and e.spending_limits[0]['amount'] == 7 and e.spending_limits[0]['period'] == 'Day'
        from tripwire import report
        assert report.build(e)['spending_limits'][0]['address'] == 'LIM1'
        lines = []; report.console(report.build(e), out=lines.append); assert any('Spending limits' in l for l in lines)
    e = eng(); scan.refresh_spending_limits(GpaRPC([]), e, ms, {}); assert e.level == 'OK'


def test_spending_limit_gpa_failure_goes_to_gpa_error_masked():
    info = {}; e = eng()
    assert scan.refresh_spending_limits(GpaRPC(RPCError('getProgramAccounts failed: https://x.example/?api-key=SECRET')), e, 'MS', info) is False
    assert 'SECRET' not in info['gpa_error'] and info['gpa_error'].startswith('spending limits')


def test_diff_state_reports_rent_collector_change():
    old = {'threshold': 2, 'timeLock': 0, 'configAuthority': 'c', 'members': [{'key': M1}], 'rentCollector': None}
    new = {**old, 'rentCollector': 'RC'}
    assert squads.diff_state(old, new) == [RENT]
    assert squads.diff_state({k: v for k, v in old.items() if k != 'rentCollector'}, new) == []  # old snapshot without the field: no claim


def test_watch_reads_new_multisig_signatures_as_live_config(monkeypatch):
    e = eng(); sigs = {'MS': [{'signature': 'a', 'blockTime': 1, 'err': None}]}
    class R:
        url = 'http://h'; calls = 0
        def signatures(self, addr, limit=1000, before=None, until=None): return sigs.get(addr, [])
        def tx(self, sg): return {'meta': {'err': None}}
    evs = [{'type': 'ms_config', 'ts': 5, 'slot': 1, 'sig': 'a', 'multisig': 'MS', 'proposed': False, 'actions': [ADD, LOWER]}]
    monkeypatch.setattr(scan, 'tx_events', lambda tx, ms=None, include_failed=False: evs)
    scan.member_history(R(), e, [M1, 'MS'], 20, since={'MS': 'old'}, seen=set(), info={}, pending={}, config=True)
    assert [c['code'] for c in e.c_events] == ['C5'] and not e.c_events[0]['past']  # the applied C1 is the snapshot diff's job, not read twice
    e2 = eng(); evs[0]['proposed'] = True; evs[0]['sig'] = 'b'
    scan.member_history(R(), e2, [M1, 'MS'], 20, since={'MS': 'old'}, seen=set(), info={}, pending={}, config=True)
    assert sorted(c['code'] for c in e2.c_events) == ['C1', 'C5']


def test_poll_feeds_rent_collector_and_limits(monkeypatch):
    e = eng(); e.rent_collector = None
    ms = {'threshold': 2, 'timeLock': 3600, 'configAuthority': 'x', 'members': [{'key': m, 'mask': 7} for m in (M1, M2, M3)], 'rentCollector': 'RC'}
    called = []
    monkeypatch.setattr(watch.scan, 'load_multisig', lambda *a: ms); monkeypatch.setattr(watch.scan, 'discover_nonces', lambda *a: True)
    monkeypatch.setattr(watch.scan, 'member_history', lambda *a, **k: called.append(a[2]))
    monkeypatch.setattr(watch.scan, 'refresh_spending_limits', lambda *a: called.append('limits') or True)
    monkeypatch.setattr(watch, '_heads', lambda rpc, ks: called.append(('heads', list(ks))) or {})
    e.rent_collector = 'OLD'
    watch._poll(object(), 'MS', e, {}, {}, set())
    assert e.alerts[-1]['codes'] == ['C7'] and e.rent_collector == 'RC' and 'limits' in called
    assert [c for c in called if isinstance(c, tuple)][0][1][-1] == 'MS' and [c for c in called if isinstance(c, list)][0][-1] == 'MS'  # heads and history include the multisig address
