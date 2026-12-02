"""Regression tests for the three-review fixes (exit codes, secrets, history handling, watch resilience, ...)."""
import base64, hashlib, json, os, struct
import pytest
from tripwire import backtest, cli, nonce, remediation, rpc as rpcmod, scan, squads, watch
from tripwire.rules import Engine
from tripwire.util import b58d, b58e

M1, M2, M3 = ['M1' + '1' * 30, 'M2' + '1' * 30, 'M3' + '1' * 30]
REAL = ['39JyWrdbVdRqjzw9yyEjxNtTbTKcTPLdtdCgbz7C7Aq8', '6UJbu9ut5VAsFYQFgPEa5xPfoyF5bB5oi4EknFPvu924']


def ev(t, ts=1, sig='s', **k): return {'type': t, 'ts': ts, 'sig': sig, 'slot': ts, **k}
def nstate(n, auth, payer=None, ts=1, **k): return ev('nonce_state', ts, nonce=n, authority=auth, alive=True, payer=payer, signers=[payer] if payer else [], **k)
def eng(threshold=3, time_lock=3600, masks=None, **k): return Engine('MS', [M1, M2, M3], threshold, time_lock, 'x', masks=masks, **k)


class FakeRPC:
    """Just enough RPC for scan(): the frozen Drift multisig account, no nonces, no history."""
    url = 'https://rpc.example.org/?api-key=SECRETKEY'
    calls = 0
    def account(self, a): return json.load(open(os.path.join(backtest.FIX, 'acct_multisig.json')))['result']['value']
    def nonces_by_authority(self, a): return []
    def signatures(self, *a, **k): return []
    def call(self, *a, **k): return []
    def tx(self, s): return None


# ---- 1. exit codes ----
def test_cli_unexpected_exception_exit_4(monkeypatch, capsys):
    def boom(*a, **k): raise RuntimeError('https://rpc.example.org/?api-key=SECRETKEY')
    monkeypatch.setattr(cli.scan, 'scan', boom)
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--rpc', 'http://127.0.0.1:1']) == 4
    err = capsys.readouterr().err
    assert 'RuntimeError' in err and 'SECRETKEY' not in err  # class only, never the message


def test_cli_gpa_error_exit_5_but_high_stays(monkeypatch):
    e = eng(threshold=3); e.feed(nstate('n1', M1, 'P')); assert e.level == 'WARN'
    for info, want in (({'gpa_error': 'x'}, 5), ({}, 1)):
        monkeypatch.setattr(cli.scan, 'scan', lambda *a, _i=info, **k: (e, dict(_i)))
        assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--rpc', 'http://127.0.0.1:1', '--cache', '']) == want
    e2 = eng(threshold=1); e2.feed(nstate('n1', M1, 'P')); e2.feed(ev('nonce_state', nonce='n2', authority=M2, alive=True, payer='P', signers=['P']))
    assert e2.level in ('HIGH', 'CRITICAL')
    monkeypatch.setattr(cli.scan, 'scan', lambda *a, **k: (e2, {'gpa_error': 'x'}))
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--rpc', 'http://127.0.0.1:1', '--cache', '']) in (2, 3)


def test_cli_strict_flags_unknown_creation(monkeypatch):
    e = eng(threshold=3); e.feed(nstate('n1', M1, 'P'))
    monkeypatch.setattr(cli.scan, 'scan', lambda *a, **k: (e, {'creation_unknown': 1}))
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--cache', '']) == 1
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--cache', '', '--strict']) == 5


def test_workflow_passes_only_0_and_1():
    wf = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '.github', 'workflows', 'tripwire-scan.yml'), encoding='utf-8').read()
    assert 'permissions:\n  contents: read' in wf and '-z "$MULTISIG"' in wf and '1) echo "::warning' in wf and '*) echo "::error' in wf


def test_default_cache_is_cwd_or_xdg(monkeypatch, tmp_path):
    monkeypatch.delenv('XDG_CACHE_HOME', raising=False); monkeypatch.chdir(tmp_path)
    assert cli.default_cache() == str(tmp_path / '.tripwire-cache')
    monkeypatch.setenv('XDG_CACHE_HOME', '/x'); assert cli.default_cache() == '/x/nonce-tripwire'


# ---- 2. no secrets in reports / logs ----
def test_scan_info_keeps_rpc_host_only():
    _, info = scan.scan(FakeRPC(), backtest.MS, history=0, ms_history=0)
    assert info['rpc'] == 'rpc.example.org' and 'SECRET' not in json.dumps(info)


def test_webhook_and_telegram_failures_print_class_only(monkeypatch, capsys):
    def boom(*a, **k): raise OSError('https://hooks.example/SECRETPATH bot123:TOKEN')
    monkeypatch.setattr(watch.urllib.request, 'urlopen', boom)
    watch.send_webhook('https://hooks.example/SECRETPATH', {})
    monkeypatch.setenv('TRIPWIRE_TG_TOKEN', 't'); monkeypatch.setenv('TRIPWIRE_TG_CHAT', 'c')
    watch.send_telegram('x')
    out = capsys.readouterr().out
    assert 'OSError' in out and 'SECRET' not in out and 'TOKEN' not in out


# ---- 3. past (observe_only) config events ----
def past(ts, actions, sig=None): return ev('ms_config', ts, sig=sig or f'p{ts}', actions=actions, observe_only=True)


def test_past_config_event_is_not_compared_with_current_value():
    e = eng(threshold=3, time_lock=3600)  # current (post-event) value is 3600
    e.feed(past(10, [{'variant': 'SetTimeLock', 'newTimeLock': 0}]))
    assert e.c_events == [] and e.level == 'OK'  # old code: "time_lock 3600s -> 0s (applied)" = false C1
    e.feed(past(20, [{'variant': 'SetTimeLock', 'newTimeLock': 3600}]))  # raised again: not a lowering
    assert e.c_events == []


def test_past_lowering_is_reference_only_and_never_raises_posture():
    e = eng(threshold=3, time_lock=60)
    e.feed(past(10, [{'variant': 'SetTimeLock', 'newTimeLock': 7200}])); e.feed(past(20, [{'variant': 'SetTimeLock', 'newTimeLock': 60}]))
    assert [c['code'] for c in e.c_events] == ['C1'] and '(past)' in e.c_events[0]['text'] and '(applied)' not in e.c_events[0]['text']
    assert e.time_lock == 60 and not e.weak() and e.level == 'INFO'
    e.feed(nstate('n1', M1, 'P'))  # a lone WARN nonce is not lifted to HIGH by the past event
    assert e.level == 'WARN'


# ---- 4. watch ----
def test_diff_state_uses_real_mask_of_added_member():
    new = {'threshold': 2, 'timeLock': 0, 'configAuthority': 'c', 'members': [{'key': M1, 'mask': 7}, {'key': 'NEW', 'mask': 1}]}
    old = {'threshold': 2, 'timeLock': 0, 'configAuthority': 'c', 'members': [{'key': M1}]}
    assert squads.diff_state(old, new) == [{'variant': 'AddMember', 'newMember': {'key': 'NEW', 'permissions': {'mask': 1}}}]


def test_poll_updates_masks_before_feeding_config_diff(monkeypatch):
    e = eng(threshold=2); seen = []
    orig = e.feed
    e.feed = lambda x: (seen.append(dict(e.masks)), orig(x))[1]
    ms = {'threshold': 2, 'timeLock': 3600, 'configAuthority': 'x', 'members': [{'key': m, 'mask': 7} for m in (M1, M2, M3)] + [{'key': 'NEW', 'mask': 1}]}
    monkeypatch.setattr(watch.scan, 'load_multisig', lambda *a: ms)
    monkeypatch.setattr(watch.scan, 'discover_nonces', lambda *a: True)
    monkeypatch.setattr(watch.scan, 'member_history', lambda *a, **k: None)
    watch._poll(FakeRPC(), 'MS', e, {}, {}, set())
    assert seen[0].get('NEW') == 1 and e.masks['NEW'] == 1  # not the assumed 7


class PagedRPC:
    def __init__(self, n): self.all = [{'signature': f's{i}', 'err': None} for i in range(n)]; self.reqs = 0  # newest first
    def signatures(self, addr, limit=1000, before=None, until=None):
        self.reqs += 1
        i = 0 if not before else int(before[1:]) + 1
        out = self.all[i:i + limit]
        if until:
            u = int(until[1:]); out = [x for x in out if int(x['signature'][1:]) < u] if False else out[:max(0, u - i)]
        return out


def test_all_signatures_follows_before_pages_until_since():
    r = PagedRPC(25)
    sigs, complete = scan.all_signatures(r, 'A', until='s23', page=10)  # 23 new signatures > 20: all must be read
    assert complete and len(sigs) == 23 and sigs[-1]['signature'] == 's22' and r.reqs == 3
    sigs, complete = scan.all_signatures(PagedRPC(100), 'A', page=10, cap=30)
    assert not complete and len(sigs) == 30


def test_watch_survives_poll_errors_alerts_once_and_recovers(monkeypatch, capsys):
    e = eng(); sent = []
    monkeypatch.setattr(watch.scan, 'scan', lambda *a, **k: (e, {}))
    monkeypatch.setattr(watch, 'emit', lambda a, *x, **k: sent.append(a))
    n = {'i': 0}
    def poll(*a):
        n['i'] += 1
        if n['i'] <= 7: raise rpcmod.RPCError('http://host/SECRET failed')
    monkeypatch.setattr(watch, '_poll', poll); monkeypatch.setattr(watch.time, 'sleep', lambda s: None)
    watch.watch(FakeRPC(), 'MS', interval=0, max_polls=9)
    assert [(a['level'], a['codes']) for a in sent] == [('WARN', ['W']), ('INFO', ['W'])] and 'SECRET' not in capsys.readouterr().out  # one alert for 7 failures


def test_watch_does_not_repeat_same_alert(monkeypatch):
    e = eng(threshold=2); sent = []
    monkeypatch.setattr(watch.scan, 'scan', lambda *a, **k: (e, {}))
    monkeypatch.setattr(watch, 'emit', lambda a, *x, **k: sent.append(a))
    def poll(*a):  # nonce flaps away and back: engine re-alerts the same text
        e.feed(nstate('n1', M1, 'P')); e.feed(ev('nonce_state', nonce='n1', authority=M1, alive=False))
    monkeypatch.setattr(watch, '_poll', poll); monkeypatch.setattr(watch.time, 'sleep', lambda s: None)
    watch.watch(FakeRPC(), 'MS', interval=0, max_polls=3)
    assert len(sent) == 1
    sent.clear(); e.alerts.clear()
    watch.watch(FakeRPC(), 'MS', interval=0, max_polls=3, dedup_ttl=0)
    assert len(sent) >= 2


def test_watch_warns_when_gpa_fails(monkeypatch, capsys):
    e = eng(); monkeypatch.setattr(watch.scan, 'load_multisig', lambda *a: {'threshold': 3, 'timeLock': 3600, 'configAuthority': 'x', 'members': [{'key': m, 'mask': 7} for m in (M1, M2, M3)]})
    monkeypatch.setattr(watch.scan, 'discover_nonces', lambda r, e, m, info: info.update(gpa_error='boom') or False)
    monkeypatch.setattr(watch.scan, 'member_history', lambda *a, **k: None)
    watch._poll(FakeRPC(), 'MS', e, {}, {}, set())
    assert 'getProgramAccounts failed' in capsys.readouterr().out


# ---- 5. GPA authority is not overwritten by history ----
def test_gpa_authority_survives_old_authorize_event_which_still_feeds_a2():
    e = eng(); e.feed(nstate('n1', M1, 'P', gpa=True))
    e.feed(ev('nonce_authorize', 0, nonce='n1', new_authority='X' + '1' * 31, old_authority=M2))  # old history: M2 handed it to an outsider
    n = e.nonces['n1']
    assert n['authority'] == M1 and n['a2']['from'] == M2
    e2 = eng(); e2.feed(ev('nonce_authorize', 0, nonce='n9', new_authority=M3, old_authority=M2))  # no GPA: history still tracks authority
    assert e2.nonces['n9']['authority'] == M3


# ---- 6. U1 only counts Squads calls on the watched multisig ----
def _adv_approve_tx(ms):
    disc = hashlib.sha256(b'global:proposal_approve').digest()[:8] + b'\x00'
    keys = [M1, 'NONCE', 'RB', 'MSX', 'PROP', squads.SQUADS, '1' * 32]
    return {'blockTime': 5, 'slot': 5, 'transaction': {'signatures': ['sg'], 'message': {'header': {'numRequiredSignatures': 1}, 'accountKeys': keys, 'instructions': [
        {'programIdIndex': 6, 'accounts': [1, 2, 0], 'data': b58e(struct.pack('<I', 4))},
        {'programIdIndex': 5, 'accounts': [{'MSX': 3}[ms], 4, 0], 'data': b58e(disc)}]}}, 'meta': {'err': None, 'innerInstructions': [], 'postBalances': []}}


def test_member_history_ignores_squads_calls_on_other_multisigs():
    class R:
        def signatures(self, *a, **k): return [{'signature': 'sg', 'err': None}]
        def tx(self, s): return _adv_approve_tx('MSX')
    for target, want in (('MSX', 1), ('OTHER', 0)):
        e = Engine(target, [M1], 1, 0, 'x'); e.feed(nstate('NONCE', M1, 'P'))
        scan.member_history(R(), e, [M1], 10)
        assert len(e.u1) == want


# ---- 7. creation_unknown ----
def test_creation_unknown_when_history_longer_than_cap_and_flag_reaches_report():
    class R:
        def signatures(self, addr, limit=1000, before=None, until=None): return [{'signature': f's{before}{i}', 'err': None} for i in range(limit)]
    c, unknown = scan._creation(R(), 'N', cap=1500)
    assert c is None and unknown
    kp = base64.b64encode(struct.pack('<II', 1, 1) + b58d(M1 if len(b58d(M1)) == 32 else REAL[0]) + bytes(32) + struct.pack('<Q', 5000)).decode()
    class G(R):
        def nonces_by_authority(self, m): return [{'pubkey': 'NN', 'account': {'data': [kp, 'base64']}}] if m == REAL[0] else []
    e = Engine('MS', [REAL[0]], 1, 0, 'x'); info = {}
    assert scan.discover_nonces(G(), e, [REAL[0]], info)
    from tripwire import report
    rep = report.build(e)
    assert e.nonces['NN']['creation_unknown'] is True and rep['nonces'][0]['creation_unknown'] is True


def test_creation_found_after_paging():
    tx = json.load(open(os.path.join(backtest.FIX, 'tx_LJuBqS.json')))['result']
    init = [x for x in nonce.tx_events(tx) if x['type'] == 'nonce_init'][0]
    class R:
        def signatures(self, addr, limit=1000, before=None, until=None):
            return [{'signature': 'new%d' % i, 'err': None} for i in range(limit)] if not before else [{'signature': 'old', 'err': None}]
        def tx(self, s): return tx
    c, unknown = scan._creation(R(), init['nonce'])
    assert c['sig'] == init['sig'] and unknown is False


# ---- 8. esc counts only vote-permission holders ----
def test_non_voting_member_outside_nonce_does_not_restore_original_rule():
    masks = {M1: 7, M2: 7, M3: 1}  # M3 cannot vote
    e = eng(threshold=1, masks=masks)
    e.feed(nstate('n1', M1, 'M1'))  # M1 self-created (paid by itself, S1)
    e.feed(ev('nonce_state', nonce='n3', authority=M3, alive=True, payer='OUT', signers=['OUT']))  # outside-created nonce of non-voter
    e2 = eng(threshold=1, masks=masks); e2.feed(nstate('n1', M1, 'M1'))
    assert e.level == e2.level  # the non-voter's outside nonce changes nothing about quorum risk
    e3 = eng(threshold=1, masks={M1: 7, M2: 7, M3: 7}); e3.feed(nstate('n1', M1, 'M1')); e3.feed(ev('nonce_state', nonce='n3', authority=M3, alive=True, payer='OUT', signers=['OUT']))
    assert e3.level in ('HIGH', 'CRITICAL')


# ---- 9. misc ----
def test_rpc_cache_is_atomic_and_broken_cache_is_ignored(tmp_path, monkeypatch):
    r = rpcmod.RPC('http://127.0.0.1:1', cache_dir=str(tmp_path))
    cp = r._cpath('getTransaction', ['s'])
    open(cp, 'w').write('{"half')  # torn write from a crashed run
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', lambda *a, **k: type('R', (), {'read': lambda s: b'{"result": {"slot": 1}}'})())
    assert r.call('getTransaction', ['s']) == {'slot': 1}
    assert json.load(open(cp)) == {'slot': 1} and not [f for f in os.listdir(tmp_path) if f.endswith('.tmp')]


def test_block_time_none_does_not_break_sorting():
    tx = json.load(open(os.path.join(backtest.FIX, 'tx_LJuBqS.json')))['result']; tx = {**tx, 'blockTime': None}
    evs = nonce.tx_events(tx)
    assert evs and evs[0]['ts'] == 0
    sorted(evs, key=lambda e: (e['ts'], e['slot']))


def test_self_invalidate_draft_skips_dead_nonces():
    ns = [{'nonce': 'live', 'authority': M1, 'alive': True}, {'nonce': 'dead', 'authority': M1, 'alive': False}]
    d = [x for x in remediation.drafts({'members': [M1], 'config_authority': None, 'time_lock': 10}, ns) if x['kind'] == 'self_invalidate'][0]
    assert d['call']['params']['noncePubkey'] == ['live']
