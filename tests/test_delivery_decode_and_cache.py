"""Regression tests: dedup state validation, delivery-gated dedup, decode_failed, tx_unavailable, U1 by signer, proxy, cli errors, cache, call budget."""
import io, json, os, time, urllib.error
import pytest
from tripwire import cli, nonce, report, rpc as rpcmod, scan, squads, watch
from tripwire.rules import Engine
from tripwire.util import b58e, SQUADS

M1, M2, M3 = ['M1' + '1' * 30, 'M2' + '1' * 30, 'M3' + '1' * 30]
def ev(t, ts=1, sig='s', **k): return {'type': t, 'ts': ts, 'sig': sig, 'slot': ts, **k}
def nstate(n, auth, payer=None, ts=1, **k): return ev('nonce_state', ts, nonce=n, authority=auth, alive=True, payer=payer, signers=[payer] if payer else [], **k)
def eng(threshold=3, time_lock=3600, **k): return Engine('MS', [M1, M2, M3], threshold, time_lock, 'x', **k)


# ---- 1. state file validation ----
def test_state_rejects_future_and_bad_entries(tmp_path):
    now = time.time(); p = tmp_path / 's.json'
    good = [['W'], ['m'], now - 10]
    p.write_text(json.dumps({'multisig': 'MS', 'sent': [good, [['W'], ['m2'], now + 9999], [['W'], ['m3'], -5], [['W'], ['m4'], 'x'], [['W'], [1], now], 'junk', [['W'], ['m5'], True]]}))
    assert watch._load_state(str(p), 'MS', 100) == {(('W',), ('m',)): good[2]}
    p.write_text(json.dumps({'multisig': 'MS', 'sent': [good] * (watch.STATE_MAX + 1)})); assert watch._load_state(str(p), 'MS', 100) == {}
    p.write_text(json.dumps({'multisig': 'MS', 'sent': 5})); assert watch._load_state(str(p), 'MS', 100) == {}


# ---- 2. dedup memory only after delivery ----
def _run_watch(monkeypatch, e, results, **kw):
    calls = []; monkeypatch.setattr(watch, 'RETRY_BASE', 0)  # no backoff wait in this test (backoff itself: test_watch_delivery.py)
    def fake_emit(a, *x, **k): calls.append(a); return results.pop(0) if results else True
    monkeypatch.setattr(watch, 'emit', fake_emit); monkeypatch.setattr(watch.scan, 'scan', lambda *a, **k: (e, {}))
    monkeypatch.setattr(watch, '_poll', lambda *a: None); monkeypatch.setattr(watch.time, 'sleep', lambda s: None)
    class R: url = 'http://h'; calls = 0
    monkeypatch.setattr(watch, '_heads', lambda *a: {}); monkeypatch.setattr(watch.scan, 'load_multisig', lambda *a: {'members': []})
    watch.watch(R(), 'MS', interval=0, **kw); return calls


def test_failed_delivery_is_retried_and_not_remembered(monkeypatch, tmp_path):
    e = eng(threshold=2); e.feed(nstate('n1', M1, 'P')); st = str(tmp_path / 'st.json')
    calls = _run_watch(monkeypatch, e, [False, False, True], max_polls=3, state=st)
    assert len(calls) == 3  # start-up flush failed, poll 1 failed, poll 2 delivered, poll 3 nothing left
    assert len(json.load(open(st))['sent']) == 1
    st2 = str(tmp_path / 'st2.json')
    _run_watch(monkeypatch, e, [False] * 9, max_polls=2, state=st2); assert not os.path.exists(st2)  # never delivered: nothing remembered


def test_emit_result_depends_on_channels(monkeypatch, capsys):
    a = {'ts': 1, 'level': 'WARN', 'codes': ['W'], 'messages': ['m']}
    for k in ('TRIPWIRE_TG_TOKEN', 'TELEGRAM_BOT_TOKEN', 'TRIPWIRE_TG_CHAT', 'TELEGRAM_CHAT_ID'): monkeypatch.delenv(k, raising=False)
    assert watch.emit(a, 'MS') is True  # console only
    monkeypatch.setattr(watch, 'send_webhook', lambda *x: False)
    assert watch.emit(a, 'MS', webhook='http://h') is False
    monkeypatch.setenv('TRIPWIRE_TG_TOKEN', 't'); monkeypatch.setenv('TRIPWIRE_TG_CHAT', 'c'); monkeypatch.setattr(watch, 'send_telegram', lambda t: True)
    assert watch.emit(a, 'MS', webhook='http://h') is True  # one of two channels delivered


def test_send_webhook_returns_false_on_error(monkeypatch):
    def boom(*a, **k): raise urllib.error.URLError('x')
    monkeypatch.setattr(watch._OPENER, 'open', boom); assert watch.send_webhook('http://h', {}, 'json', '') is False


# ---- 3. decode failure ----
def _squads_tx():
    return {'slot': 1, 'blockTime': 5, 'meta': {'err': None, 'postBalances': [1, 1]},
            'transaction': {'signatures': ['SIG1'], 'message': {'header': {'numRequiredSignatures': 1}, 'accountKeys': ['PAY', SQUADS],
                                                                 'instructions': [{'programIdIndex': 1, 'data': b58e(bytes(8)), 'accounts': [0]}]}}}


def test_decode_failure_is_event_not_keyerror(monkeypatch):
    monkeypatch.setattr(nonce.squads, 'decode_ix', lambda d, a: {'name': 'configTransactionCreate', 'args': {'_decode_error': 'truncated'}, 'accounts': {'multisig': 'MS'}})
    evs = nonce.tx_events(_squads_tx(), 'MS')
    assert [(x['type'], x['name']) for x in evs if x['type'] == 'decode_failed'] == [('decode_failed', 'configTransactionCreate')]
    info = {}
    class R:
        def signatures(s, *a, **k): return [{'signature': 'SIG1', 'blockTime': int(time.time())}]
        def tx(s, sg): return _squads_tx()
    e = eng(); scan.multisig_history(R(), e, 'MS', 10, 30, info=info); assert info['decode_failed'] == ['SIG1']
    scan.member_history(R(), e, [M1], 10, info=info); assert info['decode_failed'] == ['SIG1', 'SIG1'] or len(info['decode_failed']) >= 2
    out = []; report.console(report.build(e, meta=info), out.append); assert any('decode_failed' in l for l in out)


def test_strict_exit_5_only_with_strict(monkeypatch):
    e = eng(threshold=3); e.feed(nstate('n1', M1, 'P'))
    monkeypatch.setattr(cli.scan, 'scan', lambda *a, **k: (e, {'decode_failed': ['s']}))
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--cache', '']) == 1 and cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--cache', '', '--strict']) == 5


# ---- 4. tx_unavailable ----
def test_scan_reports_unreadable_tx_and_watch_alerts(monkeypatch):
    info = {}
    class R:
        def signatures(s, *a, **k): return [{'signature': 'a'}]
        def tx(s, sg): return None
    e = eng(); scan.member_history(R(), e, [M1], 10, info=info); assert info['tx_unavailable'] == ['a']
    out = []; report.console(report.build(e, meta=info), out.append); assert any('could not be read' in l for l in out)
    sent = []; info2 = {}
    monkeypatch.setattr(watch, 'emit', lambda a, *x, **k: sent.append(a) or True); monkeypatch.setattr(watch.scan, 'scan', lambda *a, **k: (e, info2))
    monkeypatch.setattr(watch, '_poll', lambda *a: info2.setdefault('tx_unavailable', []).append('SIGX' + '1' * 20)); monkeypatch.setattr(watch.time, 'sleep', lambda s: None)
    monkeypatch.setattr(watch, '_heads', lambda *a: {}); monkeypatch.setattr(watch.scan, 'load_multisig', lambda *a: {'members': []})
    class RR: url = 'http://h'; calls = 0
    watch.watch(RR(), 'MS', interval=0, max_polls=1)
    assert [(a['level'], a['codes']) for a in sent] == [('WARN', ['W'])]


# ---- 5. U1 by the signing authority ----
def test_u1_when_advance_signed_by_member_even_if_nonce_authority_moved():
    e = eng(); e.feed(nstate('n1', 'OUTSIDER' + '1' * 24))
    e.feed(ev('nonce_advance', 5, 'adv', nonce='n1', authority=M1, squads_ops=['proposalApprove']))
    assert [u['authority'] for u in e.u1] == [M1] and e.level == 'CRITICAL'
    e2 = eng(); e2.feed(nstate('n1', M1)); e2.feed(ev('nonce_advance', 5, 'adv', nonce='n1', authority='OUTSIDER' + '1' * 24, squads_ops=['proposalApprove']))
    assert e2.u1 == []


# ---- 6. proxy ----
def test_check_connect_skipped_with_proxy(monkeypatch):
    def refuse(*a, **k): raise OSError('direct connect must not happen')
    monkeypatch.setattr(rpcmod.socket, 'create_connection', refuse)
    monkeypatch.setenv('https_proxy', 'http://proxy:3128'); monkeypatch.delenv('no_proxy', raising=False); monkeypatch.delenv('NO_PROXY', raising=False)
    rpcmod.RPC('https://rpc.example.org').check_connect()
    monkeypatch.delenv('https_proxy'); monkeypatch.delenv('HTTPS_PROXY', raising=False)
    with pytest.raises(rpcmod.RPCConnectError): rpcmod.RPC('https://rpc.example.org').check_connect()
    rpcmod.RPC('http://rpc.example.org')  # scheme still validated in the first branch
    with pytest.raises(rpcmod.RPCConnectError): rpcmod.RPC('ftp://x').check_connect()


# ---- 7. cli messages / ranges ----
def test_cli_rpc_error_message_without_url(monkeypatch, capsys):
    def boom(*a, **k): raise rpcmod.RPCError("getAccountInfo failed after 6 tries: HTTP Error 500 at https://rpc.example.org/?api-key=SECRETKEY " + 'x' * 400)
    monkeypatch.setattr(cli.scan, 'scan', boom)
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--cache', '']) == 4
    err = capsys.readouterr().err
    assert 'HTTP Error 500' in err and 'SECRETKEY' not in err and len(err) < 360


def test_cli_whitelist_file_error_names_file(capsys, tmp_path):
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--cache', '', '--whitelist-file', str(tmp_path / 'nope.txt')]) == 4
    assert 'nope.txt' in capsys.readouterr().err


@pytest.mark.parametrize('v', ['-1', '1001', 'x'])
def test_history_range(v): assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--history', v]) == 4


def test_history_zero_warns(monkeypatch, capsys):
    e = eng(); monkeypatch.setattr(cli.scan, 'scan', lambda *a, **k: (e, {}))
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--cache', '', '--history', '0']) == 0
    assert 'A2 and U1 detection is OFF' in capsys.readouterr().err


# ---- 8. cache ----
def test_cache_dir_mode_and_signature_check(tmp_path, monkeypatch):
    d = tmp_path / 'c'; r = rpcmod.RPC('http://h', cache_dir=str(d)); r.min_gap = 0
    assert oct(os.stat(d).st_mode & 0o777) == oct(0o700) or (os.stat(d).st_mode & 0o077) == 0
    good = {'transaction': {'signatures': ['SIGA'], 'message': {'m': 1}}}; bad = {'transaction': {'signatures': ['OTHER']}}
    cp = r._cpath('getTransaction', ['SIGA', {'x': 1}])
    json.dump(bad, open(cp, 'w'))
    fresh = []
    class Resp:
        def read(s): return json.dumps({'result': good}).encode()
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', lambda *a, **k: fresh.append(1) or Resp())
    assert r.call('getTransaction', ['SIGA', {'x': 1}]) == good and fresh  # mismatching cache ignored, refetched, overwritten
    fresh.clear(); assert r.call('getTransaction', ['SIGA', {'x': 1}]) == good and not fresh  # valid cache used


# ---- 9. call budget ----
def test_call_budget_stops_retries(monkeypatch):
    t = [0.0]; calls = []
    monkeypatch.setattr(rpcmod.time, 'monotonic', lambda: t[0]); monkeypatch.setattr(rpcmod.time, 'sleep', lambda s: t.__setitem__(0, t[0] + s))
    def fail(*a, **k): calls.append(1); t[0] += 40; raise _http500()
    def _http500(): return urllib.error.HTTPError('http://h', 500, 'x', {}, io.BytesIO(b''))
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', fail)
    r = rpcmod.RPC('http://h', retries=50); r.min_gap = 0
    with pytest.raises(rpcmod.RPCError, match='time budget 90s'): r.call('getSlot', [])
    assert len(calls) <= 3


# ---- 14. old multisig: no config-change transaction among the 18 signatures ----
def test_old_multisig_has_no_config_change_transactions():
    import glob
    from tripwire import backtest
    fx = backtest.FIX
    sigs = [x['signature'] for x in json.load(open(os.path.join(fx, 'sigs_old.json')))]
    assert len(sigs) == 18
    files = glob.glob(os.path.join(fx, 'old', 'tx_*.json')) + [os.path.join(fx, 'tx_9zJGhy.json')]
    txs = {}
    for f in files:
        r = json.load(open(f))['result']; txs[r['transaction']['signatures'][0]] = r
    assert set(txs) == set(sigs)  # every signature has its original transaction
    names = set()
    for sg, tx in txs.items():
        _, ixs = nonce.tx_instructions(tx)
        for top, prog, d, acc in ixs:
            if prog != SQUADS: continue
            x = squads.decode_ix(d, acc); assert x and '_decode_error' not in x['args'], sg
            names.add(x['name'])
        assert not [e for e in nonce.tx_events(tx, include_failed=True) if e['type'] in ('ms_config', 'ms_create', 'decode_failed')], sg
    assert names == {'vaultTransactionCreate', 'proposalCreate', 'proposalApprove', 'vaultTransactionExecute'}
