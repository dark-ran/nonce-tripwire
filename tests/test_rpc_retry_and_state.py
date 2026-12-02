"""Regression tests: RPC env/scheme/retry behaviour, null getTransaction retry, U1 for unknown nonces, restart-safe dedup, argument and decode bounds."""
import io, json, os, struct, urllib.error
import pytest
from tripwire import cli, rpc as rpcmod, scan, squads, watch
from tripwire.rules import Engine

M1, M2, M3 = ['M1' + '1' * 30, 'M2' + '1' * 30, 'M3' + '1' * 30]
def ev(t, ts=1, sig='s', **k): return {'type': t, 'ts': ts, 'sig': sig, 'slot': ts, **k}
def nstate(n, auth, payer=None, ts=1, **k): return ev('nonce_state', ts, nonce=n, authority=auth, alive=True, payer=payer, signers=[payer] if payer else [], **k)
def eng(threshold=3, time_lock=3600, **k): return Engine('MS', [M1, M2, M3], threshold, time_lock, 'x', **k)


# ---- 1. rpc ----
def test_empty_env_rpc_falls_back_to_default(monkeypatch):
    monkeypatch.setenv('TRIPWIRE_RPC', '')
    assert rpcmod.RPC().url == rpcmod.DEFAULT_URL
    monkeypatch.setenv('TRIPWIRE_RPC', 'http://h:1'); assert rpcmod.RPC().url == 'http://h:1'


@pytest.mark.parametrize('url', ['file:///etc/passwd', 'ftp://h/x', 'localhost:8899', 'http://'])
def test_check_connect_rejects_non_http_scheme_immediately(url):
    with pytest.raises(rpcmod.RPCConnectError): rpcmod.RPC(url).check_connect()


def _http_error(code): return urllib.error.HTTPError('http://h', code, 'x', {}, io.BytesIO(b''))


def test_4xx_not_retried_and_429_is_(monkeypatch):
    sleeps, calls = [], []
    monkeypatch.setattr(rpcmod.time, 'sleep', lambda s: sleeps.append(s))
    def opener(code):
        def f(*a, **k): calls.append(code); raise _http_error(code)
        return f
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', opener(403))
    r = rpcmod.RPC('http://h', rate=2.0, retries=4)
    r.min_gap = 0
    with pytest.raises(rpcmod.RPCError, match='403'): r.call('getSlot', [])
    assert calls == [403] and sleeps == []
    calls.clear(); monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', opener(429)); sleeps.clear()
    with pytest.raises(rpcmod.RPCError, match='failed after 4'): r.call('getSlot', [])
    assert len(calls) == 4 and len(sleeps) == 3  # no sleep after the last attempt


def test_unusable_cache_dir_runs_without_cache(tmp_path, capsys):
    f = tmp_path / 'file'; f.write_text('x')
    r = rpcmod.RPC('http://h', cache_dir=str(f / 'sub'))
    assert r.cache_dir is None and 'without cache' in capsys.readouterr().err


# ---- 2. null getTransaction is retried, not marked seen ----
def test_null_tx_is_retried_then_recorded(monkeypatch):
    class R:
        def __init__(s): s.n = 0
        def signatures(s, *a, **k): return [{'signature': 'a'}]
        def tx(s, sg): s.n += 1; return None
    e = eng(); seen, pending, info = set(), {}, {}
    r = R()
    for i in range(scan.NULL_TX_TRIES):
        assert 'a' not in seen
        scan.member_history(r, e, [M1], 10, since=None, seen=seen, info=info, pending=pending)
        r.signatures = lambda *a, **k: []  # later polls: the signature is older than `since`, only `pending` brings it back
    assert seen == {'a'} and info['tx_unavailable'] == ['a'] and pending == {} and r.n == scan.NULL_TX_TRIES


def test_null_tx_then_available_is_processed(monkeypatch):
    class R:
        answers = [None, 'tx']
        def signatures(s, *a, **k): return [{'signature': 'a'}]
        def tx(s, sg): return s.answers.pop(0)
    e = eng(); e.feed(nstate('n1', M1)); seen, pending = set(), {}
    monkeypatch.setattr(scan, 'tx_events', lambda tx, ms, include_failed=False: [ev('nonce_authorize', 5, 'sa', nonce='n1', old_authority=M1, new_authority='X' + '1' * 31)] if tx else [])
    scan.member_history(R(), e, [M1], 10, seen=seen, pending=pending)
    assert 'a' not in seen and not e.nonces['n1']['a2']
    scan.member_history(R(), e, [M1], 10, seen=seen, pending=pending)
    assert 'a' in seen and e.nonces['n1']['a2']


# ---- 3. U1 for a nonce the engine never saw ----
def test_u1_for_unknown_nonce_when_authority_is_member():
    e = eng(); e.feed(ev('nonce_advance', 3, 's3', nonce='unseen', authority=M1, squads_ops=['proposalApprove']))
    assert e.level == 'CRITICAL' and 'U1' in e.alerts[-1]['codes']
    e2 = eng(); e2.feed(ev('nonce_advance', 3, 's3', nonce='unseen', authority='Z' + '1' * 31, squads_ops=['proposalApprove']))
    assert e2.level == 'OK'


# ---- 4. --slack option is gone, webhook format slack stays ----
def test_slack_option_removed():
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--slack', '1']) == 4
    assert cli.main(['watch', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--slack', '1']) == 4


# ---- 5. dedup survives restart; recovery alert ----
def test_dedup_state_survives_restart(monkeypatch, tmp_path):
    sent = []
    st = str(tmp_path / 'a.jsonl')
    monkeypatch.setattr(watch, 'emit', lambda a, *x, **k: sent.append(a))
    monkeypatch.setattr(watch, '_poll', lambda *a: None); monkeypatch.setattr(watch.time, 'sleep', lambda s: None)
    def start():
        e = eng(threshold=2); e.feed(nstate('n1', M1, 'P'))
        monkeypatch.setattr(watch.scan, 'scan', lambda *a, **k: (e, {}))
        class R: url = 'http://h'; calls = 0
        monkeypatch.setattr(watch, '_heads', lambda *a: {}); monkeypatch.setattr(watch.scan, 'load_multisig', lambda *a: {'members': []})
        watch.watch(R(), 'MS', interval=0, max_polls=1, jsonl=st)
    start(); n1 = len(sent); assert n1 >= 1 and os.path.exists(st + '.state.json')
    start(); assert len(sent) == n1  # restart: nothing re-sent within 6 h
    os.remove(st + '.state.json'); start(); assert len(sent) == 2 * n1


def test_unreadable_state_file_is_ignored(tmp_path):
    p = tmp_path / 's.json'; p.write_text('{broken')
    assert watch._load_state(str(p), 'MS', 100) == {}


# ---- 6. argument and decode bounds ----
@pytest.mark.parametrize('v', ['0', '-1', 'nan', 'inf'])
def test_interval_must_be_positive(v):
    assert cli.main(['watch', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--interval', v]) == 4


def test_squads_read_bounds():
    with pytest.raises(ValueError): squads._read('publicKey', b'\0' * 31, 0)
    with pytest.raises(ValueError): squads._read({'vec': 'u8'}, struct.pack('<I', 10) + b'\0' * 3, 0)
    with pytest.raises(ValueError): squads._read({'vec': 'u8'}, struct.pack('<I', 4_000_000_000), 0)
    with pytest.raises(ValueError): squads._read({'array': ['u8', 32]}, b'\0' * 5, 0)
    with pytest.raises(ValueError): squads._read('u64', b'\0' * 3, 0)
    data = squads.base64.b64decode(json.load(open(os.path.join(os.path.dirname(__file__), '..', 'fixtures', 'drift', 'acct_multisig.json')))['result']['value']['data'][0])
    assert squads.decode_multisig(data)['members']
    with pytest.raises(ValueError): squads.decode_multisig(data[:60])


# ---- docs/repo hygiene ----
def test_public_files_have_no_local_paths_or_removed_references():
    import re
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bad = re.compile(r'/home/|owner_probe|eval/archive|devnet/archive')
    for sub in ('README.md', 'docs', 'fixtures/drift/timeline_reference.md', 'fixtures/drift/timeline_check.md', 'devnet/RESULT.md', 'eval/scenarios.md', 'eval/compare_drift.md'):
        p = os.path.join(here, sub); files = [os.path.join(p, f) for f in os.listdir(p)] if os.path.isdir(p) else [p]
        for f in files: assert not bad.search(open(f, encoding='utf-8').read()), f
    assert os.path.exists(os.path.join(here, 'fixtures', 'drift', 'sigs_old.json'))
