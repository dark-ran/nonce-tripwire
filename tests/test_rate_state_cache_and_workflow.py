"""--rate, watch state file pruning, cache hash covering meta, URL masking in scan errors, workflow policy."""
import json, os, time
import pytest
from tripwire import cli, rpc as rpcmod, scan, watch
from tripwire.rpc import RPC, DEFAULT_URL, RPCError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_rate_public_rpc_is_capped_at_2_with_warning(capsys):
    assert RPC(DEFAULT_URL, rate=10).min_gap == 0.5 and 'above 2' in capsys.readouterr().err
    assert RPC(DEFAULT_URL).min_gap == 0.5


def test_rate_private_rpc_may_go_higher(capsys):
    assert RPC('http://h', rate=10).min_gap == pytest.approx(0.1) and capsys.readouterr().err == ''


def test_cli_rate_option_validated(monkeypatch):
    seen = {}
    class R:
        def __init__(self, url=None, rate=None, cache_dir=None): seen['rate'] = rate; raise RPCError('stop')
    monkeypatch.setattr(cli, 'RPC', R)
    cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--rate', '8']); assert seen['rate'] == 8
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--rate', '0']) == 4


def test_state_save_drops_expired_and_keeps_newest_2000(tmp_path):
    p = str(tmp_path / 's.json'); now = time.time()
    last = {((f'C{i}',), ('m',)): now - i for i in range(2500)}
    last[(('old',), ('m',))] = now - 99999
    watch._save_state(p, 'MS', last, 21600)
    d = json.load(open(p))['sent']
    assert len(d) == watch.STATE_MAX and all(e[0] != ['old'] for e in d)
    assert {e[0][0] for e in d} == {f'C{i}' for i in range(2000)}  # the newest ones survive
    assert len(watch._load_state(p, 'MS', 21600)) == watch.STATE_MAX  # and the loader accepts the file


TX = {'transaction': {'signatures': ['SIGA'], 'message': {'m': 1}}, 'meta': {'postBalances': [1]}}
class Resp:
    def __init__(s, res): s.res = res
    def read(s): return json.dumps({'result': s.res}).encode()


def test_cache_with_altered_meta_is_rejected(tmp_path, monkeypatch):
    r = RPC('http://h', cache_dir=str(tmp_path)); r.min_gap = 0
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', lambda *a, **k: Resp(TX)); r.call('getTransaction', ['SIGA'])
    cp = r._cpath('getTransaction', ['SIGA']); c = json.load(open(cp)); c['result']['meta']['postBalances'] = [0]; json.dump(c, open(cp, 'w'))
    fresh = []; monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', lambda *a, **k: fresh.append(1) or Resp(TX))
    assert r.call('getTransaction', ['SIGA']) == TX and fresh


def test_gpa_and_proposal_errors_never_hold_a_url():
    class R:
        url = 'http://h'; calls = 0
        def nonces_by_authority(self, a): raise RPCError('boom https://rpc.example/?api-key=SECRET1')
    info = {}; scan.discover_nonces(R(), scan.Engine('MS', ['K']), ['K'], info)
    assert 'SECRET1' not in info['gpa_error']


def test_workflow_cache_full_history_strict_and_rate_only_with_secret_rpc():
    wf = open(os.path.join(ROOT, '.github', 'workflows', 'tripwire-scan.yml'), encoding='utf-8').read()
    assert 'actions/cache/restore' in wf and 'actions/cache/save' in wf and '.tripwire-cache' in wf and 'vars.MULTISIG' in wf.split('key:')[1]
    assert '--full-history --strict' in wf and '--rate' in wf and 'if [ -n "$TRIPWIRE_RPC" ]' in wf


def test_cache_path_ignores_rpc_url(tmp_path):
    a, b = RPC('http://a', cache_dir=str(tmp_path)), RPC('http://b:1', cache_dir=str(tmp_path))
    assert a._cpath('getTransaction', ['SIG']) == b._cpath('getTransaction', ['SIG'])
