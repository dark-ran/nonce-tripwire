"""RPC client hardening: URL validation, InvalidURL not retried, cache validation + message hash, monotonic rate limit, consecutive connection failures."""
import http.client, io, json, urllib.error
import pytest
from tripwire import rpc as rpcmod
from tripwire.rpc import RPC, RPCError, RPCConnectError

TX = {'transaction': {'signatures': ['SIGA'], 'message': {'m': 1}}}
class Resp:
    def __init__(s, res): s.res = res
    def read(s): return json.dumps({'result': s.res}).encode()


@pytest.mark.parametrize('url', ['http://h ost/x?api-key=SECRET', 'http://h\nost/?k=SECRET', 'http://host/\x00SECRET'])
def test_url_with_space_or_control_char_fails_immediately_without_echoing_url(url):
    with pytest.raises(RPCError) as e: RPC(url)
    assert 'SECRET' not in str(e.value) and 'host' not in str(e.value)


def test_invalid_url_error_is_not_retried(monkeypatch):
    calls = []
    def f(*a, **k): calls.append(1); raise http.client.InvalidURL("URL can't contain control characters: 'SECRET'")
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', f); monkeypatch.setattr(rpcmod.time, 'sleep', lambda s: None)
    r = RPC('http://h', retries=6); r.min_gap = 0
    with pytest.raises(RPCError) as e: r.call('getSlot', [])
    assert len(calls) == 1 and 'SECRET' not in str(e.value)


@pytest.mark.parametrize('junk', ['[1]', '{"result": 5}', '"x"', '{"result": {"transaction": 3}, "tx_sha256": "x"}', '{"result": TX_BAD_HASH}', 'null'])
def test_polluted_cache_is_refetched_not_crashed(tmp_path, monkeypatch, junk):
    r = RPC('http://h', cache_dir=str(tmp_path)); r.min_gap = 0
    cp = r._cpath('getTransaction', ['SIGA'])
    open(cp, 'w').write(junk.replace('TX_BAD_HASH', json.dumps(TX) + ', "tx_sha256": "deadbeef"'))
    fresh = []
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', lambda *a, **k: fresh.append(1) or Resp(TX))
    assert r.call('getTransaction', ['SIGA']) == TX and fresh
    fresh.clear(); assert r.call('getTransaction', ['SIGA']) == TX and not fresh  # rewritten with the message hash, then trusted
    assert json.load(open(cp))['tx_sha256'] == rpcmod._tx_hash(TX)


def test_cache_with_altered_message_is_rejected(tmp_path, monkeypatch):
    r = RPC('http://h', cache_dir=str(tmp_path)); r.min_gap = 0
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', lambda *a, **k: Resp(TX)); r.call('getTransaction', ['SIGA'])
    cp = r._cpath('getTransaction', ['SIGA']); c = json.load(open(cp)); c['result']['transaction']['message'] = {'m': 'evil'}; json.dump(c, open(cp, 'w'))
    fresh = []; monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', lambda *a, **k: fresh.append(1) or Resp(TX))
    assert r.call('getTransaction', ['SIGA']) == TX and fresh


def test_rate_limit_uses_monotonic_clock(monkeypatch):
    def no_wall_clock(): raise AssertionError('wall clock used')
    monkeypatch.setattr(rpcmod.time, 'time', no_wall_clock)
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', lambda *a, **k: Resp(1)); slept = []; monkeypatch.setattr(rpcmod.time, 'sleep', slept.append)
    t = [100.0]; monkeypatch.setattr(rpcmod.time, 'monotonic', lambda: t[0])
    r = RPC('http://h'); assert r.call('getSlot', []) == 1 and slept == []  # first call never waits, even right after boot
    assert r.call('getSlot', []) == 1 and slept == [0.5]


def test_connect_failures_must_be_consecutive(monkeypatch):
    seq = iter([urllib.error.URLError(ConnectionRefusedError()), urllib.error.HTTPError('http://h', 500, 'x', {}, io.BytesIO(b''))] * 3)
    def f(*a, **k): raise next(seq)
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', f); monkeypatch.setattr(rpcmod.time, 'sleep', lambda s: None)
    r = RPC('http://h', retries=6); r.min_gap = 0
    with pytest.raises(RPCError, match='failed after 6') as e: r.call('getSlot', [])  # 3 refusals in total, never 3 in a row
    assert not isinstance(e.value, RPCConnectError)
    monkeypatch.setattr(rpcmod.urllib.request, 'urlopen', lambda *a, **k: (_ for _ in ()).throw(urllib.error.URLError(ConnectionRefusedError())))
    with pytest.raises(RPCConnectError): r.call('getSlot', [])


def test_account_with_null_result_is_none(monkeypatch):
    r = RPC('http://h'); monkeypatch.setattr(r, 'call', lambda *a: None); assert r.account('x') is None
