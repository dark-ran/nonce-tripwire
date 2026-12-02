"""Regression tests (history handling, replay checks): (history handling, A2 whitelist, truncation, nonce refresh, connection errors, Drift timeline check)."""
import base64, json, os, struct, time
import pytest
from tripwire import backtest, cli, remediation, rpc as rpcmod, scan, watch
from tripwire.rules import Engine
from tripwire.util import b58d, SYS

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
Y = '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh'  # real-format key for account bytes
M1, M2, M3, X = ['M1' + '1' * 30, 'M2' + '1' * 30, 'M3' + '1' * 30, 'X' + '1' * 31]


def ev(t, ts=1, sig='s', **k): return {'type': t, 'ts': ts, 'sig': sig, 'slot': ts, **k}
def nstate(n, auth, payer=None, ts=1, **k): return ev('nonce_state', ts, nonce=n, authority=auth, alive=True, payer=payer, signers=[payer] if payer else [], **k)
def eng(threshold=3, time_lock=3600, **k): return Engine('MS', [M1, M2, M3], threshold, time_lock, 'x', **k)


def nonce_acct(authority):
    data = struct.pack('<II', 1, 1) + b58d(authority).rjust(32, b'\0') + bytes(32) + struct.pack('<Q', 5000)
    return {'owner': SYS, 'data': [base64.b64encode(data).decode(), 'base64'], 'lamports': 1}  # no 'space' key: real RPC answers differ by version


# ---- B1 member_history: failed signature is not marked seen, collected events are kept ----
def test_member_history_keeps_events_and_does_not_mark_failed_signature_seen(monkeypatch):
    class R:
        def signatures(self, *a, **k): return [{'signature': 'a'}, {'signature': 'b'}]
        def tx(self, s):
            if s == 'b': raise rpcmod.RPCError('boom')
            return s
    e = eng(); e.feed(nstate('n1', M1))
    monkeypatch.setattr(scan, 'tx_events', lambda tx, ms, include_failed=False: [ev('nonce_authorize', 5, 'sa', nonce='n1', old_authority=M1, new_authority=X)] if tx == 'a' else [])
    seen = set()
    with pytest.raises(rpcmod.RPCError): scan.member_history(R(), e, [M1], 10, seen=seen)
    assert seen == {'a'} and e.nonces['n1']['a2']  # 'b' will be retried; the event from 'a' was not thrown away
    R.tx = lambda self, s: s
    scan.member_history(R(), e, [M1], 10, seen=seen)
    assert seen == {'a', 'b'}


# ---- B2 A2 for whitelisted nonces ----
def test_a2_fires_for_whitelisted_nonce():
    e = eng(whitelist={'n1'}); e.feed(nstate('n1', M1)); assert e.level in ('OK', 'INFO')
    e.feed(ev('nonce_authorize', 9, 'sx', nonce='n1', old_authority=M1, new_authority=X))
    assert e.level == 'HIGH' and any('A2' in a['codes'] for a in e.alerts)


# ---- B3 truncation ----
class HistRPC:
    url = 'https://rpc.example.org/'; calls = 0
    def __init__(self, n): self.n = n
    def account(self, a): return json.load(open(os.path.join(backtest.FIX, 'acct_multisig.json')))['result']['value']
    def nonces_by_authority(self, a): return []
    def signatures(self, addr, limit=1000, before=None, until=None): return [{'signature': f's{i}', 'err': {'x': 1}, 'blockTime': int(time.time())} for i in range(min(limit, self.n))]
    def call(self, *a, **k): return []
    def tx(self, s): return None


def test_scan_records_history_truncated_and_strict_exits_5(monkeypatch, capsys):
    _, info = scan.scan(HistRPC(500), backtest.MS, history=100)
    assert len(info['history_truncated']) == 5 and info['ms_history_truncated']
    _, info = scan.scan(HistRPC(3), backtest.MS, history=100)
    assert 'history_truncated' not in info and 'ms_history_truncated' not in info
    e = eng(); e.feed(nstate('n1', M1, 'P'))
    monkeypatch.setattr(cli.scan, 'scan', lambda *a, **k: (e, {'history_truncated': [M1], 'history_per_member': 100}))
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--rpc', 'http://127.0.0.1:1', '--cache', '', '--strict']) == 5
    assert 'history truncated' in capsys.readouterr().out
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--rpc', 'http://127.0.0.1:1', '--cache', '']) == 1  # without --strict the level decides


def test_all_signatures_reports_incomplete_at_cap():
    class R:
        def signatures(self, a, limit=1000, before=None, until=None): return [{'signature': f'{before}{i}'} for i in range(limit)]
    sigs, complete = scan.all_signatures(R(), 'A', page=10, cap=25)
    assert not complete and len(sigs) >= 25


# ---- B4 nonce re-check ----
def test_refresh_nonce_updates_authority_and_k():
    e = eng(); e.feed(nstate('n1', M1, 'P', gpa=True)); assert e.quorum()[0] == 1
    class R:
        def account(self, a): return nonce_acct(Y)
    scan.refresh_nonce(R(), e, e.nonces['n1'])
    assert e.nonces['n1']['authority'] == Y and e.quorum()[0] == 0
    class Gone:
        def account(self, a): return None
    e.feed(nstate('n2', M2, 'P', gpa=True)); scan.refresh_nonce(Gone(), e, e.nonces['n2'])
    assert not e.nonces['n2']['alive']


def test_poll_rechecks_nonce_that_left_gpa(monkeypatch):
    ms = json.load(open(os.path.join(backtest.FIX, 'acct_multisig.json')))['result']['value']
    member = scan.squads.multisig_from_rpc_account(ms)['members'][1]['key']
    class R:
        url = 'https://rpc.example.org/'; calls = 0; asked = []
        def account(self, a):
            if a == backtest.MS: return ms
            R.asked.append(a); return nonce_acct(Y)
        def nonces_by_authority(self, a): return []  # GPA no longer returns it: authority moved
        def signatures(self, *a, **k): return []
        def call(self, *a, **k): return []
    r = R(); e = scan.engine_from(scan.load_multisig(r, backtest.MS), backtest.MS)
    e.feed(nstate('nn', member, 'P', gpa=True)); assert e.quorum()[0] == 1
    watch._poll(r, backtest.MS, e, {}, {}, set())
    assert R.asked == ['nn'] and e.quorum()[0] == 0 and e.nonces['nn']['authority'] == Y
    watch._poll(r, backtest.MS, e, {}, {}, set())
    assert R.asked == ['nn']  # confirmed held by a non-member: not asked again every poll


# ---- B5 liveness check without 'space', GPA-found nonces are not re-read ----
def test_scan_history_only_nonce_checked_by_data_length_and_gpa_nonce_skipped(monkeypatch):
    member = scan.squads.multisig_from_rpc_account(HistRPC(0).account(0))['members'][0]['key']
    class R(HistRPC):
        asked = []
        def account(self, a):
            if a == backtest.MS: return HistRPC.account(self, a)
            R.asked.append(a); return nonce_acct(member)
        def nonces_by_authority(self, a):
            if a != member: return []
            return [{'pubkey': 'gpaNonce', 'account': {'data': [nonce_acct(member)['data'][0], 'base64']}}]
        def signatures(self, addr, **k): return [{'signature': 'h1', 'blockTime': int(time.time())}] if addr == member else []
        def tx(self, s): return 'tx'
    monkeypatch.setattr(scan, '_creation', lambda *a, **k: (None, True))
    monkeypatch.setattr(scan, 'tx_events', lambda tx, ms, include_failed=False: [ev('nonce_authorize', int(time.time()), 'h1', nonce='histNonce', old_authority=member, new_authority=member)])
    e, info = scan.scan(R(0), backtest.MS, history=10, ms_history=0)
    assert R.asked == ['histNonce'] and e.nonces['histNonce']['alive']  # no KeyError('space'), no extra call for gpaNonce


# ---- B6 jsonl write failure ----
def test_emit_survives_jsonl_error(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv('TRIPWIRE_TG_TOKEN', raising=False); monkeypatch.delenv('TELEGRAM_BOT_TOKEN', raising=False)
    watch.emit({'ts': 1, 'level': 'WARN', 'codes': ['N1'], 'messages': ['m']}, 'MS', jsonl=str(tmp_path / 'no' / 'dir' / 'a.jsonl'))
    out = capsys.readouterr().out
    assert '[jsonl failed] FileNotFoundError' in out and str(tmp_path) not in out


# ---- B7 argparse exit code ----
def test_argparse_error_is_exit_4_not_2(capsys):
    assert cli.main(['scan']) == 4 and cli.main(['bogus']) == 4
    assert cli.main(['--help']) == 0


# ---- B8 watch takes the heads before scan ----
def test_watch_heads_before_scan(monkeypatch):
    order = []
    monkeypatch.setattr(watch.scan, 'load_multisig', lambda r, a: {'members': [{'key': M1}]})
    monkeypatch.setattr(watch, '_heads', lambda r, m: order.append('heads') or {})
    monkeypatch.setattr(watch.scan, 'scan', lambda *a, **k: order.append('scan') or (eng(), {}))
    watch.watch(object(), 'MS', max_polls=0)
    assert order == ['heads', 'scan']


# ---- B9 connection failure, Ctrl-C, whitelist, remediation, workflow ----
def test_unreachable_rpc_fails_fast_with_message(capsys):
    t = time.time()
    assert cli.main(['scan', backtest.MS, '--rpc', 'http://127.0.0.1:1', '--cache', '']) == 4
    assert time.time() - t < 10 and 'RPC 연결 실패' in capsys.readouterr().err
    t = time.time()
    with pytest.raises(rpcmod.RPCConnectError): rpcmod.RPC('http://127.0.0.1:1').call('getHealth', [])  # also without the pre-check
    assert time.time() - t < 10


def test_keyboard_interrupt_exit_130(monkeypatch):
    def boom(*a, **k): raise KeyboardInterrupt
    monkeypatch.setattr(cli.scan, 'scan', boom)
    assert cli.main(['scan', '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh', '--rpc', 'http://127.0.0.1:1', '--cache', '']) == 130


def test_whitelist_file_comments_and_validation(tmp_path, capsys):
    good, good2 = '7s7s6saC5LHZoLyBXLM3pCjpWaA7meyQdP8NiH9ktAeC', 'EmYEryTDXtuVCxrjNqJXbiwr4hfiJajd4g5P58vvhQnc'
    f = tmp_path / 'wl.txt'; f.write_text(f'# header\n   # indented comment {good2}\n{good}  # trailing note\nnot-a-key\n0OIl\n')
    class A: whitelist = good2 + ',short'; whitelist_file = str(f)
    assert cli._wl(A) == {good, good2}
    err = capsys.readouterr().err
    assert err.count('whitelist entry skipped') == 3 and 'indented' not in err


def test_cancel_draft_with_missing_timestamp():
    out = remediation.cancel_drafts({'time_lock': 3600, 'threshold': 2}, [{'proposal': 'P', 'transaction_index': 4, 'status': 'Approved', 'timestamp': None, 'approved': [], 'cancelled': []}], 'MS')
    assert out[0]['seconds_left'] is None and '알 수 없' in out[0]['explanation_ko']


def test_workflow_has_timeout_and_gitignore_keeps_fp_runs():
    assert 'timeout-minutes: 30' in open(os.path.join(HERE, '.github', 'workflows', 'tripwire-scan.yml')).read()
    ig = [l.strip() for l in open(os.path.join(HERE, '.gitignore'))]
    assert 'eval/fp_runs.jsonl' not in ig and '.tripwire-cache/' in ig and os.path.getsize(os.path.join(HERE, 'eval', 'fp_runs.jsonl')) < 100_000


# ---- A Drift timeline check 2 ----
def test_drift_five_nonces_from_one_payer_and_member_status():
    rep, e = backtest.run()
    inits = [r for r in rep['timeline'] if r['kind'] == 'nonce_init']
    assert len(inits) == 5 and all('FMJnBkVpHj5JzN7w4XFysCwY931CYSYk1DsXzqNi7YPF' in r['label'] for r in inits)
    assert sum(1 for r in inits if r['ts'] < 1774310000 + 7 * 3600) == 4  # four on 03-24 (UTC) = 03-23 evening in the US
    members = set(e.members)
    held = {n['nonce'][:4]: n['authority'] in members for n in e.nonces.values()}
    assert held == {'41zp': False, '7s7s': True, '5yLr': False, '9n2c': False, 'EmYE': True}  # only two are held by members of 2LW6


def test_drift_replay_first_high_and_critical_unchanged_by_new_nonces():
    rep, _ = backtest.run(); m = rep['meta']
    assert (m['first_high']['ts'], m['first_critical']['ts']) == (1774457911, 1774924549)
    assert (m['first_high_lead_seconds'], m['first_critical_lead_seconds']) == (601607, 134969)


def test_drift_handover_press_date_and_old_multisig_leads():
    rep, _ = backtest.run(); m = rep['meta']; atk = m['first_u1']['ts']
    assert m['handover']['ts'] == 1774489595 and m['handover']['first_high_lead_seconds'] == atk - 1774489595  # 03-26 01:46:35 UTC, old multisig executed Drift update_admin
    assert m['press_migration']['first_high_lead_seconds_upper'] == atk - 1774569600
    o = m['old_multisig']
    assert (o['threshold'], len(o['members'])) == (2, 5) and o['first_high']['ts'] == 1774315019 and o['first_critical']['ts'] == 1774315326
    assert o['first_critical_lead_seconds'] == atk - 1774315326
    assert [r['member'] for r in o['nonce_inits']].count(True) == 2  # 41zp (45cZ) and 7s7s (39Jy): both members of the old multisig, same funder -> F1


def test_drift_multisig_members_equal_creation_event_no_config_change():
    from tripwire import nonce, squads
    c = nonce.tx_events(json.load(open(os.path.join(backtest.FIX, 'tx_3aKRMv.json')))['result'])[0]
    fin = squads.multisig_from_rpc_account(json.load(open(os.path.join(backtest.FIX, 'acct_multisig.json')))['result']['value'])
    assert sorted(c['members']) == sorted(m['key'] for m in fin['members']) and (c['threshold'], c['time_lock']) == (fin['threshold'], fin['timeLock'])
    sigs = json.load(open(os.path.join(backtest.FIX, 'sigs_multisig_all.json')))
    assert len(sigs) == 30  # every signature of 2LW6PSE... is a vault transaction after the create; see timeline_check_2.md
