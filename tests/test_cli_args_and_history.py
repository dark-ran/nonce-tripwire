"""CLI argument checks and messages, TRIPWIRE_WEBHOOK, whitelist warning once, scan --full-history and truncation warnings."""
import time
import pytest
from tripwire import cli, report, rpc as rpcmod, scan, watch
from tripwire.rules import Engine

K = '4xGx1iqPNC8pHnRoog3KVako26N2F5jS4LVcvqBLuoUh'
M1, M2, M3 = ['M1' + '1' * 30, 'M2' + '1' * 30, 'M3' + '1' * 30]
def eng(threshold=3, time_lock=3600): return Engine('MS', [M1, M2, M3], threshold, time_lock, 'x')


@pytest.mark.parametrize('args', [['--days', '0'], ['--days', '-3'], ['--max-polls', '0'], ['--max-polls', '-1']])
def test_days_and_max_polls_must_be_positive(args, monkeypatch):
    monkeypatch.setattr(watch, 'watch', lambda *a, **k: None)
    assert cli.main(['watch', K] + args) == 4


@pytest.mark.parametrize('addr', ['MS', 'not-base58-0OIl', 'A' * 80, '1' * 10])
def test_multisig_address_must_be_base58_32_bytes(addr, capsys):
    assert cli.main(['scan', addr, '--cache', '']) == 4 and 'base58 32-byte' in capsys.readouterr().err


def test_null_account_message(monkeypatch, capsys):
    monkeypatch.setattr(rpcmod.RPC, 'call', lambda self, m, p: None); monkeypatch.setattr(rpcmod.RPC, 'check_connect', lambda self, timeout=5: None)
    assert cli.main(['scan', K, '--cache', '']) == 4
    assert '계정 없음: Squads 멀티시그 주소가 아님' in capsys.readouterr().err


def test_whitelist_warning_printed_once(monkeypatch, capsys):
    monkeypatch.setattr(cli.scan, 'scan', lambda *a, **k: (eng(), {}))
    cli.main(['scan', K, '--cache', '', '--whitelist', 'bad-entry']); assert capsys.readouterr().err.count('whitelist entry skipped') == 1


def test_webhook_from_env_and_option_wins(monkeypatch):
    got = []
    monkeypatch.setattr(watch, 'watch', lambda *a, **k: got.append(a[4]))
    monkeypatch.setenv('TRIPWIRE_WEBHOOK', 'http://env/hook')
    cli.main(['watch', K, '--cache', '']); cli.main(['watch', K, '--cache', '', '--webhook', 'http://opt/hook'])
    monkeypatch.delenv('TRIPWIRE_WEBHOOK'); cli.main(['watch', K, '--cache', ''])
    assert got == ['http://env/hook', 'http://opt/hook', None]


class PagedRPC:
    """getSignaturesForAddress with real `before` paging; one signature every 60 s going back from now."""
    def __init__(self, n): self.now = int(time.time()); self.sigs = [{'signature': f's{i}', 'blockTime': self.now - 60 * i} for i in range(n)]; self.txs = []; self.calls = 0
    def signatures(self, addr, limit=1000, before=None, until=None):
        s = self.sigs
        if before: s = s[[x['signature'] for x in s].index(before) + 1:]
        return s[:limit]
    def tx(self, sg): self.txs.append(sg); return None


def test_all_signatures_stops_at_min_time():
    r = PagedRPC(3000); cut = r.now - 60 * 1500 - 1
    sigs, complete = scan.all_signatures(r, 'a', min_time=cut)
    assert complete and 1500 < len(sigs) <= 2000  # two pages: the second reaches the cut


def test_full_history_reads_whole_window_and_flags_cap():
    r = PagedRPC(3000); e = eng(); info = {}
    scan.member_history(r, e, [M1], 10, info=info, min_time=r.now - 60 * 2500 - 1)
    assert len(r.txs) == 2501 and 'history_truncated' not in info  # all signatures of the window, though --history is 10
    r2 = PagedRPC(7000); info2 = {}
    scan.member_history(r2, eng(), [M1], 10, info=info2, min_time=r2.now - 60 * 6900)
    assert info2['history_truncated'] == [M1] and len(r2.txs) == 5000  # cap 5000


def test_default_history_without_full_flag_is_limited_and_reported_without_strict(capsys, monkeypatch):
    r = PagedRPC(3000); info = {}; e = eng(); e.feed({'type': 'nonce_state', 'ts': 1, 'sig': 's', 'slot': 1, 'nonce': 'n', 'authority': M1, 'alive': True})
    scan.member_history(r, e, [M1], 100, info=info); assert info['history_truncated'] == [M1]
    out = []; report.console(report.build(e, meta={**info, 'history_per_member': 100}), out.append)
    assert any(l.startswith('WARNING: member history truncated') and '--full-history' in l and 'spam' in l for l in out)
    monkeypatch.setattr(cli.scan, 'scan', lambda *a, **k: (e, {**info, 'history_per_member': 100}))
    assert cli.main(['scan', K, '--cache', '']) == 1  # exit code unchanged without --strict (level WARN)
    assert 'WARNING: member history truncated' in capsys.readouterr().out


def test_cli_passes_full_history_flag(monkeypatch):
    got = {}
    monkeypatch.setattr(cli.scan, 'scan', lambda *a, **k: got.update(k) or (eng(), {}))
    cli.main(['scan', K, '--cache', '', '--full-history']); assert got['full_history'] is True


def test_full_history_multisig_window_and_scan_flag(monkeypatch):
    r = PagedRPC(2500); info = {}
    scan.multisig_history(r, eng(), 'MS', 50, 1, info=info, full=True)  # --days 1 = 1440 signatures at one per minute
    assert 1430 <= len(r.txs) <= 1441 and 'ms_history_truncated' not in info
    r2 = PagedRPC(7000); info2 = {}
    scan.multisig_history(r2, eng(), 'MS', 50, 30, info=info2, full=True); assert info2['ms_history_truncated'] == ['MS']
