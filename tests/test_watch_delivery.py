"""watch alert delivery: jsonl once per alert, exponential backoff retries (max 30 min), W alerts in the same queue, queue overflow warning, webhook redirects."""
import json, threading, http.server
from tripwire import watch
from tripwire.rules import Engine

M1, M2, M3 = ['M1' + '1' * 30, 'M2' + '1' * 30, 'M3' + '1' * 30]
def nstate(n, auth, payer=None): return {'type': 'nonce_state', 'ts': 1, 'sig': 's', 'slot': 1, 'nonce': n, 'authority': auth, 'alive': True, 'payer': payer, 'signers': [payer] if payer else []}


class Clock:
    t = 1_000_000.0


def harness(monkeypatch, e, webhook_results, poll=lambda *a: None):
    """Run watch with a fake clock (sleep advances it) and a fake webhook; returns the (time, payload) list of webhook attempts."""
    clk, attempts = Clock(), []
    monkeypatch.setattr(watch.time, 'time', lambda: clk.t); monkeypatch.setattr(watch.time, 'sleep', lambda s: setattr(clk, 't', clk.t + s))
    def hook(url, payload, fmt='json', line=''): attempts.append((clk.t, payload)); return webhook_results(len(attempts))
    monkeypatch.setattr(watch, 'send_webhook', hook)
    for k in ('TRIPWIRE_TG_TOKEN', 'TELEGRAM_BOT_TOKEN', 'TRIPWIRE_TG_CHAT', 'TELEGRAM_CHAT_ID'): monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(watch.scan, 'scan', lambda *a, **k: (e, {})); monkeypatch.setattr(watch, '_poll', poll)
    monkeypatch.setattr(watch, '_heads', lambda *a: {}); monkeypatch.setattr(watch.scan, 'load_multisig', lambda *a: {'members': []})
    class R: url = 'http://h'; calls = 0
    return attempts, R()


def test_jsonl_written_once_while_webhook_is_retried(monkeypatch, tmp_path):
    e = Engine('MS', [M1, M2, M3], 2, 3600, 'x'); e.feed(nstate('n1', M1, 'P'))
    attempts, r = harness(monkeypatch, e, lambda n: n >= 3)
    monkeypatch.setattr(watch, 'RETRY_BASE', 0)
    j = tmp_path / 'a.jsonl'
    watch.watch(r, 'MS', interval=1, max_polls=5, webhook='http://h', jsonl=str(j))
    assert len(attempts) == 3  # failed, failed, delivered, then nothing left
    assert len(j.read_text().splitlines()) == 1
    assert len({p['detected_at'] for _, p in attempts}) == 1  # detected_at stays the time of first sight


def test_backoff_is_exponential_and_capped(monkeypatch):
    e = Engine('MS', [M1, M2, M3], 2, 3600, 'x'); e.feed(nstate('n1', M1, 'P'))
    attempts, r = harness(monkeypatch, e, lambda n: False)
    monkeypatch.setattr(watch, 'RETRY_MAX', 30)
    watch.watch(r, 'MS', interval=1, max_polls=200, webhook='http://h')
    times = [t for t, _ in attempts]
    gaps = [round(b - a) for a, b in zip(times, times[1:])]
    assert gaps[:3] == [20, 30, 30] and set(gaps) <= {20, 30}  # RETRY_BASE * 2^1 = 20, then capped at RETRY_MAX = 30
    assert len(attempts) > 5


def test_w_alerts_use_the_same_retry_queue(monkeypatch):
    e = Engine('MS', [M1, M2, M3], 2, 3600, 'x')
    def bad_poll(*a): raise RuntimeError('x')
    attempts, r = harness(monkeypatch, e, lambda n: n >= 2, poll=bad_poll)
    monkeypatch.setattr(watch, 'RETRY_BASE', 0)
    watch.watch(r, 'MS', interval=1, max_polls=7, webhook='http://h')
    assert [p['codes'] for _, p in attempts] == [['W'], ['W']]  # 5th failed poll -> W alert, first delivery failed, retried once


def test_queue_overflow_prints_dropped_count(monkeypatch, capsys):
    e = Engine('MS', [M1, M2, M3], 2, 3600, 'x')
    e.alerts = [{'ts': i, 'level': 'WARN', 'codes': ['N1'], 'messages': [f'm{i}']} for i in range(5)]
    attempts, r = harness(monkeypatch, e, lambda n: False)
    monkeypatch.setattr(watch, 'QUEUE_MAX', 2)
    watch.watch(r, 'MS', interval=1, max_polls=0, webhook='http://h')
    assert len(attempts) == 5 and 'dropped 3 undelivered' in capsys.readouterr().out


def test_webhook_redirect_is_not_followed():
    hits = []
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(s):
            hits.append(s.path); s.rfile.read(int(s.headers.get('Content-Length', 0)))
            if s.path == '/hook': s.send_response(302); s.send_header('Location', '/elsewhere'); s.end_headers()
            else: s.send_response(200); s.end_headers()
        def log_message(*a): pass
    srv = http.server.HTTPServer(('127.0.0.1', 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    try: assert watch.send_webhook(f'http://127.0.0.1:{srv.server_port}/hook', {'a': 1}) is False
    finally: srv.shutdown(); srv.server_close()
    assert hits == ['/hook']
