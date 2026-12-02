import argparse, json, os, re, sys
from . import backtest, report, scan, watch
from .rpc import RPC, RPCConnectError, RPCError
from .util import b58d, mask_urls

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _valid_key(x):
    try: return len(b58d(x)) == 32
    except ValueError: return False


def _wl(a):
    """Whitelist entries: --whitelist (comma separated) + --whitelist-file (one per line, `#` comments also when indented or trailing).
    Entries that are not base58 32-byte keys are skipped with a warning (a typo would silently whitelist nothing)."""
    raw = [x.strip() for x in (a.whitelist or '').split(',')]
    if a.whitelist_file:
        try:
            with open(a.whitelist_file) as f: raw += [l.split('#', 1)[0].strip() for l in f]
        except (OSError, UnicodeDecodeError) as e: raise ValueError(f'whitelist file {a.whitelist_file!r} unreadable ({type(e).__name__})')
    out = set()
    for x in filter(None, raw):
        if _valid_key(x): out.add(x)
        else: print(f'tripwire: warning: whitelist entry skipped (not a base58 32-byte address): {x[:12]}', file=sys.stderr)
    return out


def _pos_float(x):
    v = float(x)
    if not v > 0 or v == float('inf'): raise argparse.ArgumentTypeError(f'must be a finite number > 0, got {x}')
    return v


def _posint(x):
    v = int(x)
    if v < 1: raise argparse.ArgumentTypeError(f'must be an integer >= 1, got {x}')
    return v


def _history(x):
    v = int(x)
    if not 0 <= v <= 1000: raise argparse.ArgumentTypeError(f'must be 0..1000, got {x}')
    return v


def default_cache():
    x = os.environ.get('XDG_CACHE_HOME')
    return os.path.join(x, 'nonce-tripwire') if x else os.path.join(os.getcwd(), '.tripwire-cache')


# exit codes: 0 OK/INFO, 1 WARN, 2 HIGH, 3 CRITICAL, 4 error (bad arguments, RPC unreachable, crash), 5 scan incomplete (getProgramAccounts failed; --strict: also proposals/creation unknown/history truncated), 130 interrupted
def main(argv=None):
    try: return _main(argv)
    except SystemExit as e:  # argparse usage errors exit 2, which would look like HIGH: report them as 4
        return 4 if e.code == 2 else (e.code if isinstance(e.code, int) else 0)
    except KeyboardInterrupt:
        print('tripwire: interrupted', file=sys.stderr); return 130
    except RPCConnectError as e:
        print(f'tripwire: {e}', file=sys.stderr); return 4
    except RPCError as e:  # server message only: no URL (it may hold an API key), at most 300 chars
        print('tripwire: RPC error: ' + re.sub(r'https?://\S+', '<url>', str(e).removeprefix('fatal:'))[:300], file=sys.stderr); return 4
    except Exception as e:  # never a bare traceback / 1 (= WARN) for a crash
        print(f'tripwire: error: {type(e).__name__}' + (f': {e}' if isinstance(e, ValueError) else ''), file=sys.stderr)
        return 4


def _main(argv=None):
    p = argparse.ArgumentParser(prog='tripwire', description='Durable-nonce tripwire for Squads v4 multisigs (defensive monitoring only)')
    sub = p.add_subparsers(dest='cmd', required=True)
    def common(sp):
        sp.add_argument('multisig'); sp.add_argument('--rpc', help='RPC URL (default: env TRIPWIRE_RPC or public mainnet)')
        sp.add_argument('--whitelist', help='comma separated nonce account addresses expected by policy'); sp.add_argument('--whitelist-file')
        sp.add_argument('--cache', default=default_cache()); sp.add_argument('--history', type=_history, default=100, help='signatures read per member (AuthorizeNonce/AdvanceNonce)')
        sp.add_argument('--days', type=_posint, default=30)
        sp.add_argument('--rate', type=_pos_float, default=2, help='RPC requests per second (default 2; above 2 only with your own RPC URL, the public RPC stays at 2)')
    s = sub.add_parser('scan'); common(s); s.add_argument('--json'); s.add_argument('--full-history', action='store_true', help='read the whole --days window page by page (up to 5000 signatures per address) instead of --history signatures per member'); s.add_argument('--strict', action='store_true', help='exit 5 also when proposals could not be read, a Squads transaction could not be decoded, a nonce creation is unknown or the signature history limit was reached')
    w = sub.add_parser('watch'); common(w); w.add_argument('--interval', type=_pos_float, default=10, help='seconds between polls (> 0)'); w.add_argument('--state', help='dedup state file (default: <--jsonl>.state.json when --jsonl is set)'); w.add_argument('--webhook', help='webhook URL (default: env TRIPWIRE_WEBHOOK; prefer the env var so the URL does not show in the process list)'); w.add_argument('--webhook-format', choices=['json', 'slack', 'discord'], default='json', help='json = raw alert; slack = {"text"}; discord = {"content"}'); w.add_argument('--jsonl')
    w.add_argument('--max-polls', type=_posint)
    b = sub.add_parser('backtest'); b.add_argument('which', choices=['drift']); b.add_argument('--json'); b.add_argument('--dashboard-data', help='also write a .js wrapper for dashboard/index.html')
    a = p.parse_args(argv)
    if a.cmd == 'backtest':
        rep, _ = backtest.run(); backtest.render(rep)
        if a.json: report.dump(rep, a.json)
        if a.dashboard_data:
            with open(a.dashboard_data, 'w') as f: f.write('window.TRIPWIRE_DATA = ' + json.dumps(rep, ensure_ascii=False) + ';\n')
        return 0
    if not _valid_key(a.multisig): print('tripwire: error: multisig address must be a base58 32-byte address', file=sys.stderr); return 4
    wl = _wl(a)  # once: a bad whitelist entry warns once, not per use
    if a.history == 0: print('tripwire: warning: --history 0: A2 and U1 detection is OFF (member signature history is not read)', file=sys.stderr)
    rpc = RPC(a.rpc, rate=a.rate, cache_dir=a.cache)
    if a.cmd == 'scan':
        eng, info = scan.scan(rpc, a.multisig, wl, a.history, a.days, full_history=a.full_history)
        rep = report.build(eng, meta=info, whitelist=wl); report.console(rep)
        if info.get('gpa_error'): print('NOTE: getProgramAccounts failed on this RPC:', mask_urls(info['gpa_error']))
        if info.get('proposals_error'): print('NOTE: proposals could not be read:', mask_urls(info['proposals_error']))
        if a.json: report.dump(rep, a.json)
        rc = {'OK': 0, 'INFO': 0, 'WARN': 1, 'HIGH': 2, 'CRITICAL': 3}[rep['level']]
        incomplete = bool(info.get('gpa_error')) or (a.strict and (info.get('proposals_error') or info.get('decode_failed') or info.get('creation_unknown') or info.get('history_truncated') or info.get('ms_history_truncated')))
        return 5 if incomplete and rc < 2 else rc  # an incomplete scan must not look like OK/WARN; HIGH/CRITICAL stay
    watch.watch(rpc, a.multisig, a.interval, wl, a.webhook or os.environ.get('TRIPWIRE_WEBHOOK') or None, a.jsonl, a.max_polls, a.history, a.days, a.webhook_format, state=a.state)
    return 0


if __name__ == '__main__':
    sys.exit(main())
