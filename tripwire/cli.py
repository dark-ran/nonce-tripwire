import argparse, json, os, sys
from . import backtest, report, scan, watch
from .rpc import RPC

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _wl(a):
    w = set(filter(None, (a.whitelist or '').split(',')))
    if a.whitelist_file: w |= {l.strip() for l in open(a.whitelist_file) if l.strip() and not l.startswith('#')}
    return w


def main(argv=None):
    p = argparse.ArgumentParser(prog='tripwire', description='Durable-nonce tripwire for Squads v4 multisigs (defensive monitoring only)')
    sub = p.add_subparsers(dest='cmd', required=True)
    def common(sp):
        sp.add_argument('multisig'); sp.add_argument('--rpc', help='RPC URL (default: env TRIPWIRE_RPC or public mainnet)')
        sp.add_argument('--whitelist', help='comma separated nonce account addresses expected by policy'); sp.add_argument('--whitelist-file')
        sp.add_argument('--cache', default=os.path.join(HERE, '.cache')); sp.add_argument('--history', type=int, default=100, help='signatures read per member (AuthorizeNonce/AdvanceNonce)')
        sp.add_argument('--days', type=int, default=30)
    s = sub.add_parser('scan'); common(s); s.add_argument('--json'); s.add_argument('--slack', type=int, default=0)
    w = sub.add_parser('watch'); common(w); w.add_argument('--interval', type=float, default=10); w.add_argument('--webhook'); w.add_argument('--webhook-format', choices=['json', 'slack', 'discord'], default='json', help='json = raw alert; slack = {"text"}; discord = {"content"}'); w.add_argument('--jsonl')
    w.add_argument('--max-polls', type=int); w.add_argument('--slack', type=int, default=0)
    b = sub.add_parser('backtest'); b.add_argument('which', choices=['drift']); b.add_argument('--json'); b.add_argument('--dashboard-data', help='also write a .js wrapper for dashboard/index.html')
    a = p.parse_args(argv)
    if a.cmd == 'backtest':
        rep, _ = backtest.run(); backtest.render(rep)
        if a.json: report.dump(rep, a.json)
        if a.dashboard_data: open(a.dashboard_data, 'w').write('window.TRIPWIRE_DATA = ' + json.dumps(rep, ensure_ascii=False) + ';\n')
        return 0
    rpc = RPC(a.rpc, cache_dir=a.cache)
    if a.cmd == 'scan':
        eng, info = scan.scan(rpc, a.multisig, _wl(a), a.slack, a.history, a.days)
        rep = report.build(eng, meta=info, whitelist=_wl(a)); report.console(rep)
        if info.get('gpa_error'): print('NOTE: getProgramAccounts failed on this RPC:', info['gpa_error'])
        if a.json: report.dump(rep, a.json)
        return {'OK': 0, 'INFO': 0, 'WARN': 1, 'HIGH': 2, 'CRITICAL': 3}[rep['level']]
    watch.watch(rpc, a.multisig, a.interval, _wl(a), a.slack, a.webhook, a.jsonl, a.max_polls, a.history, a.days, a.webhook_format)
    return 0


if __name__ == '__main__':
    sys.exit(main())
