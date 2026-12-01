"""Polling watcher + alert sinks (console always; webhook URL optional; Telegram only if env vars are set)."""
import json, os, time, urllib.request
from . import report, scan, squads
from .util import utc_full


def webhook_body(fmt, payload, line):
    """json = raw alert dict; slack = {"text"} (Slack incoming webhook); discord = {"content"} (Discord caps content at 2000 chars)."""
    if fmt == 'slack': return {'text': line}
    if fmt == 'discord': return {'content': line[:2000]}
    return payload


def send_webhook(url, payload, fmt='json', line=''):
    try:
        urllib.request.urlopen(urllib.request.Request(url, json.dumps(webhook_body(fmt, payload, line)).encode(), {'Content-Type': 'application/json', 'User-Agent': 'nonce-tripwire'}), timeout=10).read()
    except Exception as e: print(f'[webhook failed] {e}')


def send_telegram(text):
    tok, chat = os.environ.get('TRIPWIRE_TG_TOKEN') or os.environ.get('TELEGRAM_BOT_TOKEN'), os.environ.get('TRIPWIRE_TG_CHAT') or os.environ.get('TELEGRAM_CHAT_ID')
    if not (tok and chat): return False
    try:
        urllib.request.urlopen(urllib.request.Request(f'https://api.telegram.org/bot{tok}/sendMessage', json.dumps({'chat_id': chat, 'text': text}).encode(),
                                                      {'Content-Type': 'application/json'}), timeout=10).read(); return True
    except Exception as e: print('[telegram failed]'); return False


def emit(alert, multisig, webhook=None, jsonl=None, webhook_format='json'):
    alert = {**alert, 'detected_at': int(time.time())}  # 'ts' = on-chain event time, detected_at = when the watcher saw it
    line = f"[{alert['level']}] {utc_full(alert['ts'])} (seen {utc_full(alert['detected_at'])}) {multisig} {','.join(alert['codes'])}: " + ' | '.join(alert['messages'])
    print(line, flush=True)
    payload = {'multisig': multisig, **alert}
    if jsonl: open(jsonl, 'a').write(json.dumps(payload) + '\n')
    if webhook: send_webhook(webhook, payload, webhook_format, line)
    send_telegram(line)


def watch(rpc, addr, interval=10, whitelist=(), slack=0, webhook=None, jsonl=None, max_polls=None, history=20, days=30, webhook_format='json'):
    eng, info = scan.scan(rpc, addr, whitelist, slack, history=history, days=days, ms_history=20)
    for a in eng.alerts: emit(a, addr, webhook, jsonl, webhook_format)  # state found at start-up
    print(f'[watch] start posture={eng.level} members={len(eng.members)} gpa_ok={info.get("gpa_ok")} interval={interval}s', flush=True)
    seen_sigs, since, n = set(), {}, 0
    for m in eng.members:  # remember head of each history so only newer signatures are read
        s = rpc.signatures(m, limit=1)
        if s: since[m] = s[0]['signature']
    ms_head = (rpc.signatures(addr, limit=1) or [{}])[0].get('signature')
    while max_polls is None or n < max_polls:
        n += 1
        time.sleep(interval)
        before = len(eng.alerts)
        ms = scan.load_multisig(rpc, addr)
        new = {'threshold': ms['threshold'], 'timeLock': ms['timeLock'], 'configAuthority': ms['configAuthority'], 'members': ms['members']}
        old = {'threshold': eng.threshold, 'timeLock': eng.time_lock, 'configAuthority': eng.config_authority, 'members': [{'key': k} for k in eng.members]}
        acts = squads.diff_state(old, new)
        if acts: eng.feed({'type': 'ms_config', 'ts': int(time.time()), 'sig': f'snapshot@{int(time.time())}', 'actions': acts})
        eng.masks.update({m['key']: m['mask'] for m in ms['members']})
        scan.discover_nonces(rpc, eng, list(eng.members), info)
        # nonces whose authority left the member set / were closed: re-verify liveness of known ones
        for nn in list(eng.nonces.values()):
            if nn['alive'] and nn['authority'] in eng.members:
                acc = rpc.account(nn['nonce'])
                if not acc: eng.feed({'type': 'nonce_state', 'nonce': nn['nonce'], 'authority': nn['authority'], 'alive': False, 'ts': int(time.time())})
        scan.member_history(rpc, eng, list(eng.members), 20, since=since, seen=seen_sigs)
        for m in eng.members:
            s = rpc.signatures(m, limit=1)
            if s: since[m] = s[0]['signature']
        for a in eng.alerts[before:]: emit(a, addr, webhook, jsonl, webhook_format)
    return eng
