"""Polling watcher + alert sinks (console always; webhook URL optional; Telegram only if env vars are set)."""
import json, os, time, urllib.request
from . import report, scan, squads
from .util import utc_full


def webhook_body(fmt, payload, line):
    """json = raw alert dict; slack = {"text"} (Slack incoming webhook); discord = {"content"} (Discord caps content at 2000 chars)."""
    if fmt == 'slack': return {'text': line}
    if fmt == 'discord': return {'content': line[:2000]}
    return payload


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None  # a redirect is a failure: the alert body (and its secret URL) is never re-posted elsewhere


_OPENER = urllib.request.build_opener(_NoRedirect)


def send_webhook(url, payload, fmt='json', line=''):
    """True when the webhook answered with a 2xx status. Redirects are not followed (counted as failure)."""
    try:
        _OPENER.open(urllib.request.Request(url, json.dumps(webhook_body(fmt, payload, line)).encode(), {'Content-Type': 'application/json', 'User-Agent': 'nonce-tripwire'}), timeout=10).read()
        return True
    except Exception as e: print(f'[webhook failed] {type(e).__name__}'); return False  # class only: the message/URL may hold a secret


def _tg_env(): return os.environ.get('TRIPWIRE_TG_TOKEN') or os.environ.get('TELEGRAM_BOT_TOKEN'), os.environ.get('TRIPWIRE_TG_CHAT') or os.environ.get('TELEGRAM_CHAT_ID')


def send_telegram(text):
    tok, chat = _tg_env()
    if not (tok and chat): return False
    try:
        r = urllib.request.urlopen(urllib.request.Request(f'https://api.telegram.org/bot{tok}/sendMessage', json.dumps({'chat_id': chat, 'text': text}).encode(),
                                                          {'Content-Type': 'application/json'}), timeout=10).read()
        try: ok = bool(json.loads(r).get('ok'))
        except Exception: ok = True  # empty/non-JSON body (tests): HTTP 200 reached
        print(f'[telegram] Bot API ok={ok}', flush=True); return ok
    except Exception as e: print(f'[telegram failed] {type(e).__name__}'); return False  # class only: the URL holds the bot token


CODE_TEXT = {'N1': '멤버 키가 권한자인 nonce 존재', 'N2': '멤버가 nonce 생성 거래에 서명·지불', 'F1': '한 지불자가 서로 다른 멤버 2명 이상의 nonce 생성',
             'A2': '멤버 nonce의 권한이 비멤버로 이전', 'S1': '멤버가 직접 만든 nonce(낮은 위험)', 'U1': 'nonce가 Squads 제안·승인·실행과 같은 거래에서 사용됨',
             'W': '감시 장애(연속 폴링 실패)', 'P': '정족수 위험(멤버 nonce 보유자 수 k가 threshold에 근접)', 'C1': 'time_lock 하향', 'C2': 'threshold 하향', 'C3': '멤버 추가·제거', 'C4': 'config_authority 변경',
             'C5': '지출 한도(spending limit) 추가', 'C6': '지출 한도 제거', 'C7': 'rent_collector 변경'}


def telegram_text(alert, multisig):
    """한 줄 요약 + 세부(등급, 짧은 주소, k·r, 원인 코드 설명, 행동 지침)."""
    short = f'{multisig[:4]}…{multisig[-4:]}'; codes = alert['codes']; k, r = alert.get('k'), alert.get('r')
    lines = [f"[{alert['level']}] 멀티시그 {short}: {CODE_TEXT.get(codes[0], codes[0])} ({','.join(codes)})", '',
             f"등급: {alert['level']} (현재 상태 {alert.get('posture', alert['level'])})", f'멀티시그: {short}']
    if k is not None: lines.append(f"k={k}, r={r}" + (f" (threshold {alert['threshold']})" if alert.get('threshold') else ''))
    lines += ['원인 코드:'] + [f'- {c}: {CODE_TEXT.get(c, c)}' for c in codes]
    lines += ['행동: 그 nonce로 된 서명 요청에는 서명하지 말 것.', '', '세부: ' + ' | '.join(alert['messages'])]
    return '\n'.join(lines)[:4000]


def emit(alert, multisig, webhook=None, jsonl=None, webhook_format='json', first=True):
    """Print + jsonl (only when first=True: a retry must not log the same alert twice) + deliver. Returns True when at least one configured channel (webhook / Telegram) delivered,
    or when none is configured (console only); False = every configured channel failed."""
    alert = {**alert}; alert.setdefault('detected_at', int(time.time()))  # 'ts' = on-chain event time, detected_at = when the watcher saw it (kept across retries)
    line = f"[{alert['level']}] {utc_full(alert['ts'])} (seen {utc_full(alert['detected_at'])}) {multisig} {','.join(alert['codes'])}: " + ' | '.join(alert['messages'])
    if first: print(line, flush=True)
    payload = {'multisig': multisig, **alert}
    if jsonl and first:
        try:
            with open(jsonl, 'a') as f: f.write(json.dumps(payload) + '\n'); f.flush()
        except Exception as e: print(f'[jsonl failed] {type(e).__name__}', flush=True)  # a full disk / bad path must not stop webhook + telegram
    res = []
    if webhook: res.append(send_webhook(webhook, payload, webhook_format, line))
    if all(_tg_env()): res.append(bool(send_telegram(telegram_text(alert, multisig))))
    return any(res) if res else True


STATE_MAX = 2000  # entries read back from a state file; more than that is not a file this tool wrote


def _ok_entry(c, m, t, now, ttl):
    return (isinstance(c, list) and isinstance(m, list) and all(isinstance(x, str) for x in c + m) and isinstance(t, (int, float)) and not isinstance(t, bool)
            and 0 <= now - t < ttl)  # a time in the future (clock jump / edited file) would silence the alert for good: dropped


RETRY_BASE, RETRY_MAX, QUEUE_MAX = 10, 1800, 200  # undelivered alerts: first retry after 20 s, doubling up to 30 min; queue length cap
FAIL_ALERT_AFTER = 5  # consecutive failed polls before one 'watcher is blind' alert


def _load_state(path, addr, ttl):
    """{(codes, messages): time last sent} from the state file; entries older than ttl and other multisigs' entries are dropped. Unreadable file = empty."""
    if not path: return {}
    try:
        with open(path) as f: d = json.load(f)
        now = time.time()
        sent = d.get('sent', [])
        if d.get('multisig') != addr or not isinstance(sent, list) or len(sent) > STATE_MAX: return {}
        return {(tuple(e[0]), tuple(e[1])): e[2] for e in sent if isinstance(e, list) and len(e) == 3 and _ok_entry(e[0], e[1], e[2], now, ttl)}
    except (OSError, ValueError, TypeError): return {}


def _save_state(path, addr, last, ttl=21600):
    """Expired entries are dropped (also from memory); above STATE_MAX only the newest STATE_MAX stay (the loader rejects bigger files)."""
    if not path: return
    now = time.time()
    for k in [k for k, t in last.items() if not 0 <= now - t < ttl]: del last[k]
    for k in sorted(last, key=last.get, reverse=True)[STATE_MAX:]: del last[k]
    try:
        tmp = f'{path}.tmp'
        with open(tmp, 'w') as f: json.dump({'multisig': addr, 'sent': [[list(c), list(m), t] for (c, m), t in last.items()]}, f)
        os.replace(tmp, path)
    except OSError as e: print(f'[state failed] {type(e).__name__}', flush=True)


def _heads(rpc, members):
    out = {}
    for m in members:
        g = rpc.signatures(m, limit=1)
        if g: out[m] = g[0]['signature']
    return out


def _poll(rpc, addr, eng, info, since, seen_sigs, pending=None):
    ms = scan.load_multisig(rpc, addr)
    eng.masks.update({m['key']: m['mask'] for m in ms['members']})  # real masks first: an added member must not be judged with an assumed mask 7
    new = {'threshold': ms['threshold'], 'timeLock': ms['timeLock'], 'configAuthority': ms['configAuthority'], 'members': ms['members'], 'rentCollector': ms.get('rentCollector')}
    old = {'threshold': eng.threshold, 'timeLock': eng.time_lock, 'configAuthority': eng.config_authority, 'members': [{'key': k} for k in eng.members], 'rentCollector': eng.rent_collector}
    acts = squads.diff_state(old, new)
    if acts: eng.feed({'type': 'ms_config', 'ts': int(time.time()), 'sig': f'snapshot@{int(time.time())}', 'actions': acts})
    eng.rent_collector = new['rentCollector']
    scan.refresh_spending_limits(rpc, eng, addr, info)  # state: limits created by an executed config transaction show up here (failure -> info['gpa_error'])
    if not scan.discover_nonces(rpc, eng, list(eng.members), info): print(f"[watch] WARN getProgramAccounts failed, nonce list not refreshed: {str(info.get('gpa_error'))[:120]}", flush=True)
    gpa_seen = info.get('_gpa_seen', set())
    for nn in list(eng.nonces.values()):  # nonces the GPA no longer returns: closed, or authority moved away from every member -> read each one again
        if not nn['alive'] or nn['nonce'] in gpa_seen: continue
        if nn.get('auth_confirmed') and nn['authority'] not in eng.members: continue  # confirmed held by a non-member: it would show up in GPA again if a member got it back
        scan.refresh_nonce(rpc, eng, nn)
    heads = _heads(rpc, list(eng.members) + [addr])  # the multisig address itself too: its new signatures carry config / spending-limit changes. head BEFORE reading: signatures landing during the read are picked up next poll, none is skipped
    scan.member_history(rpc, eng, list(eng.members) + [addr], 20, since=since, seen=seen_sigs, info=info, pending=pending, config=True)
    since.update(heads)


def watch(rpc, addr, interval=10, whitelist=(), webhook=None, jsonl=None, max_polls=None, history=20, days=30, webhook_format='json', dedup_ttl=21600, state=None):
    getattr(rpc, 'check_connect', lambda: None)()
    since = _heads(rpc, [m['key'] for m in scan.load_multisig(rpc, addr)['members']] + [addr])  # heads BEFORE the scan: signatures landing during it are read by the first poll
    eng, info = scan.scan(rpc, addr, whitelist, history=history, days=days, ms_history=20)
    sent = 0
    state = state or (jsonl + '.state.json' if jsonl else None)  # dedup memory survives a restart: the same alert is not re-sent for dedup_ttl
    last = _load_state(state, addr, dedup_ttl)

    queue = []  # undelivered alerts {a, tries, next, dedup}: retried with exponential backoff (RETRY_BASE * 2^tries, at most RETRY_MAX s); only a delivered alert enters the dedup memory

    def enqueue(a, dedup=True): queue.append({'a': {**a, 'detected_at': int(time.time())}, 'tries': 0, 'next': 0, 'dedup': dedup})

    def flush():  # same alert text (same nonce/codes) is not repeated within dedup_ttl seconds; W (watcher health) alerts are never deduplicated
        nonlocal sent
        for a in eng.alerts[sent:]: enqueue(a)
        sent = len(eng.alerts)
        for q in queue[:]:
            a, now = q['a'], time.time()
            if q['next'] > now: continue
            k = (tuple(a['codes']), tuple(a['messages']))
            if q['dedup'] and k in last and 0 <= now - last[k] < dedup_ttl: queue.remove(q); continue
            if emit(a, addr, webhook, jsonl, webhook_format, first=q['tries'] == 0) is False:
                q['tries'] += 1; q['next'] = now + min(RETRY_MAX, RETRY_BASE * 2 ** q['tries']); continue
            queue.remove(q)
            if q['dedup']: last[k] = now; _save_state(state, addr, last, dedup_ttl)
        if len(queue) > QUEUE_MAX:  # every dropped alert was already printed and written to jsonl by its first attempt
            n = len(queue) - QUEUE_MAX; del queue[:n]; print(f'[watch] WARNING: delivery queue full, dropped {n} undelivered alert(s) (still in console/jsonl)', flush=True)
    flush()  # state found at start-up
    print(f'[watch] start posture={eng.level} members={len(eng.members)} gpa_ok={info.get("gpa_ok")} interval={interval}s', flush=True)
    seen_sigs, pending, n, fails, warned = set(), {}, 0, 0, {}
    while max_polls is None or n < max_polls:
        n += 1
        time.sleep(interval)
        try:
            _poll(rpc, addr, eng, info, since, seen_sigs, pending)
            if fails >= FAIL_ALERT_AFTER:
                print('[watch] recovered', flush=True)
                enqueue({'ts': int(time.time()), 'level': 'INFO', 'codes': ['W'], 'messages': [f'watcher recovered after {fails} failed polls']}, dedup=False)
            fails = 0
            for key, what in (('tx_unavailable', 'could not be read (getTransaction null)'), ('decode_failed', 'could not be decoded (Squads instruction)')):
                lst = info.get(key, []); n0 = warned.get(key, 0)
                if len(lst) > n0:
                    warned[key] = len(lst)
                    enqueue({'ts': int(time.time()), 'level': 'WARN', 'codes': ['W'], 'messages': [f'{len(lst) - n0} transaction(s) {what}: {lst[n0][:12]}…; changes in them may be missed']}, dedup=False)
        except Exception as e:  # a transient RPC error must not kill the watcher
            fails += 1; print(f'[watch] poll failed ({fails} in a row): {type(e).__name__}', flush=True)
            if fails == FAIL_ALERT_AFTER:
                enqueue({'ts': int(time.time()), 'level': 'WARN', 'codes': ['W'], 'messages': [f'watcher could not poll {fails} times in a row (last error: {type(e).__name__}); nonce changes may be missed']}, dedup=False)
        flush()
    return eng
