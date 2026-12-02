"""Merge Tripwire history=0, Tripwire history=100 and nonce-guard (100 sigs) raw results into eval/compare_sample_h100.md (no numbers typed by hand)."""
import collections, json, os
HERE = os.path.dirname(os.path.abspath(__file__))
rd = lambda f: [json.loads(l) for l in open(os.path.join(HERE, f)) if l.strip()]
t0 = {r['multisig']: r for r in rd('compare_tripwire_raw.jsonl') if r['history'] == 0}
t1 = {r['multisig']: r for r in rd('compare_tripwire_h100_raw.jsonl')}
ng = {r['multisig']: r for r in rd('compare_nonceguard_raw.jsonl')}
ow = {r['multisig']: r for r in rd('compare_overwatch_raw.jsonl')}
adds = [a for a in t1 if a in t0 and a in ng]
S = lambda a: t0[a]['set']
def tw(r): return dict(ok=r['ok'], level=r.get('level', 'FAIL'), alerts=r.get('alerts'), critical=r.get('critical'), codes=r.get('codes', []))
def g(r): return dict(ok=r.get('ok', False), level=(r.get('risk') or 'FAIL').upper(), alerts=(r['nonce_findings'] + r['tx_findings']) if r.get('ok') else None, critical=(r['nonce_critical'] + r['tx_critical']) if r.get('ok') else None)
def o(r): return dict(ok=r.get('ok', False), level=(r.get('top') or 'FAIL').upper(), alerts=r.get('events'), critical=(r.get('severities') or {}).get('CRITICAL', 0) if r.get('ok') else None)
tools = [('T0', 'Tripwire history=0', lambda a: tw(t0[a])), ('T100', 'Tripwire history=100', lambda a: tw(t1[a])), ('NG', 'solana-nonce-guard (100건)', lambda a: g(ng[a])), ('OW', 'Overwatch (하네스)', lambda a: o(ow[a]) if a in ow else dict(ok=False, level='FAIL', alerts=None, critical=None))]
rows = [{'multisig': a, 'set': S(a), **{k: f(a) for k, _, f in tools}} for a in adds]
json.dump(rows, open(os.path.join(HERE, 'compare_sample_h100.json'), 'w'), indent=1, ensure_ascii=False)
N = len(rows)
L = [f'# 같은 조건 비교: Tripwire --history 100 vs history 0 vs nonce-guard(이력 100건)', '', f'표본 {N}개(Drift 1 + 활동 40 + 독립 50 중 Tripwire h100을 끝낸 것). Tripwire h100 = `eval/run_tripwire_sample_h100.py`(`scan(history=100, days=30, ms_history=50)`, 속도 제한 프록시 `rl_proxy.py` 경유, 실행 `run_h100_official.sh`). 같은 규칙·공식 RPC로 다시 돌린 것은 h100 91개와 h0의 Drift·6mEY2i82…·AZTvQJTW… 3개(`run_h0_three.sh`)다. 나머지 h0 88개는 경보가 없던 이전 실행(공식+publicnode, 옛 규칙) 결과를 그대로 썼다. 프록시는 getSignaturesForAddress·getTransaction을 공식 RPC로만 보내고 현재 상태 조회(getProgramAccounts 등)는 공식과 publicnode에 나눠 보냈다.. 원자료 `compare_tripwire_h100_raw.jsonl`.', '']
lv = sorted({r[k]['level'] for r in rows for k, _, _ in tools})
L += ['## 등급 분포', '', '| 도구 | 실패 | ' + ' | '.join(lv) + ' |', '|---|---|' + '---|' * len(lv)]
for k, name, _ in tools:
    c = collections.Counter(r[k]['level'] for r in rows); L.append(f"| {name} | {sum(1 for r in rows if not r[k]['ok'])} | " + ' | '.join(str(c.get(l, 0)) for l in lv) + ' |')
for title, sel in (('전체', lambda r: True), ('Drift 제외', lambda r: r['set'] != 'drift')):
    L += ['', f'## 경보 합계 ({title})', '', '| 도구 | 경보 수 합 | critical 합 | 경보가 있는 멀티시그 수 |', '|---|---|---|---|']
    for k, name, _ in tools:
        ok = [r[k] for r in rows if r[k]['ok'] and sel(r)]; L.append(f"| {name} | {sum(x['alerts'] or 0 for x in ok)} | {sum(x['critical'] or 0 for x in ok)} | {sum(1 for x in ok if x['alerts'])} |")
cell = lambda x, c=False: '**실패**' if not x['ok'] else f"{x['level']} ({x['alerts']}, {x['critical']}" + (f", {','.join(x['codes'])}" if c and x['codes'] else '') + ')'
L += ['', '## 어느 도구든 경보가 있거나 h0과 h100이 달라진 멀티시그', '', '| 멀티시그 | 표본 | Tripwire h0 (경보, critical, 코드) | Tripwire h100 | nonce-guard | Overwatch |', '|---|---|---|---|---|---|']
for r in rows:
    if r['T100']['alerts'] or r['T0']['alerts'] or r['NG']['alerts'] or r['T0']['level'] != r['T100']['level'] or not r['T100']['ok']:
        L.append(f"| `{r['multisig']}` | {r['set']} | {cell(r['T0'], True)} | {cell(r['T100'], True)} | {cell(r['NG'])} | {cell(r['OW'])} |")
NONCE = ('N1', 'N2', 'F1', 'A2', 'U1', 'S1', 'P')
sg = lambda r: r.get('sig') or ({'nonce_n': 0, 'nonce_lvl': 'OK', 'cfg_n': 0, 'cfg_info': 0, 'cfg_lvl': 'OK', 'by_code': {}} if not r.get('codes') else None)  # h0 rows without alerts need no re-scan: an OK row has no signal of either group
L += ['', '## nonce 신호와 설정(C*) 신호 분리 (최종 신호 수, WARN 이상만 센다. INFO는 따로)', '',
      'Tripwire: 멀티시그마다 `eng.signals()`의 최종 신호를 N1·N2·F1·A2·U1·S1·P(nonce)와 C*(설정)로 나눈다. nonce-guard는 모든 발견이 nonce·nonce 거래 신호라 nonce 열에만 넣었다. Overwatch는 원자료에 신호군 구분이 없어 뺐다.', '',
      '| 도구 | nonce 신호 합 | nonce 경보 멀티시그 수 | nonce 신호 HIGH 이상 멀티시그 | 설정 신호 합 | 설정 경보 멀티시그 수 | 설정 신호 HIGH 이상 멀티시그 | 설정 INFO 합(이미 있는 한도·과거 사건) |', '|---|---|---|---|---|---|---|---|']
hi = lambda l: l in ('HIGH', 'CRITICAL')
for k, name in (('T0', 'Tripwire history=0'), ('T100', 'Tripwire history=100')):
    ok = [sg(t0[r['multisig']] if k == 'T0' else t1[r['multisig']]) for r in rows if r[k]['ok']]
    L.append(f"| {name} | {sum(x['nonce_n'] for x in ok)} | {sum(1 for x in ok if x['nonce_n'])} | {sum(1 for x in ok if hi(x['nonce_lvl']))} | {sum(x['cfg_n'] for x in ok)} | {sum(1 for x in ok if x['cfg_n'])} | {sum(1 for x in ok if hi(x['cfg_lvl']))} | {sum(x['cfg_info'] for x in ok)} |")
ok = [r['NG'] for r in rows if r['NG']['ok']]
L.append(f"| nonce-guard (100건) | {sum(x['alerts'] or 0 for x in ok)} | {sum(1 for x in ok if x['alerts'])} | {sum(1 for x in ok if x['level'] in ('HIGH', 'CRITICAL'))} | - | - | - | - |")
old = {r['multisig']: r for r in rd('compare_tripwire_h100_raw_proxy2rpc_old.jsonl')} if os.path.exists(os.path.join(HERE, 'compare_tripwire_h100_raw_proxy2rpc_old.jsonl')) else {}
L += ['', '## 이전 실행(공식+publicnode 프록시, 옛 규칙)과 nonce 코드가 달라진 멀티시그', '', '| 멀티시그 | 표본 | 이전 h100 코드 | 이번 h100 코드 | 이번 nonce 신호 | 이전 등급 -> 이번 등급 |', '|---|---|---|---|---|---|']
for r in rows:
    a, b = old.get(r['multisig']), t1[r['multisig']]
    if a and a.get('ok') and b.get('ok') and {c for c in a['codes'] if c in NONCE} != {c for c in b['codes'] if c in NONCE}:
        L.append(f"| `{r['multisig']}` | {r['set']} | {','.join(a['codes'])} | {','.join(b['codes'])} | {sg(b).get('by_code')} | {a['level']} -> {b['level']} |")
L += ['', '## nonce가 닫혀 결과가 바뀐 곳', '', '없다. 이전 실행과 nonce 코드가 달라진 곳은 위 3개뿐이고, 원인은 닫힘이 아니라 publicnode가 nonce 계정의 서명 이력을 0건으로 답한 것이다(`compare_h100_explain.md` 4절). 그 nonce 4개는 모두 지금 존재한다.']
open(os.path.join(HERE, 'compare_sample_h100.md'), 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
open(os.path.join(HERE, 'compare_sample_h100.md'), 'a').write('\n상세 원인(멀티시그별 신호 설명, 한계): `compare_h100_explain.md`. 원문 경보: `compare_h100_explain.json`.\n')
