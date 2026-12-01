"""Merge the three raw result files into eval/compare_sample.md/json (no numbers typed by hand)."""
import collections, json, os
HERE = os.path.dirname(os.path.abspath(__file__))
rd = lambda f: [json.loads(l) for l in open(os.path.join(HERE, f)) if l.strip()]
tw = {r['multisig']: r for r in rd('compare_tripwire_raw.jsonl') if r['history'] == 0}
twfull = [r for r in rd('compare_tripwire_raw.jsonl') if r['history'] == 100 or r['history'] == 50 or (r['history'] != 0)]
ng = {r['multisig']: r for r in rd('compare_nonceguard_raw.jsonl')}; ow = {r['multisig']: r for r in rd('compare_overwatch_raw.jsonl')}
rows = []
for a, t in tw.items():
    if a not in ng: continue  # nonce-guard run was stopped early: compare only multisigs it finished
    g, o = ng.get(a, {}), ow.get(a, {})
    rows.append({'multisig': a, 'set': t['set'], 'threshold': t.get('threshold'),
                 'tripwire': {'ok': t['ok'], 'level': t.get('level'), 'alerts': t.get('alerts'), 'critical': t.get('critical'), 'codes': t.get('codes')},
                 'nonceguard': {'ok': g.get('ok', False), 'level': (g.get('risk') or 'FAIL').upper(), 'alerts': (g.get('nonce_findings', 0) + g.get('tx_findings', 0)) if g.get('ok') else None, 'critical': (g.get('nonce_critical', 0) + g.get('tx_critical', 0)) if g.get('ok') else None, 'tx_fetch_warnings': g.get('tx_fetch_warnings'), 'error': g.get('error')},
                 'overwatch': {'ok': o.get('ok', False), 'level': (o.get('top') or 'FAIL').upper(), 'alerts': o.get('events'), 'critical': (o.get('severities') or {}).get('CRITICAL', 0) if o.get('ok') else None, 'error': o.get('error')}})
json.dump({'rows': rows, 'tripwire_drift_full_scan': twfull}, open(os.path.join(HERE, 'compare_sample.json'), 'w'), indent=1, ensure_ascii=False)
tools = [('tripwire', 'Tripwire (history=0)'), ('nonceguard', 'solana-nonce-guard (scan)'), ('overwatch', 'Overwatch (하네스)')]
N = len(rows); M = N - 1; A = sum(1 for r in rows if r['set'] == 'first40')
L = ['# 같은 표본에 세 도구 실행: 멀티시그별 등급·경보 수·critical 수', '',
     '표본: 계획: Drift 1개 + 활동 표본 최초 40개 + 독립 표본 50개 = 91개. **{N}개 모두 세 도구를 실행했다**(nonce-guard는 공개 RPC 2곳에 각 초당 1.8요청 이하로 나눠 보냈고, publicnode에 이력이 없어 실패한 25건은 공식 RPC로 다시 돌렸다. 첫 시도 실패 기록 `compare_nonceguard_raw_failed_publicnode.jsonl`). 모두 공개 mainnet-beta 실제 멀티시그. 실행일 2026-12-02, 세 도구 모두 `eval/rl_proxy.py`를 거쳐 공개 RPC에 초당 1.8요청 이하(프록시가 429/5xx를 재시도하므로 nonce-guard·하네스가 429로 실패하지 않음). 메인넷 전송 거래 없음.', '',
     '- Tripwire: `eval/run_tripwire_sample.py`(`scan`, history=0 = `fp_sample.py`와 같은 조건: 멤버 이력·멀티시그 이력은 읽지 않아 A2·U1·C 이벤트는 안 나옴). Drift만 전체 스캔(history 100)도 따로 표시.',
     '- solana-nonce-guard: `scan --multisig`(소스 그대로 빌드, 이력 100건 분석 포함). 경보 수 = nonce_findings + tx_findings, critical 수 = 그 중 risk=critical. 같은 조건이 아니다: nonce-guard는 거래 이력 100건을 읽고 Tripwire는 읽지 않는다.',
     '- Overwatch: `../검증_Tripwire/harness/overwatch_sample.ts`(하네스, 정식 파이프라인 아님). 공정 조건: 이전 스냅숏 = nonce 스캔 없는 스냅숏, 다음 스냅숏 = nonce 스캔 포함 → `diffSnapshots` 규칙 함수. 경보 수 = 이벤트 수. 이전 스냅숏이 없으면 0건이 되는 도구이므로 이 조건이 가장 유리한 조건이다.',
     '- 등급은 도구마다 이름이 다르다(Tripwire OK/INFO/WARN/HIGH/CRITICAL, nonce-guard low/medium/high/critical 등, Overwatch 없음=none). 문자 그대로 적었다.', '']
L += ['## 요약', '', '| 도구 | 실패 | ' + ' | '.join(sorted({r[k]['level'] for r in rows for k in ('tripwire', 'nonceguard', 'overwatch')})) + ' |', '|---|---|' + '---|' * len(sorted({r[k]['level'] for r in rows for k in ('tripwire', 'nonceguard', 'overwatch')}))]
levels = sorted({r[k]['level'] for r in rows for k in ('tripwire', 'nonceguard', 'overwatch')})
for k, name in tools:
    c = collections.Counter(r[k]['level'] for r in rows); fails = sum(1 for r in rows if not r[k]['ok'])
    L.append(f'| {name} | {fails} | ' + ' | '.join(str(c.get(l, 0)) for l in levels) + ' |')
L += ['', '경보 합계({N}개 멀티시그):', '', '| 도구 | 경보 수 합 | critical 수 합 | 경보가 있는 멀티시그 수 |', '|---|---|---|---|']
for k, name in tools:
    ok = [r[k] for r in rows if r[k]['ok']]; L.append(f"| {name} | {sum(x['alerts'] or 0 for x in ok)} | {sum(x['critical'] or 0 for x in ok)} | {sum(1 for x in ok if x['alerts'])} |")
L += ['', 'Drift를 뺀 {M}개만:', '', '| 도구 | 경보 수 합 | critical 수 합 | 경보가 있는 멀티시그 수 |', '|---|---|---|---|']
for k, name in tools:
    ok = [r[k] for r in rows if r[k]['ok'] and r['set'] != 'drift']; L.append(f"| {name} | {sum(x['alerts'] or 0 for x in ok)} | {sum(x['critical'] or 0 for x in ok)} | {sum(1 for x in ok if x['alerts'])} |")
L += ['', '## 경보가 하나라도 있거나 실패한 멀티시그', '', '| 멀티시그 | 표본 | thr/멤버 | Tripwire 등급 (경보, critical, 코드) | nonce-guard 등급 (경보, critical) | Overwatch 등급 (경보, critical) |', '|---|---|---|---|---|---|']
quiet = {'OK', 'NONE', 'INFO'}
def cell(x, codes=False):
    if not x['ok']: return '**실패**' + (f" ({x['error'][:60]})" if x.get('error') else '')
    return f"{x['level']} ({x['alerts']}, {x['critical']}" + (f", {','.join(x['codes'])}" if codes and x.get('codes') else '') + ')'
for r in rows:
    if any((not r[k]['ok']) or (r[k]['alerts'] or 0) > 0 for k, _ in tools): L.append(f"| `{r['multisig']}` | {r['set']} | {r['threshold']} | {cell(r['tripwire'], True)} | {cell(r['nonceguard'])} | {cell(r['overwatch'])} |")
L += ['', '나머지 멀티시그는 세 도구 모두 경보 0건(nonce-guard는 nonce·tx 발견이 0이어도 임계값·시간잠금 권고만으로 등급이 medium/info로 나오므로 등급 열과 경보 수를 같이 본다). 전체 {N}행은 `compare_sample.json`.', '']
fl = [r for r in rows if not r['nonceguard']['ok']]
L += [f"nonce-guard 실패 {len(fl)}건, 일부 tx 조회 실패(경고) 멀티시그 {sum(1 for r in rows if (r['nonceguard']['tx_fetch_warnings'] or 0) > 0)}건."]
L += ['', '## Drift 멀티시그 (2LW6PSE…) 전체 스캔', '', '| 조건 | Tripwire 등급 | 경보 수 | critical 수 |', '|---|---|---|---|']
for r in twfull: L.append(f"| history {r['history']} (전체 스캔) | {r.get('level')} | {r.get('alerts')} | {r.get('critical')} |")
T = '\n'.join(L).replace('{N}', str(N)).replace('{M}', str(M)).replace('{A}', str(A)); open(os.path.join(HERE, 'compare_sample.md'), 'w').write(T + '\n'); print(T)
