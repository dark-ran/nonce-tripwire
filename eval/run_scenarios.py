"""Scan every multisig of devnet/scenarios_setup.json on the local validator with the real CLI and write eval/scenarios.md/.json (expected vs actual grade).
usage: python3 eval/run_scenarios.py [RPC=http://127.0.0.1:8899]"""
import json, os, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); rpc = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:8899'
sc = json.load(open(os.path.join(ROOT, 'devnet', 'scenarios_setup.json'))); rows = []
for s in sc:
    p = subprocess.run([sys.executable, '-m', 'tripwire', 'scan', s['multisig'], '--rpc', rpc, '--json', os.path.join(ROOT, 'tmp', 'scn.json')], cwd=ROOT, capture_output=True, text=True)
    r = json.load(open(os.path.join(ROOT, 'tmp', 'scn.json')))
    codes = sorted({c for a in r['alerts'] for c in a['codes']}); q = r['quorum']
    rows.append({**s, 'actual': r['level'], 'exit': p.returncode, 'k': q['k'], 'r': q['r'], 'codes': codes, 'ok': r['level'] == s['expect']})
json.dump(rows, open(os.path.join(ROOT, 'eval', 'scenarios.json'), 'w'), indent=1, ensure_ascii=False)
L = ['# 합성 시나리오: 규칙별 기대 등급 vs 실제 등급', '', '로컬 검증기(실제 Squads v4 프로그램 clone)에서 우리가 만든 멀티시그만 사용. 시나리오마다 새 멤버 키를 만들고, 기대 등급은 README 「판정 규칙」에서 실행 전에 정해 `devnet/scenarios.ts`에 적어 둔 값이다. 실제 등급은 `python3 -m tripwire scan --rpc 로컬`의 결과(`eval/run_scenarios.py`). 사전서명 거래는 만들거나 보내지 않았다(nonce 생성·권한 이전만).', '',
     '| ID | 시나리오 | thr/멤버 | time_lock | 적용 규칙 | 기대 | 실제 | k, r | 코드 | 일치 |', '|---|---|---|---|---|---|---|---|---|---|']
for x in rows: L.append(f"| {x['id']} | {x['desc']} | {x['threshold']}/{x['members']} | {x['time_lock']} | {x['rule']} | {x['expect']} | **{x['actual']}** | {x['k']}, {x['r']} | {','.join(x['codes'])} | {'예' if x['ok'] else '**아니오**'} |")
L += ['', f"일치 {sum(x['ok'] for x in rows)} / {len(rows)}.", '', '멀티시그 주소: `devnet/scenarios_setup.json`(로컬 검증기 전용, 검증기 종료 시 사라짐).', '',
      '## S1과 키 탈취', '멤버 키를 탈취한 공격자가 nonce를 자기 생성처럼 만들어(S1 모양) 등급을 WARN으로 낮추려 해도, 그 nonce로 제안을 통과시키려면 threshold명 몫의 키가 필요하다. 그래서 S1 보유자만으로 r ≤ 0이면 HIGH가 된다: S09(2/5에서 S1 2명), S11(3/5에서 S1 3명)이 HIGH, 정족수에 못 미치는 S10(3/5에서 S1 2명)은 WARN. 외부 생성 nonce가 하나라도 섞이면(S12·S13) S1 완화는 꺼지고 원래 규칙이 적용된다. 한계: 키 1개만 탈취된 경우 S1 모양 nonce는 WARN으로 남는다(탐지 민감도 낮음).']
L += ['', '## 시험으로 찾은 결함 (수정함)', '첫 실행에서 S08(A2)만 기대(HIGH)와 달리 OK였다. 원인: 외부 지불자가 만든 nonce는 멤버 이력에 생성 이벤트가 없어, AuthorizeNonce를 읽을 때 엔진이 현재 권한자를 몰라 A2 조건(권한자=멤버)을 못 채웠다. `tripwire/rules.py`가 그 명령의 서명 권한자(old_authority)를 권한자로 쓰도록 고쳐 같은 시나리오가 HIGH(A2)로 나온다(단위 시험 `test_a2_without_creation_event_uses_signing_authority` 추가). 위 표는 수정 뒤 재스캔 값이다(같은 멀티시그).']
open(os.path.join(ROOT, 'eval', 'scenarios.md'), 'w').write('\n'.join(L) + '\n'); print('\n'.join(L))
