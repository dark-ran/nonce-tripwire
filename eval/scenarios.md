# 합성 시나리오: 규칙별 기대 등급 vs 실제 등급

로컬 검증기(실제 Squads v4 프로그램 clone)에서 우리가 만든 멀티시그만 사용. 시나리오마다 새 멤버 키를 만들고, 기대 등급은 README 「판정 규칙」에서 실행 전에 정해 `devnet/scenarios.ts`에 적어 둔 값이다. 실제 등급은 `python3 -m tripwire scan --rpc 로컬`의 결과(`eval/run_scenarios.py`). 사전서명 거래는 만들거나 보내지 않았다(nonce 생성·권한 이전만).

| ID | 시나리오 | thr/멤버 | time_lock | 적용 규칙 | 기대 | 실제 | k, r | 코드 | 일치 |
|---|---|---|---|---|---|---|---|---|---|
| S00 | nonce 없음 (대조군) | 2/3 | 60 | - | OK | **OK** | 0, 2 |  | 예 |
| S01 | 자기 생성 nonce 1개 (멤버가 지불·서명), time_lock 0 | 2/3 | 0 | S1 (WARN 상한, time_lock 0으로 승격 안 함) | WARN | **WARN** | 1, 1 | S1 | 예 |
| S02 | 외부 지불자가 멤버 1명의 nonce 1개, time_lock 0 (r=1) | 2/3 | 0 | N1 + 정족수 r=1 | HIGH | **HIGH** | 1, 1 | N1,P | 예 |
| S03 | 외부 지불자 1명 1개, 3/5 (r=2), time_lock 60 = 시간잠금 있음 | 3/5 | 60 | N1 단독 WARN | WARN | **WARN** | 1, 2 | N1 | 예 |
| S04 | 외부 지불자 1명 1개, 3/5 (r=2), time_lock 0 = 시간잠금 없음 | 3/5 | 0 | N1 WARN + time_lock 0 상태 승격 | HIGH | **HIGH** | 1, 2 | N1,P | 예 |
| S05 | 외부 지불자가 멤버 2명의 nonce, 3/5 (r=1), time_lock 60 | 3/5 | 60 | F1 (한 펀더가 서로 다른 멤버 2명) | CRITICAL | **CRITICAL** | 2, 1 | F1,N1,P | 예 |
| S06 | 외부 지불자가 멤버 2명의 nonce, 2/3 (r=0), time_lock 60 | 2/3 | 60 | F1 + r≤0 | CRITICAL | **CRITICAL** | 2, 0 | F1,N1,P | 예 |
| S07 | 멤버 m0가 지불해 다른 멤버 m1 권한 nonce 생성, 3/5, time_lock 60 | 3/5 | 60 | N2 (멤버가 생성 tx 지불·서명) | HIGH | **HIGH** | 1, 2 | N1,N2 | 예 |
| S08 | 외부 생성 nonce의 권한을 멤버가 비멤버로 이전(AuthorizeNonce), 3/5, time_lock 60 | 3/5 | 60 | A2 (멤버 nonce 권한이 비멤버로 이전) | HIGH | **OK** | 0, 3 |  | **아니오** |
| S09 | S1 보유자 2명, 2/5 (r=0), time_lock 0: 멤버 키 2개 탈취 후 자기 생성처럼 보이게 한 경우 | 2/5 | 0 | S1 보유자만으로 r≤0 → HIGH | HIGH | **CRITICAL** | 2, 0 | N1,P | **아니오** |
| S10 | S1 보유자 2명, 3/5 (r=1), time_lock 0: 정족수 미달이라 실행 불가 | 3/5 | 0 | S1만 있으면 WARN 상한 (r=1이어도 HIGH 아님) | WARN | **HIGH** | 2, 1 | N1,P | **아니오** |
| S11 | S1 보유자 3명, 3/5 (r=0), time_lock 60 | 3/5 | 60 | S1 보유자만으로 r≤0 → HIGH | HIGH | **CRITICAL** | 3, 0 | N1,P | **아니오** |
| S12 | S1 1명 + 외부 생성 1명, 3/5 (k=2, r=1), time_lock 60 | 3/5 | 60 | 외부 nonce가 섞이면 원래 규칙(r=1 HIGH) | HIGH | **HIGH** | 2, 1 | N1,P | 예 |
| S13 | S1 1명 + 외부 생성 1명, 2/3 (k=2, r=0), time_lock 60 | 2/3 | 60 | 외부 nonce가 섞이면 원래 규칙(r≤0 CRITICAL) | CRITICAL | **CRITICAL** | 2, 0 | N1,P | 예 |

일치 10 / 14.

멀티시그 주소: `devnet/scenarios_setup.json`(로컬 검증기 전용, 검증기 종료 시 사라짐).

## S1과 키 탈취
멤버 키를 탈취한 공격자가 nonce를 자기 생성처럼 만들어(S1 모양) 등급을 WARN으로 낮추려 해도, 그 nonce로 제안을 통과시키려면 threshold명 몫의 키가 필요하다. 그래서 S1 보유자만으로 r ≤ 0이면 HIGH가 된다: S09(2/5에서 S1 2명), S11(3/5에서 S1 3명)이 HIGH, 정족수에 못 미치는 S10(3/5에서 S1 2명)은 WARN. 외부 생성 nonce가 하나라도 섞이면(S12·S13) S1 완화는 꺼지고 원래 규칙이 적용된다. 한계: 키 1개만 탈취된 경우 S1 모양 nonce는 WARN으로 남는다(탐지 민감도 낮음).

## 시험으로 찾은 결함 (수정함)
첫 실행에서 S08(A2)만 기대(HIGH)와 달리 OK였다. 원인: 외부 지불자가 만든 nonce는 멤버 이력에 생성 이벤트가 없어, AuthorizeNonce를 읽을 때 엔진이 현재 권한자를 몰라 A2 조건(권한자=멤버)을 못 채웠다. `tripwire/rules.py`가 그 명령의 서명 권한자(old_authority)를 권한자로 쓰도록 고쳐 같은 시나리오가 HIGH(A2)로 나온다(단위 시험 `test_a2_without_creation_event_uses_signing_authority` 추가). 위 표는 수정 뒤 재스캔 값이다(같은 멀티시그).
