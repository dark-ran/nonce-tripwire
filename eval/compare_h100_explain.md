# history 100에서 새로 나온 신호의 원인 (멀티시그별)

경보 원문은 `compare_h100_explain.json`(`eval/explain_h100.py`, 활성 신호가 있는 비-Drift 멀티시그 중 C5 단독 3개 + C5 외 신호 전부). history=0 실행은 멤버 이력만이 아니라 **멀티시그 설정 이력(ms_history)도 읽지 않았고**, 이번 h100은 둘 다 읽는다. 그래서 새 신호는 두 갈래다.

## 1. C5 (지출 한도 spending limit, time_lock=0이면 HIGH) — 40개 멀티시그, 이번 HIGH 40개의 대부분
Squads의 SpendingLimit 계정이 지금 살아 있으면(`L5`) 멤버가 제안 없이 한도 안에서 출금할 수 있고, time_lock이 0이면 HIGH로 올린다(`rules.py` 154~156행). nonce와 무관한 설정 신호이며 h0은 이 이력·계정을 읽지 않아 OK였다. 예: `J65C29Cc…`·`8K4cYeue…` 각 1개(SOL, 1억 lamports/일, 1멤버·1목적지), `Guq5svXe…`는 한도 9개(추가 제안 1건·제거 제안 1건 포함). 정상 운영 기능이라 "공격"이 아니라 "제안 없이 나가는 돈길"로 읽어야 하며, nonce 경보 오탐 수에 합치면 안 된다.
- time_lock이 있으면 WARN: `Eth5FJMLkd…`(time_lock 43200s, 한도 1개, WARN).

## 2. C3·C6·C7 (멤버 추가·제거, 지출 한도 제거, rent_collector 변경)
- C3 (INFO, 과거 이벤트): 최근 30일 안 멤버 추가·제거 실행 기록. `AV9q5GGJ…`·`FkkxPjiJ…`·`1AAphRm6…`·`5b3MPv3E…`·`E1jfHMvL…`·`5LataiaQ…`. 모두 이미 실행된 과거 사건이라 INFO. `EdDNLpYN…`은 이벤트가 있었으나 현재 시점 판정은 OK. `81zXyF2s…`·`Br8rpXqR…`·`7TGQ1nFY…`는 C3(INFO)+C5(HIGH). 같은 이벤트가 2번 적히는 것은 멤버 이력과 멀티시그 이력에서 중복 수집된 것(경보 수 부풀림 원인, 미수정).
- C6/C5 제안: `Guq5svXe…`는 지출 한도 추가 제안(HIGH)과 제거 제안(WARN)이 이력에 있음.
- C7 (WARN, rent_collector 변경 제안): `6Zox8VCX…`(time_lock 86400), `EgHcowtU…`(time_lock 0). 제안 단계 이벤트.

## 3. nonce 관련 새 신호 (A2·U1·decode_failed)
비-Drift 90개에서 A2·U1·decode_failed 신호는 **0건**이다. U1은 Drift 1건뿐(2건 경보: 2026-04-01 사건). nonce 관련 경보(N1·P·S1)는 history=0 때와 같은 두 멀티시그(`6mEY2i82…`, `AZTvQJTW…`, 둘 다 멤버 `DNJGLJqV…`의 nonce)다.
- 이력 때문에 읽은 사실: `FWGGpYPd…` nonce는 멤버 자신이 만들고 비용도 냈다(S1, WARN, `creation_unknown`=1은 `3iEjjF8M…`의 생성 거래를 못 찾았다는 뜻).

## 4. 프록시 실행과 공식 직접 재스캔이 달랐던 3곳의 원인 (2026-12-02 확인, `eval/explain_h100_diff.py`, 원문 `compare_h100_diff.json`)
같은 nonce 계정 4개(`6mEY2i82…`·`AZTvQJTW…`의 `3iEjjF8M…`·`FWGGpYPd…`, Drift의 `7s7s6saC…`·`EmYEryTD…`)에 getAccountInfo와 getSignaturesForAddress(limit 1000), 가장 오래된 서명의 getTransaction을 **공식(api.mainnet-beta)과 publicnode 양쪽에** 물었다.

| nonce | 계정 존재(공식/publicnode) | 서명 수 공식 | 서명 수 publicnode | 생성 거래(공식) |
|---|---|---|---|---|
| `3iEjjF8M…` | 있음/있음 | 1 | **0** | ok |
| `FWGGpYPd…` | 있음/있음 | 1 | **0** | ok |
| `7s7s6saC…` (Drift) | 있음/있음 | 2 | **0** | ok |
| `EmYEryTD…` (Drift) | 있음/있음 | 2 | **0** | ok |

- 원인은 계정 닫힘이 아니다. 네 계정 모두 지금 존재한다(두 RPC 모두 getAccountInfo 값 있음).
- 원인은 publicnode가 nonce 계정의 서명 이력을 **빈 목록(0건)** 으로 답하는 것이다(오류 없이 빈 배열이라 재시도도 안 걸린다). 프록시가 publicnode를 섞으면 어떤 호출은 publicnode로 가 생성 거래를 못 찾는다(`creation_unknown`). 그러면 (a) 6mEY…·AZTv…는 "스스로 만들고 스스로 냈다"를 입증하지 못해 S1이 아니라 N1+P가 되고, (b) Drift는 지불자(`FMJn…`)를 알 수 없어 F1(한 지불자가 멤버 2명의 nonce를 만듦)이 빠진다. 공식 RPC만 쓰면 생성 거래가 보여 S1·F1이 나온다.
- 호출이 어느 RPC로 갈지는 프록시 타이밍에 달려 같은 프록시 실행 안에서도 달라질 수 있다. 그래서 이번 h100 재실행은 UPSTREAM을 공식 하나로 고정했다. 도구 쪽 한계: 서명 이력이 비어 있어도 "생성 불명"으로만 표시되고 RPC 불일치로는 알려 주지 않는다.

## 5. 이번 재실행에서 바뀐 규칙 (이 문서 1·2절은 옛 규칙 기준의 기록)
- 이미 존재하는 지출 한도(상태 `L5`)는 INFO(보고서 목록에만). `--days` 구간 안에 새로 추가된 한도(사건)는 WARN, 그 시점 time_lock 0이면 HIGH. 위 1절의 "C5 HIGH 40개"는 옛 규칙의 값이다.
- 같은 서명의 같은 C3 사건은 한 번만 기록한다(2절의 "중복 수집, 미수정"은 수정됨).
- 새 규칙으로 공식 RPC 재실행한 결과(`compare_sample_h100.md`): 등급 CRITICAL 1·HIGH 3·WARN 4·INFO 44·OK 39. HIGH 3개(`CCxNkCFp…`·`CSykNBSe…`·`Guq5svXe…`)는 구간 안 새 지출 한도(time_lock 0), WARN 4개는 S1 2개(6mEY…·AZTv…)와 C7 2개. 1·2절의 40개 C5 HIGH는 옛 규칙의 값이다. 1·2절의 경보 원문(`compare_h100_explain.json`)은 옛 규칙 시점이라 다시 만들지 않았다.
