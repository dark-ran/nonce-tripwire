# 오탐 실측과 다른 사고 조사

원본 표·분석: `eval/fp_result.md`(표), `eval/fp_analysis.md`(분석·S1 재측정·독립 표본). 2026-12-01 공개 mainnet-beta, 초당 2요청 이하. 이 측정은 멤버 이력·멀티시그 이력을 읽지 않아(history=0) A2·U1·C 사건은 나타나지 않는다.

- 무작위 표본(seed 1, 전체 Multisig 161161개 중, 2명 이상): 257개 모두 OK, 멤버 nonce 보유 0개. 이 중 최근 30일 활동은 8개뿐이라 대부분 휴면·시험 계정이다. 신뢰구간은 계산하지 않았다.
- 활동 표본(최근 Squads 프로그램 tx에서 찾은 멀티시그 72개 중 앞에서부터 40개, 무작위 아님·활동 편향): S1 도입 전에는 OK 38, HIGH 2였다. 두 HIGH(`6mEY2i82…` 2/4, `AZTvQJTW…` 2/5)는 같은 멤버 키 1개가 자기 수수료로 자기 nonce 2개를 한 트랜잭션에서 만든 경우다(N1·N2·r=1·time_lock 0). 소유자는 직접 확인하지 못했다. 정상 운영이라는 것은 **추정**이다(근거: nonce 시드 이름·자기 지불, 소유자 미확인; 두 nonce 모두 생성 뒤 AdvanceNonce 사용 이력 없음. `eval/compare_drift.md` 마지막 절).
- S1 규칙 반영 뒤 같은 40개: OK 38, WARN 2(S1), HIGH 0. S1은 이 표본을 본 뒤 만든 규칙이라 표본 안(in-sample) 개선이다.
- 독립 표본(S1 규칙을 정한 뒤 새로 뽑은 활동 멀티시그 50개, 이전 주소 제외): 50개 모두 OK, 멤버 nonce 0개. 활동 편향 표본이며 공격 사례가 없어 탐지율은 말하지 못한다. 0건/50개의 95% 상한 약 6%는 건수에서 계산한 값이다.
- 같은 표본의 세 도구 비교는 `docs/comparison.md`.

## Drift 외 사고 조사
Drift 외에 durable nonce 사전서명으로 Squads 멀티시그를 공격한 사례는 이번에 1차 출처로 확인하지 못했다(어떤 검색을 몇 번 했는지는 기록하지 않았으므로 "없다"는 뜻이 아니다). 그래서 백테스트 표본은 Drift 1건이다. Drift 공식 사후 보고서 전문은 읽지 못했고, 공식 스레드와 2차 해설(BlockSec·Range·QuillAudits)만 근거로 썼다(`fixtures/drift/timeline_reference.md`).
