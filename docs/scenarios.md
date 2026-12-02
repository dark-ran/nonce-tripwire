# 합성 시나리오

로컬 검증기(실제 Squads v4 프로그램 clone)에서 시나리오 14개(자기 생성 1개, 외부 지불자 1명 1개, 외부 지불자가 멤버 2명, 권한 비멤버 이전, 시간잠금 있음·없음, S1 보유자 2명 2/5·3/5, S1+외부 혼합)의 멀티시그를 새로 만들어 실제 `scan` 결과를 기대 등급과 대조한다. 기대 등급은 실행 전에 `devnet/scenarios.ts`에 적어 둔 값이다.

- 표와 일치 수: `eval/scenarios.md`. 회차별 결과: `eval/scenarios_run1.json`, `eval/scenarios_run2.json`(같은 검증기, 새 멀티시그로 2회. 두 회차 사이에 검증기를 다시 띄웠는지는 기록이 없다). 최신 표 `eval/scenarios.json`은 2회차.
- 합성 시나리오는 규칙 구현 확인이지 탐지율이 아니다. 기대값을 정한 사람이 규칙을 만든 사람과 같아 독립 검증은 아니다.
- 실행: `devnet/start_validator.sh` → `cd devnet && RPC=http://127.0.0.1:8899 npx tsx scenarios.ts` → `python3 eval/run_scenarios.py http://127.0.0.1:8899 [회차이름]`. 끝나면 검증기를 종료한다.
