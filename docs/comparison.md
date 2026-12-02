# 기존 도구와의 비교

근거: `eval/compare_drift.md`(Drift 한 개), `comparison/RESULT.md`(2026-12-01 2차 검증, 분석한 외부 저장소의 URL·커밋 해시 포함), 화면 `dashboard/compare.html`. 표기: **(실행)** 도구를 정식으로 실행한 출력, **(하네스)** 정식 파이프라인 없이 그 도구의 함수를 직접 호출한 출력, **(소스)** 소스만 읽음(실행 근거 없음), **(확인 못 함)**. nonce-guard는 정식 실행, custos-nox는 정식 실행(--validate, 데몬 75초)+하네스, Overwatch는 하네스만(정식 파이프라인은 pnpm·Postgres가 없어 실행 못 함). Overwatch는 이전 스냅숏이 있어야 경보하고(prev 없으면 0건), custos-nox는 지정한 nonce만 감시한다.

## Drift 한 개에 네 도구 실행
각 도구의 공개 저장소 코드를 같은 입력에 실행한 결과이며, 해당 도구가 목표로 한 기능의 우열 평가가 아니라 이 문제(Squads 멤버 nonce 사전서명)에 대한 공개 기능 범위 기준 비교다.

| | solana-nonce-guard | Overwatch | custos-nox | Tripwire |
|---|---|---|---|---|
| 멤버 키가 권한자인 nonce 탐지 | 예 (실행: Drift 멤버 nonce 2개) | 예 (하네스: 2개, 이전 스냅숏이 있을 때만) | 일부 (실행: 미리 지정한 nonce만 감시, 데몬 75초 경보 0건) | 예 (실행: System GPA) |
| 같은 지불자 묶음 | 아니오 (실행: nonce마다 "UNKNOWN wallet" 문구, 합산 신호 없음) | 아니오 (하네스) | 아니오 (하네스) | 예 (실행: F1) |
| 정족수 판정 | 아니오 (실행: 출력에 정족수 없음. 등급은 생성자가 멤버냐로 결정 = 소스) | 일부 (하네스: "2 signer(s) now have one; 2 are needed" → CRITICAL. 투표 권한(mask) 구분·r=1 단계 없음 = 소스) | 아니오 (하네스: 멀티시그 계정 경보 0건) | 예 (실행: 투표 권한 멤버 중 보유자 k, r = threshold − k) |
| 대응 경로 검증·초안 | 권고 문구만 (실행) | 초안 없음 (하네스) | 초안 없음 (하네스) | 멤버 교체 초안: 자율형은 config 제안, controlled는 직접 명령으로 분기 (실행: scan·`devnet/RESULT.md`). 교체 뒤 사전서명 거부는 로컬 검증기로 시험. 초안은 전송하지 않음 |

nonce-guard는 공개 RPC 429로 tx 조회 일부가 실패했을 수 있어 Drift 실행 출력에 없는 것만 "아니오"로 적었다(소스 근거는 괄호에 표기).

## 같은 멀티시그 91개에 세 도구 실행 (2026-12-02, `eval/compare_sample.md`·`.json`)
Drift 1개 + 활동 표본 40개 + 독립 표본 50개 = 91개 실제 메인넷 멀티시그에 Tripwire·solana-nonce-guard·Overwatch를 모두 실행했다(custos-nox는 감시할 주소를 미리 지정해야 해 제외). Overwatch는 하네스(이전 스냅숏이 있는 유리한 조건). nonce-guard는 공개 RPC 2곳에 각 초당 1.8요청 이하로 보냈다(`eval/rl_proxy.py`). 결과표와 열 설명은 `eval/compare_sample.md`, 화면은 `dashboard/compare.html`.

nonce-guard는 거래 이력 100건을 읽고 Tripwire 표본 스캔(history=0)은 읽지 않아 조건이 같지 않다. S1 규칙은 활동 표본 안의 정상 운영으로 추정되는 사례를 본 뒤 만든 것이라 그 사례에 대한 Tripwire의 WARN은 표본 안 개선이다. 공격 사례는 Drift 1건뿐이라 탐지율은 말하지 못한다.

## history=100으로 다시 돌린 같은 91개 (2026-12-02, `eval/compare_sample_h100.md`, 공식 RPC 기준)
Tripwire를 history=100(`--days 30`, 멀티시그 이력 50건)으로 같은 91개에 돌리고 nonce 신호(N1·N2·F1·A2·U1·S1·P)와 설정 신호(C*)를 나눠 센 결과다. 등급은 CRITICAL 1(Drift), HIGH 3, WARN 4, INFO 44, OK 39다. nonce 신호는 10건·멀티시그 3개(Drift, `6mEY2i82…`, `AZTvQJTW…`)이고 HIGH 이상은 Drift 1개다(h0: 8건·3개·1개). 설정 신호 중 WARN 이상은 6건·멀티시그 5개이며 HIGH 3개는 모두 `--days` 구간 안에 새로 추가된 지출 한도(time_lock 0)다. 이미 있는 지출 한도와 과거 멤버 변경은 INFO 92건으로 보고서에만 나온다. nonce-guard(이력 100건)는 모든 발견이 nonce 계열이며 9건·3개다. 같은 규칙을 쓰기 전(옛 규칙)에는 이미 있는 지출 한도 때문에 40개 멀티시그가 HIGH였으나 새 규칙에서 INFO가 되었다. Overwatch는 원자료에 신호군 구분이 없어 분리 표에서 뺐다.
nonce가 닫혀서 결과가 달라진 멀티시그는 없다. 공식+publicnode 프록시 실행과 공식 RPC 재스캔이 달랐던 3곳(Drift의 F1, `6mEY2i82…`·`AZTvQJTW…`의 N1·P)은 publicnode가 nonce 계정의 서명 이력을 0건으로 답해 생성 거래를 못 찾은 탓이었다(`eval/compare_h100_explain.md` 4절). 이 표는 이력 조회를 공식 RPC로만 한 값이다.
