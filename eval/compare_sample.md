# 같은 표본에 세 도구 실행: 멀티시그별 등급·경보 수·critical 수

표본: 계획: Drift 1개 + 활동 표본 최초 40개 + 독립 표본 50개 = 91개. **91개 모두 세 도구를 실행했다**(nonce-guard는 공개 RPC 2곳에 각 초당 1.8요청 이하로 나눠 보냈고, publicnode에 이력이 없어 실패한 25건은 공식 RPC로 다시 돌렸다. 첫 시도 실패 기록 `compare_nonceguard_raw_failed_publicnode.jsonl`). 모두 공개 mainnet-beta 실제 멀티시그. 실행일 2026-12-02, 세 도구 모두 `eval/rl_proxy.py`를 거쳐 공개 RPC에 초당 1.8요청 이하(프록시가 429/5xx를 재시도하므로 nonce-guard·하네스가 429로 실패하지 않음). 메인넷 전송 거래 없음.

- Tripwire: `eval/run_tripwire_sample.py`(`scan`, history=0 = `fp_sample.py`와 같은 조건: 멤버 이력·멀티시그 이력은 읽지 않아 A2·U1·C 이벤트는 안 나옴). Drift만 전체 스캔(history 100)도 따로 표시.
- solana-nonce-guard: `scan --multisig`(소스 그대로 빌드, 이력 100건 분석 포함). 경보 수 = nonce_findings + tx_findings, critical 수 = 그 중 risk=critical. 같은 조건이 아니다: nonce-guard는 거래 이력 100건을 읽고 Tripwire는 읽지 않는다.
- Overwatch: `../검증_Tripwire/harness/overwatch_sample.ts`(하네스, 정식 파이프라인 아님). 공정 조건: 이전 스냅숏 = nonce 스캔 없는 스냅숏, 다음 스냅숏 = nonce 스캔 포함 → `diffSnapshots` 규칙 함수. 경보 수 = 이벤트 수. 이전 스냅숏이 없으면 0건이 되는 도구이므로 이 조건이 가장 유리한 조건이다.
- 등급은 도구마다 이름이 다르다(Tripwire OK/INFO/WARN/HIGH/CRITICAL, nonce-guard low/medium/high/critical 등, Overwatch 없음=none). 문자 그대로 적었다.

## 요약

| 도구 | 실패 | CRITICAL | HIGH | INFO | MEDIUM | NONE | OK | WARN |
|---|---|---|---|---|---|---|---|---|
| Tripwire (history=0) | 0 | 1 | 0 | 0 | 0 | 0 | 88 | 2 |
| solana-nonce-guard (scan) | 0 | 1 | 2 | 11 | 77 | 0 | 0 | 0 |
| Overwatch (하네스) | 0 | 1 | 2 | 0 | 0 | 88 | 0 | 0 |

경보 합계(91개 멀티시그):

| 도구 | 경보 수 합 | critical 수 합 | 경보가 있는 멀티시그 수 |
|---|---|---|---|
| Tripwire (history=0) | 6 | 1 | 3 |
| solana-nonce-guard (scan) | 9 | 3 | 3 |
| Overwatch (하네스) | 6 | 2 | 3 |

Drift를 뺀 90개만:

| 도구 | 경보 수 합 | critical 수 합 | 경보가 있는 멀티시그 수 |
|---|---|---|---|
| Tripwire (history=0) | 4 | 0 | 2 |
| solana-nonce-guard (scan) | 4 | 0 | 2 |
| Overwatch (하네스) | 4 | 0 | 2 |

## 경보가 하나라도 있거나 실패한 멀티시그

| 멀티시그 | 표본 | thr/멤버 | Tripwire 등급 (경보, critical, 코드) | nonce-guard 등급 (경보, critical) | Overwatch 등급 (경보, critical) |
|---|---|---|---|---|---|
| `2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88` | drift | 2 | CRITICAL (2, 1, F1,N1,P) | CRITICAL (5, 3) | CRITICAL (2, 2) |
| `6mEY2i82Axh16G3T8WzcbXiAjpipp5WT5QqWdHs6SHiw` | first40 | 2 | WARN (2, 0, S1) | HIGH (2, 0) | HIGH (2, 0) |
| `AZTvQJTWmH9Yn88hR8CQFfeF8xYkr1xa71rHnP4DMdC6` | first40 | 2 | WARN (2, 0, S1) | HIGH (2, 0) | HIGH (2, 0) |

나머지 멀티시그는 세 도구 모두 경보 0건(nonce-guard는 nonce·tx 발견이 0이어도 임계값·시간잠금 권고만으로 등급이 medium/info로 나오므로 등급 열과 경보 수를 같이 본다). 전체 91행은 `compare_sample.json`.

nonce-guard 실패 0건, 일부 tx 조회 실패(경고) 멀티시그 1건.

## Drift 멀티시그 (2LW6PSE…) 전체 스캔

| 조건 | Tripwire 등급 | 경보 수 | critical 수 |
|---|---|---|---|
| history 100 (전체 스캔) | CRITICAL | 4 | 3 |
