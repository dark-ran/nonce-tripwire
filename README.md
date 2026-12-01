# Nonce Tripwire

- **무엇**: Squads v4 멀티시그에서 멤버 키가 권한자인 durable nonce와 약해진 안전장치(시간잠금 0 등)를 정족수(k, r)로 묶어, 사전서명 탈취(Drift 2026-04-01형)를 공격 전에 경보하는 방어용 감시 도구(공격 재현 코드 없음).
- **검증**: Drift 재생에서 공격 tx보다 첫 HIGH 6일 23시간·첫 CRITICAL 1일 13시간 앞서 경보, 로컬 검증기 합성 시나리오 14개 기대=실제 일치(`eval/scenarios.md`), 웹훅 감지 지연 21.8초·24.8초, pytest 44개.
- **한계**: 사전서명은 온체인에 없어 "존재 가능 조건"만 경보하고, 비교는 멀티시그 91개(세 도구 모두 실행)·공격 사례 1건뿐이다(`eval/compare_sample.md`).

![비교 화면](dashboard/shots/compare.png)

```bash
cd NonceTripwire && python3 -m pytest -q          # Python >= 3.10, 외부 의존성 없음
python3 -m tripwire scan <멀티시그주소> [--rpc URL]
python3 -m tripwire watch <멀티시그주소> --webhook <URL> --webhook-format slack   # slack|discord|json
```

Squads v4 멀티시그의 **멤버 키가 권한자인 durable nonce 계정**과 **안전장치 약화(시간잠금 0 등)**를 묶어, 사전서명 탈취 공격(Drift 2026-04-01형)의 전조를 공격 전에 경보하는 **방어용** 감시 도구. 공격 재현 코드는 없다. 데브넷(로컬) 시연은 우리 자신의 테스트 멀티시그에서만 한다. 외부 의존성 없음(Python 표준 라이브러리, 시험은 pytest).

## 설치·실행
```bash
cd NonceTripwire                        # Python >= 3.10
python3 -m pytest -q                    # 자동 시험 44개
python3 -m tripwire backtest drift --json dashboard/backtest_drift.json --dashboard-data dashboard/backtest_drift.js   # 네트워크 불필요
python3 -m tripwire scan  <멀티시그주소> [--rpc URL] [--history 100] [--whitelist nonce1,nonce2] [--json out.json]
python3 -m tripwire watch <멀티시그주소> [--rpc URL] [--interval 10] [--webhook URL] [--webhook-format json|slack|discord] [--jsonl alerts.jsonl]
```
- RPC: `--rpc` 또는 환경변수 `TRIPWIRE_RPC`(Helius 등 키 포함 URL 가능). 기본은 공개 mainnet-beta, 호출은 초당 2회 이하로 제한, 429/5xx는 지수 백오프 재시도, `getTransaction`은 `.cache/`에 캐시.
- 텔레그램은 `TRIPWIRE_TG_TOKEN`+`TRIPWIRE_TG_CHAT`(또는 `TELEGRAM_BOT_TOKEN`+`TELEGRAM_CHAT_ID`)가 둘 다 있을 때만 전송한다. 이 컴퓨터에는 설정돼 있지 않아 **토큰 없음으로 미시연**(단위 시험은 전송 호출만 확인). 웹훅은 로컬 검증기 + 로컬 수신기로 실제 POST 수신을 기록했다(`devnet/webhook_received.jsonl`, 감지 지연 21.8초·24.8초(생성 tx 확정 → 웹훅 수신, 폴링 3초, `devnet/alert_latency.json`), `devnet/RESULT.md`의 「경보 실제 전송 시연」).
- 웹훅 형식: `json`(기본, 경보 dict), `slack`(`{"text": 한 줄}`), `discord`(`{"content": 한 줄, 2000자 제한}`). 로컬 수신기로 세 형식의 실제 POST 본문을 확인했다(`devnet/webhook_formats_received.jsonl`, 시험 `test_webhook_formats_slack_discord_json_posted_to_local_receiver`). 실제 Slack·Discord 서버로는 보내지 않았다.
- `scan` 종료 코드: OK/INFO 0, WARN 1, HIGH 2, CRITICAL 3.
- 비교 화면: `dashboard/compare.html`(같은 Drift 멀티시그에 대한 nonce-guard·Overwatch·custos-nox·Tripwire 실제 출력 발췌와 항목별 표). 데이터는 `compare.json`(= `compare.js`), `python3 dashboard/build_compare.py`가 `../검증_Tripwire/out/`의 줄을 그대로 복사해 만든다(스크린샷 `dashboard/shots/compare.png`, 폰 폭 `compare_mobile.png`). Drift 멀티시그를 현재 코드로 다시 스캔한 `tripwire_scan_v2.json`(proposals 포함)을 쓴다.
- 대시보드: `dashboard/index.html`을 브라우저로 연다(번들러·외부 라이브러리 없음). 같은 폴더의 `backtest_drift.js`를 읽고, 다른 보고서 JSON(`scan --json`)은 파일 선택으로 불러온다. 헤드리스 크롬 스크린샷으로 백테스트 화면 렌더를 확인했다. scan JSON 화면은 JSON을 `window.TRIPWIRE_DATA`로 주입해 DOM으로 확인했다: nonce 표에 S1(self_created) 표시, 「Proposals」 표(Drift 스캔 index 8·9 Approved, 취소 초안 "no window")가 나온다(`dashboard/shots/scan_proposals_s1.png`). 파일 선택 UI 자체는 자동 조작하지 않았다.

## 구성
| 모듈 | 내용 |
|---|---|
| `tripwire/rpc.py` | 속도 제한(≤2/s)·재시도·디스크 캐시, System GPA 헬퍼 |
| `tripwire/squads.py` | Squads v4 IDL(공식) 기반 borsh 디코더: 멀티시그 계정, 모든 명령 인자(`ConfigAction` 포함), config_authority 직접 명령(`multisigAddMember/RemoveMember/ChangeThreshold/SetTimeLock/SetConfigAuthority`) |
| `tripwire/nonce.py` | 80바이트 nonce 계정 디코딩(version u32, state u32, authority 32, blockhash 32, fee u64; 실제 계정 바이트로 시험), 트랜잭션 → InitializeNonce/AuthorizeNonce/AdvanceNonce/WithdrawNonce·Squads 이벤트 |
| `tripwire/rules.py` | 판정 엔진(설계 v2) |
| `tripwire/scan.py`, `watch.py` | GPA 기반 살아 있는 멤버 nonce 탐지, 멤버 이력(AuthorizeNonce/AdvanceNonce), 폴링 감시·경보 |
| `tripwire/remediation.py` | 대응 초안(사람이 읽는 설명 KO/EN + `@sqds/multisig` 호출 파라미터 JSON): 멤버 교체, 시간잠금 복구, 시간잠금 중 Approved 제안 취소(`proposalCancel`). **전송하지 않는다** |
| `tripwire/report.py`, `backtest.py` | JSON·콘솔 표, Drift 재생 |
| `eval/fp_sample.py` | 오탐 실측 → `eval/fp_result.md` |
| `devnet/` | TypeScript 재현(`run.ts`)과 결과 `RESULT.md` |

## 판정 규칙 (설계 v2)
- N1: nonce 권한자 = 멤버. 단독 WARN(아무나 남의 키를 권한자로 지정할 수 있어 스팸 가능).
- 격상: N2(멤버가 생성 tx 서명·수수료 지불) HIGH, A2(멤버 nonce 권한이 비멤버로 이전) HIGH, F1(한 펀더가 서로 다른 멤버 2명 이상의 nonce 생성) CRITICAL.
- 정족수: k = Vote 권한(mask bit 2)을 가진 멤버 중 nonce 보유자 수, r = threshold − k. r ≤ 0 CRITICAL, r = 1 HIGH.
- time_lock == 0은 이벤트가 아니라 **상태**: 멤버 nonce가 있을 때 WARN → HIGH로 올린다(이미 HIGH/CRITICAL이면 유지, 메시지에 표시). 시간잠금 감소(C1)·임계값 인하(C2)·멤버 변경(C3)·config_authority 변경(C4)은 WARN 이벤트.
- U1: 멤버 nonce의 AdvanceNonce가 Squads 제안·승인·실행과 같은 tx에 있음 → CRITICAL(사후 확인, 이미 늦음).
- 화이트리스트 nonce: N1은 INFO, k·F1 계산에서 제외, 안전장치가 약하면(time_lock 0 등) WARN. (설계 v1의 "C1·C2·C5와 겹치면 CRITICAL 유지"는 v2 규칙에 대응이 없어 위와 같이 정했다 — 설계와 다른 점.)
- S1(자기 생성 nonce, 오탐 완화): 생성 tx의 지불자 = 권한자 = 그 멤버이고, 서명자가 그 멤버와 nonce 키뿐이며, 권한 이전(AuthorizeNonce)이 없으면 N1+N2 대신 S1(WARN)로 본다. S1만 있으면 자세는 WARN 상한(time_lock 0이어도 HIGH로 올리지 않음). 단 S1 보유자만으로 r ≤ 0(threshold명 이상)이면 HIGH. F1·A2·U1·N2 중 하나가 있거나 외부가 만든 멤버 nonce가 하나라도 같이 있으면 원래 규칙(r=1 HIGH, r≤0 CRITICAL)으로 돌아간다. 생성 tx를 못 찾은 nonce는 S1이 아니다.
  - k 계산 결정: **S1 nonce도 k에 센다**(표시·최소 교체 수·대응 초안 동일). 근거: 공격자는 멤버를 속여 사전서명을 받는 것이지 멤버가 nonce를 직접 만들 필요가 없고, 멤버가 만든 nonce도 사전서명이 무기한 유효해지는 점은 똑같다(위험 자체는 같고, 악의 가능성만 낮다). 그래서 등급만 낮추고 k에서는 빼지 않는다. 대신 아래 한계에 적은 대로, 멤버 키가 탈취되면 공격자가 그 키로 직접 nonce를 만들어 자기 생성처럼 보일 수 있다.
  - `--whitelist`에 넣은 nonce는 S1·N1 어느 쪽이든 k·F1·N2·A2에서 빠진다(시험 추가: `test_whitelisted_self_created_nonce_is_not_counted_in_k`, `test_whitelist_reaches_engine_via_scan_engine_from`).
- 시간잠금 중 Approved 제안 취소(대응 초안): scan이 `getProgramAccounts(Squads, Proposal, multisig, 상태 Active/Approved)`로 제안을 목록화한다(`report.proposals`). Approved는 `proposalCancel`(threshold명) 초안을 만든다. time_lock 0이면 "실행을 막을 시간이 없음"으로 표시(`effective_window=false`). Active는 취소가 안 되므로(시험: `InvalidProposalStatus`) 목록과 설명만 있고 명령은 없다. 근거는 로컬 시험 `devnet/RESULT.md`.
- 최소 대응 수: 교체할 멤버 수 = max(0, k − threshold + 1). 대응 초안은 보유자 전원 교체를 권한다.
- 탐지 방식: InitializeNonce/AuthorizeNonce의 권한자는 instruction data에 있어 `getSignaturesForAddress(멤버)`로 안 잡힌다. 그래서 `getProgramAccounts(System, dataSize=80, memcmp offset 8 = 멤버키)`로 현재 상태를 찾고(state=Initialized만), 생성 tx는 nonce 주소 이력의 가장 오래된 서명으로 찾는다(수수료 지불자·서명자 → N2·F1). AuthorizeNonce/AdvanceNonce는 멤버가 서명하므로 멤버 이력에서 잡는다. System GPA가 막힌 RPC면 오류를 리포트 `meta.gpa_error`에 기록하고 멤버 이력만으로 동작한다(그 경우 InitializeNonce는 못 찾는다). 공개 mainnet-beta는 2026-12-01 실측으로 GPA가 허용됐다.

## Drift 백테스트 (재생, replay)
`tripwire backtest drift`는 고정된 공개 RPC 응답(`fixtures/drift/`, 원본은 `중간작업/드리프트_백테스트/raw` 복사)을 시간순으로 **재생**한 것이지 실시간 실행이 아니다. 각 시점에 GPA를 했다면 나왔을 nonce 계정은 raw에 들어 있는 두 계정(A·B)뿐이다(다른 멤버 nonce가 있었다면 모른다). 결과:

| 시각(UTC) | 등급 | 근거 |
|---|---|---|
| 03-24 01:22:06 | 경보 없음(사후 표시만) | nonce A 생성(권한자 39Jy…). 이때 감시 대상 멀티시그가 없었다 |
| 03-25 16:58:31 | **HIGH** | 멀티시그 생성(2/5, time_lock 0). k=1, r=1 |
| 03-31 02:35:49 | **CRITICAL** | nonce B(권한자 6UJb…). k=2, r=0, F1(둘 다 FMJn…이 생성) |
| 04-01 16:05:18·19 | CRITICAL(U1, 사후) | 두 AdvanceNonce + Squads 제안·승인·실행 |

- 공격 tx 대비 선행 시간: 첫 HIGH 6일 23시간 6분 47초, 첫 CRITICAL 1일 13시간 29분 29초.
- 공격 제안의 `transaction_index` = **7**(성공한 create를 센 추정값; 최종 계정의 transaction_index 9와 일치), 직전 6번 제안 생성 4/1 15:58:44 UTC(공격 394초 전).
- 4/1 20:03~20:06 `RemoveMember` config 트랜잭션 4건 실패 원인: `NotSupportedForControlled (6020)` — "Instruction not supported for controlled multisig"(`config_transaction_create.rs:49`). 이 멀티시그의 config_authority가 `A1eC8n2t…`(기본값 아님)인 controlled 멀티시그라 config **제안**은 불가능하고 config_authority 서명의 직접 명령만 가능하다. 그래서 대응 초안은 이 경우 `multisigRemoveMember`/`multisigAddMember`/`multisigSetTimeLock` 직접 명령으로 분기한다(자율형이면 config 제안).
- 설계 v1의 "3/24 01:22 첫 WARN"은 v2에서 "그 시점엔 감시 대상 멀티시그가 없음"으로 바뀌어 시험 기대값을 첫 HIGH 3/25 16:58:31, 첫 CRITICAL 3/31 02:35:49로 고정했다.

## 재현 (로컬 검증기; 데브넷은 airdrop 불가로 미실행)
```bash
cd devnet && npm install
./start_validator.sh                       # 메인넷의 Squads v4 프로그램을 clone한 로컬 검증기 (끝나면 종료)
RPC=http://127.0.0.1:8899 npx tsx run.ts setup
python3 -m tripwire watch <출력된 멀티시그> --rpc http://127.0.0.1:8899 --interval 3 --jsonl devnet/alerts.jsonl
RPC=http://127.0.0.1:8899 npx tsx run.ts rest
RPC=http://127.0.0.1:8899 npx tsx run.ts extra      # controlled 멀티시그 추가 시험(새 멀티시그를 만들므로 setup 불필요)
RPC=http://127.0.0.1:8899 npx tsx run.ts timelock controlled   # time_lock 60초, controlled 멀티시그(5명 2/5)
RPC=http://127.0.0.1:8899 npx tsx run.ts timelock plain        # 같은 구성, config_authority 없음(일반)
devnet/repeat.sh                                               # extra + timelock 두 종류를 새 멀티시그로 3회 반복(devnet/runs/), 표는 python3 devnet/summarize.py
```
결과는 `devnet/RESULT.md`(시험별 표와 트랜잭션 서명 포함). 로컬 검증기에서 확인한 값:
- 자율형 멀티시그: m1 교체 후 m1의 사전서명 `vaultTransactionCreate`는 `NotAMember (6005)`, 인덱스를 먼저 소모하면 `ConstraintSeeds (2006)`로 실패, 대조군(남은 멤버)은 성공.
- controlled 멀티시그(config_authority 있음, 추가 시험): config 제안 RemoveMember는 `NotSupportedForControlled (6020)`로 실패, config_authority의 직접 `multisigRemoveMember`/`multisigAddMember`는 성공. 제거된 멤버의 사전서명 `proposalApprove`는 기존 제안·새 제안 모두 `NotAMember (6005)`로 실패(새 제안에서 대조군 m3은 성공). tripwire scan은 이 멀티시그에서 대응 초안을 직접 명령(`multisigRemoveMember + multisigAddMember`, `multisigSetTimeLock`)으로 분기했다.
- **교체 전에 이미 Approved가 된 제안은 교체 뒤에도 `vaultTransactionExecute`가 성공했다**(time_lock 0 환경). 멤버 교체는 이미 정족수가 채워진 제안 자체를 무효로 만들지 못한다.
- 시간잠금 60초(controlled·일반 각각 3회 반복, 매회 새 멀티시그, 결과 모두 같음): (a) 사전서명 2건으로 Approved가 된 제안을 시간잠금 안에 execute하면 `TimeLockNotReleased (6021)`, 시간잠금 뒤에는 성공. (b) 시간잠금 안에 정상 멤버 2명(threshold)이 `proposalCancel`하면 제안이 Cancelled가 되고 이후 execute는 `InvalidProposalStatus (6008)`(시간잠금 안·뒤 모두). Active 제안에 `proposalCancel`은 `InvalidProposalStatus (6008)`. (c) 노출된 멤버 2명을 제거(+새 멤버 추가)만 하고 취소하지 않으면, 시간잠금 뒤 **제거된 키의 execute는 `NotAMember (6005)`, 현재 정상 멤버의 execute는 성공**: 제안은 살아 있지만 제거된 키만 가진 공격자는 실행하지 못한다. (d) `SetTimeLock`은 이미 Approved인 제안에도 적용된다(execute 때 현재 time_lock을 읽음): 올리면(60→100/130) 원래 60초가 지난 제안도 `TimeLockNotReleased`, 새 시간이 지나면 성공. 낮추면(controlled 직접 명령, 0) 창 안의 제안이 바로 실행됐다(공격자가 config_authority를 쥐면 시간잠금이 우회됨). 일반 멀티시그에서 낮추는 config 제안은 현재 시간잠금만큼 기다려야 실행되므로 창을 줄이는 데 쓸 수 없다.
- 일반 멀티시그에서 config 제안을 하나 실행하면 그 전에 만든 다른 config 제안은 `StaleProposal (6007)`이 된다(실행 순서대로 하나씩 만들어야 함).
- GPA는 finalized 상태를 읽으므로 nonce 생성 직후 몇 초는 scan에 안 보일 수 있다(첫 실행에서 k=0으로 나온 원인).

## 기존 도구와 비교
근거: `eval/compare_drift.md`(재검증 절), `../검증_Tripwire/검증결과.md`(2026-12-01 2차 검증), 화면 `dashboard/compare.html`. 표기: **(실행)** 도구를 정식으로 실행한 출력, **(하네스)** 정식 파이프라인 없이 그 도구의 함수를 직접 호출한 출력, **(소스)** 소스만 읽음(실행 근거 없음), **(확인 못 함)**. 실행 방식: nonce-guard 정식 실행, custos-nox 정식 실행(--validate, 데몬 75초)+하네스, Overwatch는 하네스만(정식 파이프라인은 pnpm·Postgres가 없어 실행 못 함). Overwatch는 이전 스냅숏이 있어야 경보하고(prev 없으면 0건), custos-nox는 지정한 nonce만 감시한다. 표본 90개에 nonce-guard·Overwatch를 같은 방식으로 돌린 비교는 아래 「정량 비교」.

| | solana-nonce-guard | Overwatch | custos-nox | Tripwire |
|---|---|---|---|---|
| 멤버 키가 권한자인 nonce 탐지 | 예 (실행: Drift 멤버 nonce 2개) | 예 (하네스: 2개, 이전 스냅숏이 있을 때만) | 아니오 (실행: 지정한 nonce만 감시, 데몬 75초 경보 0건. 멤버 키로 찾는 탐지는 하네스에서도 안 나옴) | 예 (실행: System GPA) |
| 같은 지불자 묶음 | 아니오 (실행: nonce마다 "UNKNOWN wallet" 문구, 합산 신호 없음) | 아니오 (하네스: 출력에 없음) | 아니오 (하네스: 출력에 없음) | 예 (실행: F1) |
| 정족수 판정 | 아니오 (실행: 출력에 정족수 없음. 등급은 생성자가 멤버냐로 결정 = 소스) | 예 (하네스: "2 signer(s) now have one; 2 are needed" → CRITICAL. 투표 권한(mask) 구분·r=1 단계 없음 = 소스) | 아니오 (하네스: 멀티시그 계정 경보 0건. threshold 연동은 소스에서도 못 찾음) | 예 (실행: 투표 권한 멤버 중 보유자 k, r = threshold − k) |
| 대응 경로 검증·초안 | 권고 문구만 (실행) | 초안 없음 (하네스: 출력에 없음) | 초안 없음 (하네스) | 멤버 교체 초안: 자율형은 config 제안, controlled는 직접 명령으로 분기 (실행: scan·`devnet/RESULT.md`). 교체 뒤 사전서명 거부는 로컬 검증기로 시험. 초안은 전송하지 않음 |

nonce-guard는 공개 RPC 429로 tx 조회 일부가 실패했을 수 있어 Drift 실행 출력에 없는 것만 "아니오"로 적었다(소스 근거는 괄호에 표기).

## 정량 비교 (같은 멀티시그 91개, 2026-12-02, `eval/compare_sample.md`·`.json`)
Drift 1개 + 활동 표본 40개 + 독립 표본 50개 = 91개 실제 메인넷 멀티시그에 세 도구를 모두 실행했다(실패 0). Overwatch는 하네스(이전 스냅숏이 있는 유리한 조건). nonce-guard는 공개 RPC 2곳에 각 초당 1.8요청 이하로 보냈다(`eval/rl_proxy.py`).

| 멀티시그 | Tripwire | nonce-guard | Overwatch |
|---|---|---|---|
| Drift `2LW6PSE…` | CRITICAL (경보 2, critical 1; 전체 스캔은 4, 3) | CRITICAL (5, 3) | CRITICAL (2, 2) |
| `6mEY2i82…`, `AZTvQJTW…` (같은 멤버 키의 자기 생성 nonce, 정상 운영 추정) | WARN (각 2, 0; S1) | HIGH (각 2, 0) | HIGH (각 2, 0) |
| 나머지 88개 | OK, 경보 0 | 경보 0 (등급은 임계값·시간잠금 권고 때문에 medium 77·info 11) | 경보 0 |

경보 수 합: Tripwire 6, nonce-guard 9, Overwatch 6. 세 도구 모두 Drift를 CRITICAL로 잡고 나머지 88개는 경보 0이다. 차이는 정상 운영 1건(멤버 키 1개, 멀티시그 2개)을 Tripwire만 WARN으로 낮춘 것인데, S1 규칙은 이 사례를 본 뒤 만든 것(표본 안 개선)이다. nonce-guard는 거래 이력 100건을 읽고 Tripwire 표본 스캔은 읽지 않아 조건이 같지 않다.

## 합성 시나리오 (`eval/scenarios.md`)
로컬 검증기에서 14개 시나리오(자기 생성 1개, 외부 지불자 1명 1개, 외부 지불자가 멤버 2명, 권한 비멤버 이전, 시간잠금 있음·없음, S1 보유자 2명 2/5·3/5, S1+외부 혼합)를 만들어 실제 scan 결과를 기대 등급과 대조: 14/14 일치. 첫 실행에서 A2(S08)가 빠져 `rules.py`를 고쳤다.

## 오탐 실측 (S1 규칙 전후)
`eval/fp_result.md`(`python3 eval/fp_sample.py`, `--active`), 2026-12-01 공개 mainnet-beta, 초당 2요청 이하. 멤버 이력·멀티시그 이력은 읽지 않아(history=0) A2·U1·C 이벤트는 이 표에 나타나지 않는다.
- 무작위 표본(seed 1, 전체 Multisig 161161개 중, 2명 이상): 257개 모두 OK, 멤버 nonce 보유 0개. 이 중 최근 30일 활동은 8개뿐이라 대부분 휴면·시험 계정이다. 신뢰구간은 계산하지 않았다.
- S1 규칙 반영 뒤 같은 40개 멀티시그를 다시 스캔: OK 38, **WARN 2(S1), HIGH 0**(이전 HIGH 2). 나머지 38개는 멤버 nonce가 없어 영향 없음. 이전·이후 표는 `eval/fp_result.md`. 이 규칙은 이 표본을 본 뒤 만들었으므로 표본 안(in-sample) 개선이다.
- (이전 측정) 활동 표본(최근 Squads 프로그램 tx 276건에서 찾은 멀티시그 72개 중 앞에서부터 40개 스캔, 무작위 아님·활동 편향): OK 38, HIGH 2, WARN·CRITICAL 0. 두 HIGH(`6mEY2i82…` 2/4, `AZTvQJTW…` 2/5)는 같은 멤버 `DNJGLJqV…`가 자기 수수료로 자기 nonce 2개를 한 트랜잭션에서 만든 경우다(N1·N2·r=1·time_lock 0). 소유자 확인은 못 했고 정상 운영 nonce일 가능성이 높다고 추정한다. 독립 사례는 1건이며 HIGH 규칙의 오탐 후보다.

## 재생 표본: Drift 외 사고 조사 (2026-12-02)
웹 검색 4회·원문 확인 1건으로 Drift 외에 durable nonce 사전서명·Squads 멀티시그를 악용한 솔라나 사고를 찾았으나 **1차 출처로 확인되는 다른 사례는 없었다**. 나온 것은 Drift(2026-04-01) 해설뿐이고, Step Finance(2026-01-31, 약 4천만 달러)는 경영진 기기 침해로 서명 키가 탈취된 사건으로 2차 해설(dev.to)만 있고 durable nonce 언급·온체인 주소를 1차 출처에서 확인하지 못했다. 따라서 backtest 표본은 Drift 1건 그대로이고 추가 재생은 하지 않았다(없는 사고를 만들지 않음). Drift 공식 사후 보고서 원문도 이번 검색에서 찾지 못했다(2차 보도만).

## 한계
- 사전서명은 온체인에 없다. "존재할 수 있는 조건"을 경보할 뿐 확정하지 못한다.
- 권한자도 수수료 지불자도 비멤버인 nonce, 생성 후 권한이 비멤버로 넘어간 nonce(멤버 이력 범위를 벗어난 것)는 못 잡는다. 기존 멀티시그 시간잠금 제거(3/27 마이그레이션)는 주소를 못 찾아 확인하지 못했다.
- 경보는 사람이 대응해야 막는다. 정족수 멤버가 깨어 있어야 교체·복구가 실행되고, 감시 지연은 21.8초·24.8초였다(로컬 검증기, 폴링 3초, 2건, `devnet/alert_latency.json`). 두 값은 System GPA가 finalized 상태를 읽는 대기를 포함한다.
- 멤버가 직접 AdvanceNonce로 무효화할 수 있으나 권한자가 공격자면 불가능하다.
- 대응 초안은 파라미터 초안일 뿐 시험 전송하지 않았다(새 멤버 키 등 자리표시자 포함). 같은 동작을 사람이 직접 만든 호출(`run.ts`)로는 로컬 검증기에서 실행해 성공을 확인했다.
- 멤버 교체는 교체 전에 이미 Approved가 된 제안 자체를 무효로 만들지 못했다(로컬 시험 C). 다만 노출된 멤버를 모두 제거했다면 제거된 키로는 execute가 `NotAMember`라 공격자가 실행하지 못하고, 정상 멤버가 실행할 수는 있다. 제안을 없애려면 시간잠금 안에 `proposalCancel`(threshold명)이 필요하고, time_lock 0이면 그 시간이 없다.
- 독립 표본: S1 규칙을 정한 뒤 새로 뽑은 활동 멀티시그 50개(이전 297개 주소 제외)를 같은 규칙으로 스캔 → 50개 모두 OK, 멤버 nonce 0개(`eval/fp_result.md` 「독립 표본」). 활동 편향 표본이며 공격 사례가 없어 탐지율은 말하지 못한다. 95% 상한 약 6%는 건수에서 계산한 값.
- 오탐: 멤버가 자기 키로 직접 만든 nonce는 S1(WARN 상한)로 낮췄다(활동 표본 40개 중 같은 멤버 1건, HIGH 2 → WARN 2). 표본이 작고 활동 편향이며 신뢰구간이 없다. S1은 양쪽으로 틀릴 수 있다: (1) 공격자는 멤버를 속여 사전서명을 받으면 되므로 멤버가 직접 nonce를 만들 필요가 없고, 실제로 멤버가 만든 nonce도 사전서명이 무기한 유효하다는 점은 같아서 S1을 안전하다고 보면 안 된다(그래서 k에는 센다). (2) 멤버 키가 탈취되면 공격자가 그 키로 직접 nonce를 만들어 자기 생성처럼 보일 수 있다. S1만 있으면 WARN으로 남고 time_lock 0 같은 약한 상태 승격도 안 된다는 뜻이므로, 이 경우의 탐지 민감도는 낮아졌다(대신 S1 보유자가 threshold명이면 HIGH). 실제 공격 중 S1처럼 보이는 사례는 측정하지 못했다.
- 시간잠금 중 취소 초안은 실행 창이 남아 있을 때만 의미가 있다. 로컬 시험의 scan은 승인 후 60초 넘게 지나 `seconds_left=0` 문구로 나왔고, 창이 남은 문구는 단위 시험으로만 확인했다. Active 제안은 나이와 상관없이 모두 INFO로 나열한다(오래된 Active가 많은 멀티시그는 목록이 길어진다).
- 시간잠금 시험은 5명 2/5 멀티시그, 60초 한 가지 값, 로컬 검증기(슬롯·시계가 메인넷과 다름)에서만 했다. 취소는 batch·stale 제안에는 시험하지 않았다. 반복은 같은 로컬 검증기 한 대에서 3회라 독립 환경 재현은 아니다.
- 데브넷 실행은 못 했고 로컬 검증기 결과다. 경보 지연·인덱스 소모 결과는 로컬 환경 기준이다.

## 미구현
웹소켓 구독(폴링만), Squads v3·다른 멀티시그 프로그램, 텔레그램 실전송 시험(토큰 없음), 멤버 추가 시 과거 점검의 자동 재실행(watch는 새 멤버의 GPA만 조회), AuthorizeNonce 과거 이력의 대량 소급 조회, 호스팅 서비스·사용자 인증, 대시보드의 실시간 갱신.
