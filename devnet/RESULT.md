# 재현 결과 (실제로 돌린 값만)

날짜는 UTC 기준이다(한국 시각은 +9시간). 2026-12-01 UTC에 시작한 시험의 일부는 한국 시각으로 12-02다.

## 환경: 데브넷이 아니라 로컬 검증기
- 데브넷 airdrop 실패: `solana airdrop`은 "rate limit" 오류, `requestAirdrop` RPC는 `410 The RPC faucet is closed on this cluster`. 공식 웹 faucet(faucet.solana.com)은 GitHub 로그인이 필요해 시도하지 않았다. 따라서 **데브넷에서는 실행하지 못했다.**
- 대신 `solana-test-validator`(로컬)에 **메인넷의 실제 Squads v4 프로그램 바이너리와 ProgramConfig를 clone**(`start_validator.sh`)해 실행했다. 프로그램 로직은 실제 Squads v4(SQDS4ep…)다. 네트워크 환경(슬롯 시간, 수수료 시장)은 다르다. 같은 스크립트는 `RPC=<데브넷 URL>` + 자금이 있는 `keys/payer.json`이면 데브넷에서도 돈다(미실행).
- 우리 자신의 테스트 멀티시그만 사용(키는 `keys/`에 로컬 생성하며 저장소에는 없다, 2/3, 시간잠금 5초로 시작, 자율형). 사전서명 트랜잭션은 1 lamport짜리 무해한 vault 제안(create+propose+approve)이다.
- 감시기: `tripwire watch <멀티시그> --rpc http://127.0.0.1:8899 --interval 3` (감지 지연의 확정 측정은 맨 아래 「경보 실제 전송 시연」의 21.8초·24.8초 한 쌍이다).

## 시험별 반복 횟수
| 시험 | 반복 | 어디에 |
|---|---|---|
| 경보 순서 단계 1·3(감지 지연 21.8초·24.8초) | 각 1회(1회 시연, 경보 2건. 같은 검증기, 새 멀티시그) | 아래 「경보 실제 전송 시연」, `alert_latency.json` |
| 경보 순서 단계 2·4(5초·7초) | 각 1회, 재측정 안 함 | 아래 「경보 순서」 표 |
| 사전서명 실험 X·Y·Z | 각 1회 | 아래 「사전서명 실험」 표 |
| 추가 시험 A1~C(controlled) | 상단 표 1회 + 새 멀티시그로 3회 반복(결과 모두 같음) | 「추가 시험」 표, `devnet/runs/extra_*_run1~3` |
| 시간잠금 시험(controlled·일반) | 각 3회, 매회 새 멀티시그 | 「시간잠금 시험과 반복」 |
| 웹훅 형식 slack·discord·json | 각 1회 | `devnet/webhook_formats_received.jsonl` |
| 텔레그램 실전송 | 2회(첫 형식 경보 2건, 새 형식 재전송 경보 2건) | 「텔레그램 실전송 시연」 |
| 합성 시나리오 14개 | 2회(`eval/scenarios_run1.json`, `eval/scenarios_run2.json`) | `eval/scenarios.md` |

## 경보 순서 (devnet/alerts.jsonl, devnet/watch_excerpt.txt)
| 단계 | 우리가 한 일 | tripwire 경보 | 감지 지연 |
|---|---|---|---|
| 1 | 외부 payer가 멤버 m1이 권한자인 nonce 2개 생성 | HIGH (N1; k=1, threshold 2 → r=1) | (이 표의 첫 실행 값은 폐기. 같은 단계를 같은 검증기의 새 멀티시그에서 다시 측정한 21.8초가 확정값, `alert_latency.json`) |
| 2 | config 제안으로 time_lock 5→0 | WARN (C1 time_lock 감소) | 5초(첫 실행 1회 기록, 재측정 안 함) |
| 3 | 같은 payer가 멤버 m2 nonce 생성 | CRITICAL (F1 동일 펀더 + N1; k=2, r=0) | (첫 실행 값은 폐기. 확정값 24.8초, 같은 파일) |
| 4 | m1 제거 + newm 추가 config 실행 | HIGH (C3 멤버 변경; k=1, r=1) | 7초(첫 실행 1회 기록, 재측정 안 함) |

설계 v2에서는 2/3 멀티시그에 멤버 nonce 1개만 있어도 r=1이라 HIGH다(WARN 단독 단계는 threshold가 더 큰 멀티시그에서만 나온다).
단계 4 이후 CRITICAL 두 건(F1, U1)은 우리 대조군(아래 Z)이 만든 m3 nonce(같은 payer가 생성)와 그 nonce의 사용(AdvanceNonce+Squads 제안)을 감시기가 그대로 잡은 것이다. 교체 자체의 효과가 아니다.

## 사전서명 실험 (devnet/run_log.jsonl)
| 시험 | 내용 | 결과 |
|---|---|---|
| X (인덱스 소모) | m1이 index 3(=ti+1)용 vaultTransactionCreate 사전서명 → 그 사이 다른 멤버가 config 제안으로 index 2를 소모 → 제출. **m1은 아직 멤버** | **실패** `ConstraintSeeds (2006)`: transaction 계정 PDA 시드 불일치. |
| Y (멤버 교체) | m1이 교체 후 index용 사전서명 → m1 제거·newm 추가(config 실행) → 제출 | **실패** `NotAMember (6005)` (`vault_transaction_create.rs:59`) |
| Z (대조군) | 같은 형태, 남은 멤버 m3가 서명(자기 nonce) → 제출 | **성공** (트랜잭션 형태가 유효함을 확인) |

- 결론(이 환경에서 확인한 범위): 멤버를 교체하면 그 멤버의 사전서명 `vaultTransactionCreate` 트랜잭션은 제출해도 실패한다. 또한 **아무 제안이나 먼저 만들어 transaction_index를 소모해도** 같은 인덱스를 박아 둔 사전서명은 실패한다(시드 불일치). 후자는 방어 수단으로 쓸 수 있으나, 공격자가 인덱스를 다시 맞춰 새로 서명받으면 소용없고 멤버 교체와 달리 서명 키 자체를 무력화하지 못한다.
- 제거 후 `staleTransactionIndex`=3(config 실행 시 갱신). Y의 실패 원인은 stale이 아니라 멤버 자격이다(Y의 index 4 > stale 3).
- 시험하지 않은 것: 데브넷·메인넷. (기존 제안의 `proposalApprove`와 controlled 멀티시그는 아래 추가 시험, 시간잠금>0과 Approved 제안 취소·반복은 맨 아래 「시간잠금 시험」에서 확인했다.)
- 한계: nonce 계정은 교체 후에도 살아 있다(권한자 m1이 직접 AdvanceNonce 해야 무효화).

## 추가 시험: controlled 멀티시그 (devnet/run.ts extra, 로컬 검증기, 2026-12-01)

- 멀티시그 `EFQCezWpMfNZpGAYKK4HYzgqTQoJQV3qhESGWS219tdU`, 2/3, time_lock 0, config_authority = 별도 키(payer), 멤버 m1·m2·m3(우리 테스트 키). m1·m3은 각각 nonce 2개의 권한자(생성·수수료 payer는 외부 키).
- 첫 실행에서는 A3 scan이 k=0·OK로 나왔다. 원인: 계정 조회(System GPA)가 finalized 상태를 읽는데 nonce 생성 직후라 아직 finalized가 아니었다. `run.ts`에 25초 대기를 넣어 다시 돌린 결과가 아래이고, 첫 실행 로그도 `run_log.jsonl`에 남아 있다(멀티시그 주소가 다르다). 실제 네트워크에서는 생성 후 약 13초 이상 지나야 보일 것이다(추정, 메인넷에서는 재지 않음).

| 시험 | 기대 | 실제 결과·오류 코드 | 트랜잭션 서명 |
|---|---|---|---|
| A1: controlled 멀티시그에서 config 제안 RemoveMember(m1) 생성 | 실패 `NotSupportedForControlled (6020)` | 실패 `NotSupportedForControlled (6020)` | `5PHfVe17JE4uE6ccrTnps92SGLqVc4Vy2qLtiK6wB7kdyspRsTLHRjXuPqb1pbGwp9ge9QTrdGNP8TKUpaYEoAMQ` |
| A2-1: config_authority가 `multisigRemoveMember(m1)` 직접 명령 | 성공 | 성공 | `iC6txjscLzWNZe3GBVDRKcQsvWWjMrHXA1XTJukWfaafjfiDnmeZxeGDs6ZPa7ubrBydczYBVkGDbuvf1EAaRkJ` |
| A2-2: config_authority가 `multisigAddMember(newm)` 직접 명령 | 성공 | 성공 | `48Jw4E6Dw6578WFYPVZJxuWE4dUBbGAofZJqP37PHTamrL37Lv47cGGGNd3YdvHwqBQGGksKBjgKVizdRBmxtzjK` |
| B1: 제거된 m1의 사전서명 `proposalApprove`, 교체 전에 있던 제안(index 2) | 실패 `NotAMember (6005)` | 실패 `NotAMember (6005)` | `657RnvgvWSa1VCWvLrFtCmk43F2AppGQXA9z7z1f4rfbFr6MgCAvGqbZ3Mb735Bu563RG7TuCngLccbbYco5aKcc` |
| B1 대조: 남은 멤버 m3의 사전서명 approve, 같은 제안(index 2) | 성공(대조군으로 설계. 제안 상태는 고려하지 않았음) | 실패 `StaleProposal (6007)` | `3XPqDv8Ngkvgst8WDM6XgMJNvS9vXJrZAPFo42uu2KzNwpGrJ1Raymhk6sCA1ABy3ia6JzsrtBmq1LED51wYPdbh` |
| B2: 제거된 m1의 사전서명 `proposalApprove`, 교체 후 새 제안(index 3) | 실패 `NotAMember (6005)` | 실패 `NotAMember (6005)` | `29Dom5TVXBMYWdjdd46eCoB71SM2Gfdq3MJZteh93RFMHXRHjmqtX7hZyQTsWrVBV69E9fAk3FqMG3VLe3mDQxws` |
| B2 대조: m3의 사전서명 approve, 같은 새 제안(index 3) | 성공 | 성공 | `5ZBm4BgmCVTWck7wW9FA4GR8yLP2PoEc32C8CTDowu2HnT9yMmBnfNeg17rpUmwFkotPSfWNuVcHViqNAToKTmgE` |
| C: 교체 전에 Approved(m2+m1)된 제안 1을 교체 후 `vaultTransactionExecute` | 미정(실행되는지 시험으로 확인) | 성공 | `5xvCrHLDVep4fX71nMU3TwCpPvqJkRymoTNGge3H4889VHqonfLV7MAyJ8AkVCJaUQoZC8d1jeN7MYvBBXEcHoKs` |
| A3: tripwire scan이 controlled 멀티시그에서 초안을 직접 명령으로 분기하는가 | `multisigRemoveMember + multisigAddMember`, `multisigSetTimeLock` | scan 종료 코드 3, CRITICAL, k=2·r=0. 초안 `replace_member` 2건(m1, m3) 모두 `multisigRemoveMember + multisigAddMember`, `restore_time_lock`은 `multisigSetTimeLock`. 분기 맞음, 코드 수정 불필요 | (전송 없음, `devnet/runs/extra_scan_run1~3.json`) |

해석(이 환경에서 확인한 범위):
- 제거된 멤버의 사전서명 `proposalApprove`는 기존 제안(B1)·새 제안(B2) 모두 `NotAMember`로 거부된다(`proposal_vote.rs:54`). 앞서의 `vaultTransactionCreate` 결과(Y)와 같은 membership 검사다.
- B1 대조군은 제안이 stale여서(직접 명령 교체 뒤 staleTransactionIndex=2로 로그에 기록됨) `StaleProposal (6007)`로 실패했다. 즉 기존 활성 제안은 교체 뒤 누구의 서명으로도 더 승인할 수 없다. B2 대조군(새 제안)은 성공해 서명 형태 자체는 유효함을 보인다.
- **C 결과: 교체 전에 Approved가 된 제안은 멤버 교체 뒤에도 실행됐다.** 이 시험 기준으로 멤버 교체·stale 처리는 이미 Approved 상태인 제안을 무효화하지 못한다. 교체의 방어 효과는 교체 이후에 들어오는 승인에만 있고, 교체 전에 이미 정족수가 채워진 제안에는 없었다. 이 시험은 time_lock 0 환경이라 시간잠금 안의 취소는 해 볼 수 없었고, 그 대응은 아래 「시간잠금 시험과 반복」에서 따로 시험했다.
- 경고: 위 표는 로컬 검증기(실제 Squads v4 바이너리)에서 한 번씩 돌린 값이다(같은 시험을 새 멀티시그로 3회 반복한 결과는 아래 표, 시간잠금>0은 그 아래).


## 시간잠금 시험과 반복 (로컬 검증기, 2026-12-01, 새 멀티시그로 3회씩)

구성: 멤버 5명(m1·m2·m3·e4·e5), threshold 2, **time_lock 60초**. 공격자는 m1(`vaultTransactionCreate+proposalCreate+proposalApprove` 사전서명)과 m3(`proposalApprove` 사전서명)의 durable nonce 사전서명 2건을 제출해 1 lamport짜리 제안을 Approved로 만든다(우리 키, 우리 멀티시그만). 정상 멤버는 m2·e4(·e5). `controlled`는 config_authority=payer(직접 명령), `plain`은 config_authority 없음(config 제안, 각 제안은 현재 time_lock만큼 기다린 뒤 실행). 소스: `run.ts timelock`, 매회 요약 JSON·scan JSON은 `devnet/runs/`, 표는 `devnet/runs/summary_tables.md`, 표 생성은 `summarize.py`. 표의 `t+N s`는 그 제안의 마지막 상태 변경(승인·취소) 뒤 체인 시계 기준 경과 초.

- (a) P1: 사전서명 2건으로 Approved, 창 안에서 execute → 실패. (b) P2: 창 안에서 m2·e4가 `proposalCancel` → Cancelled. (c) P3: 노출 멤버 m1·m3 제거 + newm 추가(controlled는 직접 명령 3개, plain은 config 제안 1건)만 하고 취소 없이 시간잠금(60초) 뒤 execute. (d) 올리기: 새로 Approved된 P-late가 있는 상태에서 `SetTimeLock`을 100(controlled)/130(plain)으로 올림(controlled는 원래 60초가 지난 뒤 올림). 낮추기(controlled만): P5를 Approved 한 뒤 직접 `SetTimeLock 0` → 창 안에서 execute.
- 일반(plain)에서 config 제안 2건을 동시에 만들면 먼저 실행한 쪽 때문에 나머지가 `StaleProposal (6007)`이 되어(첫 설계 시험에서 확인) 순서대로 하나씩 만들도록 시험을 고쳤다. controlled 1·2회는 시험 코드를 고치기 전에 한 번 돌았다가(올리기 전 대기 없음) 같은 코드로 다시 돌렸다. 표는 최종 코드 3회 결과다.
- tripwire scan(시험 중간, 창이 끝난 뒤)은 6회 모두 CRITICAL k=2 r=0이고 Approved 제안 1·3·4를 `cancel_proposal`, Active 제안을 `active_proposal`(명령 없음)로 목록화했다(제안 2는 Cancelled, P5는 Executed라 빠짐). 창이 이미 지나 `seconds_left=0` 문구였다.

#### extra (controlled, time_lock 0)
| 시험 | 1회 | 2회 | 3회 |
|---|---|---|---|
| A1 | NotSupportedForControlled (6020) | NotSupportedForControlled (6020) | NotSupportedForControlled (6020) |
| A2-1 | OK | OK | OK |
| A2-2 | OK | OK | OK |
| b1 | NotAMember (6005) | NotAMember (6005) | NotAMember (6005) |
| b1c | StaleProposal (6007) | StaleProposal (6007) | StaleProposal (6007) |
| b2 | NotAMember (6005) | NotAMember (6005) | NotAMember (6005) |
| b2c | OK | OK | OK |
| c | OK | OK | OK |
| scan | exit 3 CRITICAL k=2 r=0 | exit 3 CRITICAL k=2 r=0 | exit 3 CRITICAL k=2 r=0 |

#### timelock controlled
| 시험 | 1회 | 2회 | 3회 |
|---|---|---|---|
| a 시간잠금 중 공격자 m1 execute | TimeLockNotReleased (6021) [t+9s, time_lock 60] | TimeLockNotReleased (6021) [t+9s, time_lock 60] | TimeLockNotReleased (6021) [t+9s, time_lock 60] |
| b 취소 후 m1 execute | InvalidProposalStatus (6008) [t+1s, time_lock 60] | InvalidProposalStatus (6008) [t+1s, time_lock 60] | InvalidProposalStatus (6008) [t+1s, time_lock 60] |
| d time_lock 0으로 낮춘 뒤 P5 execute(창 안) | OK [t+3s, time_lock 0] | OK [t+3s, time_lock 0] | OK [t+3s, time_lock 0] |
| b 취소 투표(m2,e4,상태) | ['OK', 'OK', 'Cancelled'] | ['OK', 'OK', 'Cancelled'] | ['OK', 'OK', 'Cancelled'] |
| Active 제안에 proposalCancel | InvalidProposalStatus (6008) | InvalidProposalStatus (6008) | InvalidProposalStatus (6008) |
| c 교체 뒤 제거된 m1 execute | NotAMember (6005) [t+191s, time_lock 60] | NotAMember (6005) [t+186s, time_lock 60] | NotAMember (6005) [t+173s, time_lock 60] |
| c 교체 뒤 정상 m2 execute | OK [t+192s, time_lock 60] | OK [t+188s, time_lock 60] | OK [t+174s, time_lock 60] |
| d time_lock 올린 직후 이미 Approved였던 제안 execute(올린 시간 전) | TimeLockNotReleased (6021) [t+62s, time_lock 100] | TimeLockNotReleased (6021) [t+62s, time_lock 100] | TimeLockNotReleased (6021) [t+62s, time_lock 100] |
| d 올린 시간 경과 뒤 같은 제안 execute | OK [t+101s, time_lock 100] | OK [t+101s, time_lock 100] | OK [t+101s, time_lock 100] |
| 대조 P1 시간잠금 뒤 execute | OK [t+197s, time_lock 60] | OK [t+192s, time_lock 60] | OK [t+179s, time_lock 60] |
| 대조 취소된 P2 시간잠금 뒤 execute | InvalidProposalStatus (6008) [t+184s, time_lock 60] | InvalidProposalStatus (6008) [t+180s, time_lock 60] | InvalidProposalStatus (6008) [t+166s, time_lock 60] |
| setup P1~P4(공격자 사전서명 2건씩, 결과·상태) | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved |
| tripwire scan | exit 3 CRITICAL {'k': 2, 'r': 0} | exit 3 CRITICAL {'k': 2, 'r': 0} | exit 3 CRITICAL {'k': 2, 'r': 0} |

#### timelock plain
| 시험 | 1회 | 2회 | 3회 |
|---|---|---|---|
| a 시간잠금 중 공격자 m1 execute | TimeLockNotReleased (6021) [t+6s, time_lock 60] | TimeLockNotReleased (6021) [t+7s, time_lock 60] | TimeLockNotReleased (6021) [t+7s, time_lock 60] |
| b 취소 후 m1 execute | InvalidProposalStatus (6008) [t+0s, time_lock 60] | InvalidProposalStatus (6008) [t+0s, time_lock 60] | InvalidProposalStatus (6008) [t+1s, time_lock 60] |
| b 취소 투표(m2,e4,상태) | ['OK', 'OK', 'Cancelled'] | ['OK', 'OK', 'Cancelled'] | ['OK', 'OK', 'Cancelled'] |
| Active 제안에 proposalCancel | InvalidProposalStatus (6008) | InvalidProposalStatus (6008) | InvalidProposalStatus (6008) |
| c 교체 뒤 제거된 m1 execute | NotAMember (6005) [t+198s, time_lock 60] | NotAMember (6005) [t+204s, time_lock 60] | NotAMember (6005) [t+223s, time_lock 60] |
| c 교체 뒤 정상 m2 execute | OK [t+198s, time_lock 60] | OK [t+205s, time_lock 60] | OK [t+223s, time_lock 60] |
| d time_lock 올린 직후 이미 Approved였던 제안 execute(올린 시간 전) | TimeLockNotReleased (6021) [t+65s, time_lock 130] | TimeLockNotReleased (6021) [t+64s, time_lock 130] | TimeLockNotReleased (6021) [t+65s, time_lock 130] |
| d 올린 시간 경과 뒤 같은 제안 execute | OK [t+132s, time_lock 130] | OK [t+131s, time_lock 130] | OK [t+132s, time_lock 130] |
| 대조 P1 시간잠금 뒤 execute | OK [t+204s, time_lock 60] | OK [t+211s, time_lock 60] | OK [t+229s, time_lock 60] |
| 대조 취소된 P2 시간잠금 뒤 execute | InvalidProposalStatus (6008) [t+195s, time_lock 60] | InvalidProposalStatus (6008) [t+202s, time_lock 60] | InvalidProposalStatus (6008) [t+220s, time_lock 60] |
| setup P1~P4(공격자 사전서명 2건씩, 결과·상태) | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved |
| tripwire scan | exit 3 CRITICAL {'k': 2, 'r': 0} | exit 3 CRITICAL {'k': 2, 'r': 0} | exit 3 CRITICAL {'k': 2, 'r': 0} |


해석(이 환경에서 확인한 범위, 3회 모두 같은 값):
- 시간잠금이 있으면 사전서명 제안도 승인 직후엔 실행되지 않고(`TimeLockNotReleased`), 그 안에 정상 멤버 threshold명이 `proposalCancel`하면 제안이 영구히 실행 불가가 된다. time_lock 0이면 그 구간이 없다.
- 취소 없이 멤버 교체만 하면 제안은 Approved로 남아 시간잠금 뒤 정상 멤버가 실행할 수 있지만, 제거된 키(공격자가 사전서명을 쥔 키)로는 `NotAMember`다. 노출된 멤버를 남겨 두면 그 키로 실행된다는 뜻이다.
- time_lock 변경은 이미 Approved인 제안에도 즉시 적용된다. 올리면 대기 시간이 늘고, 낮추면(controlled의 config_authority) 창 안에서도 바로 실행된다.


## 경보 실제 전송 시연 (로컬 검증기, 2026-12-01 UTC, 우리 테스트 멀티시그만)
- 구성: 새 로컬 검증기(실제 Squads v4 clone) → `alert_demo.ts setup`(2/3, time_lock 5, 멤버 m1·m2·m3, 멀티시그 `EMVuBVrZJwoNxrKvRKyS72hnMmQbr3BinWWieeuHEsYx`) → `webhook_receiver.py`(로컬 `127.0.0.1:18787`, 파이썬 http.server, 2건 받으면 종료) → `tripwire watch --interval 3 --webhook http://127.0.0.1:18787/alert` → `alert_demo.ts attack`: 외부 지불자(payer)가 **멤버 m1, m2가 권한자인 nonce를 하나씩 생성**(공격 준비 단계만. 사전서명 거래는 만들지도 보내지도 않음). 두 번째 nonce는 첫 경보 수신 뒤에 만들었다.
- 실제 POST 수신 기록: `devnet/webhook_received.jsonl`(수신 시각 `received_ms`, User-Agent `nonce-tripwire`, 경보 본문), 생성 tx 확정 시각: `devnet/demo_events.jsonl`, 감시기 출력 `devnet/watch_demo_excerpt.txt`·`alerts_demo.jsonl`, 지연 계산 `devnet/alert_latency.json`. 같은 컴퓨터 시계 기준.

| 단계 | 생성 tx 확정 → 웹훅 수신 | 경보 |
|---|---|---|
| m1 nonce(외부 지불자) | **21.8초** | HIGH (N1, P: k=1, r=1) |
| m2 nonce(같은 지불자) | **24.8초** | CRITICAL (F1, N1, P: k=2, r=0) |

- 지연의 구성(추정): 폴링 간격 3초 + 한 번의 폴링에 드는 RPC 호출, 그리고 System GPA가 finalized 상태를 읽어 생성 직후 약 13초는 안 보이는 것. 표본은 2건이라 분포는 말할 수 없다. 메인넷의 슬롯·finalize 시간은 다르다.
- 이 표는 1회 시연에서 나온 경보 2건의 값이다(분포·재현 횟수는 말할 수 없다).
- 첫 시도에서 8787 포트가 이미 다른 프로그램(우리 것이 아님)에 쓰이고 있어 403이 났고, 수신기를 18787로 바꿔 다시 했다. 두 번째 시도는 이전 시도의 nonce가 같은 멤버 키로 남아 결과가 섞여서 검증기를 `--reset`으로 다시 띄운 뒤의 세 번째 실행 값만 위 표에 쓴다. 검증기·감시기·수신기는 PID로 종료했고 8899·18787 포트 닫힘을 확인했다.
- 텔레그램: 실제 봇 대화방 수신을 시연했다(아래 「텔레그램 실전송 시연」, `dashboard/shots/telegram_alert.png`).
- 대시보드: 위 시험과 별개로 scan JSON의 새 필드를 `dashboard/index.html`이 보여 주는지 확인했다(S1 self_created 표시, Proposals 표, Drift 스캔 index 8·9의 취소 초안 "no window"). 수정한 점: 두 필드가 화면에 없어 추가했다.

## 텔레그램 실전송 시연 (2026-12-01 UTC 첫 시연, 12-02 UTC 재전송, 로컬 검증기)
- 스크립트 `devnet/tg_demo/run_tg_demo.sh`: 새 검증기 → `alert_demo.ts setup`(2/3, time_lock 5, 멀티시그 5koR9T3vyjw223sCSGZuprAKB2UV1qKcBhZpaz5kQX8B) → `tripwire watch`(봇 토큰·대화방 ID는 환경변수 TRIPWIRE_TG_TOKEN/TRIPWIRE_TG_CHAT, 출력 안 함) → `alert_demo.ts attack`(외부 지불자가 멤버 2명의 nonce 생성, 사전서명 없음).
- 첫 시연(2026-12-01 16:53 UTC)의 근거: `devnet/tg_demo/alerts.jsonl` 1·2행(k·r 필드가 없는 이전 형식). 실제 텔레그램 봇 대화방에 경보 2건 수신: HIGH(16:53:10 UTC 생성 → 16:53:33 감지), CRITICAL(16:53:33 생성 → 16:53:51 감지, F1 같은 지불자). 첫 시연의 감시기 출력은 재전송 때 같은 파일에 덮어써져 남아 있지 않으므로 `watch_excerpt.txt`는 아래 재전송분이다.
- 이 실행의 생성 시각은 블록 시각 기준이라 앞의 웹훅 지연(21.8초·24.8초, tx 확정 시각 기준)과 측정 기준이 다르다.
- 재전송 (2026-12-02 00:51~00:52 UTC, 메시지를 한 줄 요약 + 세부 형식으로 바꾼 뒤, 멀티시그 HL9h4Z8V…): 같은 스크립트로 새 검증기에서 다시 실행, 경보 2건 전송, Bot API 응답 `ok=True` 2건(`devnet/tg_demo/watch_excerpt.txt` 3행·5행), HIGH(생성 00:51:46 UTC → 감지 00:52:08), CRITICAL(생성 00:52:08 → 감지 00:52:35). `alerts.jsonl` 3·4행이 이 실행분이다(1·2행은 이전 실행분이라 k·r 필드가 없다). 봇 대화 화면 `dashboard/shots/telegram_alert.png`(봇 대화방만 잘라냄)는 이 재전송분 HIGH·CRITICAL 2건을 2026-12-02에 캡처한 것이다.
