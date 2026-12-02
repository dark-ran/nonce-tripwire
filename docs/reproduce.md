# 재현: Drift 재생과 로컬 검증기

## Drift 백테스트 (재생, replay)
`python3 -m tripwire backtest drift`는 고정된 공개 RPC 응답(`fixtures/drift/`)을 시간순으로 **재생**한 것이지 실시간 실행이 아니다(네트워크 불필요). 각 시점에 GPA를 했다면 나왔을 nonce 계정은 고정 파일에 들어 있는 것뿐이다. 고정 파일에는 지불자 `FMJn…`이 만든 nonce 5개 전부가 들어 있다(2026-12-02 공개 RPC로 확인: FMJn의 서명 6개 중 입금 1건을 뺀 5건이 전부 nonce 생성, 자세한 표는 `fixtures/drift/timeline_reference.md`). 다른 지불자가 만든 member nonce가 더 있었는지는 모른다.

### 보도와 온체인
- 상세 대조(보도 원문 인용, FMJn nonce 5개 표, 이주 시각)는 `fixtures/drift/timeline_check.md`.
- Range 글은 이전 구성에 24~72시간 지연이 있었다고 쓰나 온체인 time_lock은 0이다(`fixtures/drift/acct_multisig_old.json`, `acct_multisig.json`).
- QuillAudits가 언급한 04-05 Drift post-mortem은 존재 확인, 미열람이다(원문을 열지 못했고, 3/27의 의미는 확인하지 못함).
- 보도(BlockSec·Range·QuillAudits, Drift 공식 스레드 보관본 https://threadreaderapp.com/scrolly/2039564437795836039): 3/23에 nonce 4개(멤버 연결 2, 공격자 통제 2), 3/27 보안위원회 멀티시그 이주, 3/30에 새 nonce 1개.
- 온체인: 4개는 03-24 01:16:59·01:22:06·04:21:29·04:21:59 UTC(미국 3/23 저녁~밤), 1개는 03-31 02:35:49 UTC(미국 동부 3/30 22:35). 권한자 5개가 Drift 스레드가 적은 주소와 같아 같은 사건으로 본다. 그중 새 멀티시그 2LW6PSE…의 멤버가 권한자인 것은 2개(7s7s…, EmYE…)뿐이고, 3개는 비멤버라 이 재생의 등급은 바뀌지 않았다.
- 이주: 03-26 01:46:35 UTC에 옛 멀티시그 `61ApQqLo…`(2/5, time_lock 0)의 vault가 Drift `update_admin`으로 admin을 새 멀티시그 vault로 넘겼다(`fixtures/drift/tx_9zJGhy.json`). 보도의 3/27에 해당하는 온체인 사건은 찾지 못했다. 새 멀티시그는 03-25 16:58:31 생성 이후 멤버·threshold·time_lock 변경이 없다.
- 옛 멀티시그의 멤버 5명 중 `39Jy…`만 새 멀티시그에도 남았다. 옛 멀티시그 멤버였던 `45cZ…`의 nonce(03-24 01:16:59)와 `39Jy…`의 nonce(01:22:06)는 같은 지불자가 만들었다.

### 재생 결과
새 멀티시그 2LW6PSE…(공격에 쓰인 멀티시그):

| 시각(UTC) | 등급 | 근거 |
|---|---|---|
| 03-24 01:16:59~04:21:59 | 경보 없음(사후 표시만) | nonce 4개 생성. 이때 감시 대상 멀티시그가 없었다 |
| 03-25 16:58:31 | **HIGH** | 멀티시그 생성(2/5, time_lock 0). k=1, r=1 |
| 03-31 02:35:49 | **CRITICAL** | nonce(권한자 6UJb…). k=2, r=0, F1(7s7s…·EmYE… 둘 다 FMJn…이 생성) |
| 04-01 16:05:18·19 | CRITICAL(U1, 사후) | 두 AdvanceNonce + Squads 제안·승인·실행 |

선행 시간(공격 tx 04-01 16:05:18 UTC 기준, 값은 `dashboard/backtest_drift.json`의 필드):

| 기준 | 첫 HIGH 선행 | 첫 CRITICAL 선행 | 필드 |
|---|---|---|---|
| 새 멀티시그 생성(03-25 16:58:31) | 601607초 = 6일 23시간 6분 47초 | 134969초 = 1일 13시간 29분 29초 | `first_high_lead_seconds`·`first_critical_lead_seconds` |
| 온체인 admin 이전(03-26 01:46:35) | 569923초 = 6일 14시간 18분 43초 | 134969초 | `handover` |
| 보도된 이주일 03-27(00:00 UTC를 상한, 하루 뒤를 하한으로) | 489918초 = 5일 16시간 5분 18초 ~ 403518초 = 4일 16시간 5분 18초 | 134969초 | `press_migration` |
| 옛 멀티시그 `61ApQqLo…`(03-26 이전 Drift admin) | 744499초 = 8일 14시간 48분 19초 | 744192초 = 8일 14시간 43분 12초 | `old_multisig` |

- "멀티시그 생성 기준"은 새 멀티시그를 만든 순간부터 감시했다는 가정이다. 새 멀티시그가 실제 admin이 된 것은 03-26 01:46:35(위 둘째 줄)이고, 보도의 3/27 기준은 온체인 근거가 없어 범위로만 적는다. 첫 CRITICAL은 어느 기준이든 03-31 02:35:49로 같다.
- 옛 멀티시그 값은 03-24에 Drift admin이던 멀티시그를 감시했다면의 재생이다. 옛 멀티시그의 현재 계정(`fixtures/drift/acct_multisig_old.json`)을 03-24 상태로 썼고, 03-20~03-26 서명 목록은 `fixtures/drift/sigs_old.json`이다(18건 중 `9zJGhy…`는 `fixtures/drift/tx_9zJGhy*.json`, 나머지 17건의 원본 거래는 공개 RPC로 받아 `fixtures/drift/old/tx_*.json`에 저장했다. 18건 모두 Squads 명령이 vaultTransactionCreate·proposalCreate·proposalApprove·vaultTransactionExecute뿐이고 멤버·threshold·시간잠금 변경(구성 변경 거래)은 없으며, 이는 `tests/test_delivery_decode_and_cache.py::test_old_multisig_has_no_config_change_transactions`로 고정했다; 03-20 이전은 보지 않았다). 03-24 01:16:59에 첫 member nonce로 HIGH, 01:22:06에 두 멤버에 같은 지불자(F1)로 CRITICAL.
- 공격 제안의 `transaction_index` = 7(성공한 create를 센 추정값; 최종 계정의 transaction_index 9와 일치), 직전 6번 제안 생성 4/1 15:58:44 UTC(공격 394초 전).
- 4/1 20:03~20:06 `RemoveMember` config 트랜잭션 4건 실패 원인: `NotSupportedForControlled (6020)`("Instruction not supported for controlled multisig"). 이 멀티시그의 config_authority가 `A1eC8n2t…`(기본값 아님)인 controlled 멀티시그라 config 제안은 불가능하고 config_authority 서명의 직접 명령만 가능하다. 그래서 대응 초안은 이 경우 `multisigRemoveMember`/`multisigAddMember`/`multisigSetTimeLock` 직접 명령으로 분기한다(자율형이면 config 제안).
- 이 재생의 첫 HIGH·첫 CRITICAL 시각과 위 선행 시간은 시험으로 고정돼 있다(`tests/test_all.py`, `tests/test_history_and_drift_replay.py`).

## 로컬 검증기 재현 (데브넷은 airdrop 불가로 미실행)
```bash
cd devnet && npm install
./start_validator.sh                       # 메인넷의 Squads v4 프로그램을 clone한 로컬 검증기 (끝나면 종료)
RPC=http://127.0.0.1:8899 npx tsx run.ts setup
python3 -m tripwire watch <출력된 멀티시그> --rpc http://127.0.0.1:8899 --interval 3 --jsonl devnet/alerts.jsonl
RPC=http://127.0.0.1:8899 npx tsx run.ts rest
RPC=http://127.0.0.1:8899 npx tsx run.ts extra                 # controlled 멀티시그 추가 시험
RPC=http://127.0.0.1:8899 npx tsx run.ts timelock controlled   # time_lock 60초, controlled(5명 2/5)
RPC=http://127.0.0.1:8899 npx tsx run.ts timelock plain        # 같은 구성, config_authority 없음
cd ..
devnet/repeat.sh                                               # extra + timelock 두 종류를 새 멀티시그로 3회 반복(devnet/runs/), 표는 python3 devnet/summarize.py
(cd devnet && RPC=http://127.0.0.1:8899 npx tsx scenarios.ts) && mkdir -p tmp && python3 eval/run_scenarios.py   # 합성 시나리오 14개 (docs/scenarios.md)
```
결과는 `devnet/RESULT.md`(시험별 표, 트랜잭션 서명, 시험별 반복 횟수). 로컬 검증기에서 확인한 값:
- 자율형 멀티시그: m1 교체 후 m1의 사전서명 `vaultTransactionCreate`는 `NotAMember (6005)`, 인덱스를 먼저 소모하면 `ConstraintSeeds (2006)`로 실패, 대조군(남은 멤버)은 성공.
- controlled 멀티시그: config 제안 RemoveMember는 `NotSupportedForControlled (6020)`로 실패, config_authority의 직접 `multisigRemoveMember`/`multisigAddMember`는 성공. 제거된 멤버의 사전서명 `proposalApprove`는 기존 제안·새 제안 모두 `NotAMember (6005)`로 실패(새 제안에서 대조군 m3은 성공). scan은 이 멀티시그에서 대응 초안을 직접 명령으로 분기했다.
- **교체 전에 이미 Approved가 된 제안은 교체 뒤에도 `vaultTransactionExecute`가 성공했다**(time_lock 0 환경). 멤버 교체는 이미 정족수가 채워진 제안 자체를 무효로 만들지 못한다.
- 시간잠금 60초(controlled·일반 각각 3회, 매회 새 멀티시그, 결과 모두 같음): (a) 사전서명 2건으로 Approved가 된 제안을 시간잠금 안에 execute하면 `TimeLockNotReleased (6021)`, 시간잠금 뒤에는 성공. (b) 시간잠금 안에 정상 멤버 2명(threshold)이 `proposalCancel`하면 제안이 Cancelled가 되고 이후 execute는 `InvalidProposalStatus (6008)`. Active 제안에 `proposalCancel`은 `InvalidProposalStatus (6008)`. (c) 노출된 멤버 2명을 제거(+새 멤버 추가)만 하고 취소하지 않으면, 시간잠금 뒤 제거된 키의 execute는 `NotAMember (6005)`, 현재 정상 멤버의 execute는 성공. (d) `SetTimeLock`은 이미 Approved인 제안에도 적용된다: 올리면(60→100/130) 원래 60초가 지난 제안도 `TimeLockNotReleased`, 새 시간이 지나면 성공. 낮추면(controlled 직접 명령, 0) 창 안의 제안이 바로 실행됐다.
- 일반 멀티시그에서 config 제안을 하나 실행하면 그 전에 만든 다른 config 제안은 `StaleProposal (6007)`이 된다.
- GPA는 finalized 상태를 읽으므로 nonce 생성 직후 몇 초는 scan에 안 보일 수 있다.
- 웹훅 감지 지연 21.8초·24.8초(1회 시연, 경보 2건; 생성 tx 확정 → 웹훅 수신, 폴링 3초, `devnet/alert_latency.json`). 텔레그램 실전송 기록은 `devnet/tg_demo/watch_excerpt.txt`.
