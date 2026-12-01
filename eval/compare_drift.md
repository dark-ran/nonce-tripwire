# Drift 멀티시그 2LW6PSE…: solana-nonce-guard vs Tripwire (실행 출력 발췌)

대상: `2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88` (Squads v4, 2/5, time_lock 0, controlled). 둘 다 2026-12-01 공개 mainnet-beta에 같은 날 실행(원문: `../검증_Tripwire/out/nonceguard_scan.json`, `tripwire_scan.json`). 아래는 발췌이고 값은 줄이거나 바꾸지 않았다.
nonce-guard는 공개 RPC 429가 많아 tx 조회 일부가 실패했을 수 있다(검증결과.md). 따라서 이 비교에서 "못 잡음"으로 단정하는 항목은 소스 근거가 있는 것만 적는다.

## 출력 원문 발췌 (나란히)
### solana-nonce-guard
```json
{
 "multisig_address": "2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88",
 "threshold": 2,
 "nonce_findings": [
  {
   "nonce_account": "7s7s6saC5LHZoLyBXLM3pCjpWaA7meyQdP8NiH9ktAeC",
   "authority": "39JyWrdbVdRqjzw9yyEjxNtTbTKcTPLdtdCgbz7C7Aq8",
   "created_by": "FMJnBkVpHj5JzN7w4XFysCwY931CYSYk1DsXzqNi7YPF",
   "risk": "critical",
   "reason": "Durable nonce account created by UNKNOWN wallet FMJnBkVpHj5JzN7w4XFysCwY931CYSYk1DsXzqNi7YPF for signer 39JyWrdbVdRq. This may indicate an attacker staging a pre-signed transaction attack."
  },
  {
   "nonce_account": "EmYEryTDXtuVCxrjNqJXbiwr4hfiJajd4g5P58vvhQnc",
   "authority": "6UJbu9ut5VAsFYQFgPEa5xPfoyF5bB5oi4EknFPvu924",
   "created_by": "FMJnBkVpHj5JzN7w4XFysCwY931CYSYk1DsXzqNi7YPF",
   "risk": "critical",
   "reason": "Durable nonce account created by UNKNOWN wallet FMJnBkVpHj5JzN7w4XFysCwY931CYSYk1DsXzqNi7YPF for signer 6UJbu9ut5VAs. This may indicate an attacker staging a pre-signed transaction attack."
  }
 ],
 "tx_findings(요약)": [
  {
   "nonce_account_used": "EmYEryTDXtuVCxrjNqJXbiwr4hfiJajd4g5P58vvhQnc",
   "risk": "high",
   "reason": "Transaction uses durable nonce (AdvanceNonceAccount as first instruction). This transaction was pre-signed and could have been held indefinitely before execution."
  },
  {
   "nonce_account_used": "7s7s6saC5LHZoLyBXLM3pCjpWaA7meyQdP8NiH9ktAeC",
   "risk": "high",
   "reason": "Transaction uses durable nonce (AdvanceNonceAccount as first instruction). This transaction was pre-signed and could have been held indefinitely before execution."
  },
  {
   "nonce_account_used": "multiple",
   "risk": "critical",
   "reason": "RAPID EXECUTION: 2 durable nonce transactions fired within 4 slots. This pattern is consistent with a coordinated attack execution phase."
  }
 ],
 "risk_level": "critical",
 "recommendations": [
  "CRITICAL: Nonce accounts created by unknown wallets detected. Immediately investigate and close suspicious nonce accounts.",
  "CRITICAL: Rapid sequential durable nonce execution detected. This may indicate an active attack — freeze multisig immediately.",
  "HIGH: Durable nonce transactions found in history. Review all pending/queued transactions in Squads UI.",
  "MEDIUM: Current threshold 2/5 is below recommended minimum of 4. Raise threshold to at least ceil(N/2)+1.",
  "MEDIUM: No timelock configured on multisig execution. Add a timelock delay to provide a window for detecting malicious transactions.",
  "INFO: Set up real-time monitoring via logsSubscribe or Helius webhooks to detect nonce-related activity as it happens."
 ]
}
```
### Tripwire (scan, 현재 상태 스냅숏)
```json
{
 "level": "CRITICAL",
 "quorum": {
  "k": 2,
  "r": 0
 },
 "min_removals": 1,
 "alerts": [
  {
   "ts": 1774315326,
   "level": "HIGH",
   "codes": [
    "N1",
    "P"
   ],
   "messages": [
    "nonce 7s7s6saC5LHZoLyBXLM3pCjpWaA7meyQdP8NiH9ktAeC has member 39JyWrdbVdRqjzw9yyEjxNtTbTKcTPLdtdCgbz7C7Aq8 as authority",
    "posture HIGH: k=1 vote-holders with nonces, threshold=2, r=1, time_lock=0 (no delay window)"
   ]
  },
  {
   "ts": 1774924549,
   "level": "CRITICAL",
   "codes": [
    "F1",
    "N1",
    "P"
   ],
   "messages": [
    "nonce EmYEryTDXtuVCxrjNqJXbiwr4hfiJajd4g5P58vvhQnc has member 6UJbu9ut5VAsFYQFgPEa5xPfoyF5bB5oi4EknFPvu924 as authority",
    "one funder FMJnBkVpHj5JzN7w4XFysCwY931CYSYk1DsXzqNi7YPF created nonces for 2 different members",
    "posture CRITICAL: k=2 vote-holders with nonces, threshold=2, r=0, time_lock=0 (no delay window)"
   ]
  }
 ],
 "remediation[0]": {
  "id": "replace_member:39JyWrdbVdRqjzw9yyEjxNtTbTKcTPLdtdCgbz7C7Aq8",
  "severity": "CRITICAL",
  "call": "multisig.instructions.multisigRemoveMember + multisigAddMember"
 }
}
```

## 같은 점
- 두 도구 모두 멤버 39Jy…·6UJb…가 권한자인 nonce 2개를 찾고 둘 다 최고 등급(critical)으로 표시한다. 둘 다 생성자(FMJn…)를 보여 준다.

## 다른 점 (출력·소스로 확인된 것만)
| 항목 | solana-nonce-guard | Tripwire |
|---|---|---|
| 등급 근거 | 생성자가 멤버가 아니면 critical, 멤버면 high (`scanner.rs:assess_nonce_risk`). 정족수 계산 없음 | 정족수 k(투표 권한 멤버 중 nonce 보유자)와 threshold 대비 r: 이 멀티시그는 k=2, r=0 |
| 같은 펀더가 여러 멤버 nonce 생성 | 개별 nonce마다 "UNKNOWN wallet" 문구, 합산 신호 없음 | F1 코드로 묶어 CRITICAL |
| 시간잠금 0 | 별도 권고(MEDIUM)로만 | 상태로 판정에 반영(멤버 nonce 있으면 WARN→HIGH) |
| 시점 | 스냅숏 + 거래 이력에서 사후 패턴(RAPID EXECUTION: 4 슬롯 내 durable nonce tx 2건) | 스냅숏 외에 재생(backtest)으로 공격 전 선행 시간(첫 HIGH 6d 23h, 첫 CRITICAL 1d 13h) 산출 |
| 대응 | 권고 문구(예: 의심 nonce 조사, 임계값 상향) | 멤버 교체 초안: controlled라 `multisigRemoveMember` 직접 명령으로 분기(전송 안 함) |
| 상시 감시 | 이 실행에서는 일회성 scan | `watch` 폴링 |

주의: nonce-guard의 "UNKNOWN wallet = critical"은 멤버가 아닌 계정이 만든 nonce를 전부 critical로 올리는 규칙이라(소스), 정상적인 운영 nonce에도 critical이 나올 수 있다고 추정한다(미실측). Tripwire는 단독 N1을 WARN으로 낮추고 정족수로 올린다. 이 차이가 오탐에 미치는 영향은 `eval/fp_result.md`의 표본에서 nonce 보유 멀티시그가 몇 개나 나왔는지에 달려 있으며, 두 도구를 같은 표본에 돌려 비교하지는 않았다.

## Overwatch (이 절은 1차 소스 읽기 기록, 아래 "재검증" 절이 실행 결과로 대체. 소스 근거: `repos/Overwatch/packages/core/src/rules.ts:394-414, 526-548`)
- 신호 `SIGNER_NONCE_ACCOUNT_CREATED`: 멤버 키가 권한자인 nonce가 이전 스냅숏에 없다가 새로 생기면 HIGH. **정족수 개념이 있다**: 서로 다른 보유 멤버 수(`exposed.size`)가 감시 멀티시그 중 최소 threshold 이상이면 CRITICAL.
- 복합 규칙: 14일 안에 안전장치 약화(임계값 인하 등)와 nonce 생성이 함께 있으면 CRITICAL("Drift pattern").
- 우리와 다른 점(소스 읽기 기준): 투표 권한(mask) 구분 없음, 같은 펀더 F1 없음, r=1 단계 없음, 이전 스냅숏이 있을 때만(`if (prev)`) 신규 nonce를 경보(첫 스냅숏의 기존 nonce는 경보하지 않음), 실행에는 pnpm·Postgres가 필요해 돌리지 못했다. 감시 목록의 Drift 주소는 업그레이드 권한 주소(7qipzLR9…)로 2LW6PSE와 달라 같은 대상에 돌리지 못했다.

## custos-nox (이 절은 1차 소스 읽기 기록, 아래 "재검증" 절이 실행 결과로 대체. 소스 근거: `repos/custos-nox/src/detectors/privileged-nonce.ts`, `signer-set-change.ts`)
- 지정한 감시 계정(`CUSTOS_WATCH`)의 변경 감시 데몬. PrivilegedNonceDetector는 감시 중인 nonce 계정이 초기화되거나 권한자가 바뀌면 경보(초기화 critical, 권한자 변경 high). 멤버 키로 nonce를 찾아내는 탐지, 정족수 계산, 멀티시그 threshold 연동은 소스에서 확인하지 못했다. signer-set-change는 멤버 집합 변경을 경보한다. 스냅숏 scan 명령이 없어 이번 대상에는 돌리지 않았다.

## 재검증 (2026-12-01 오후): Overwatch·custos-nox 실제 실행
원문: `../검증_Tripwire/out/overwatch_harness_scan.txt`, `overwatch_harness_known.txt`, `custosnox_validate.txt`, `custosnox_daemon_75s.txt`, `custosnox_harness.txt`. 하네스 코드: `../검증_Tripwire/harness/*.ts`. 공개 RPC 초당 약 1.5요청, 전송 거래 없음.

| 도구 | 실행 방법 | Drift 멀티시그 2LW6PSE… 판정 원문(요지) | 같은 지불자 묶음 | 정족수 | 대응 초안 |
|---|---|---|---|---|---|
| Overwatch | **하네스**(정식 실행 아님: pnpm·Postgres 없이 `collectSnapshot`(collect.ts, 실제 RPC로 스냅숏·멤버별 System 프로그램 gPA nonce 스캔 `nonceScan: ok`)과 `diffSnapshots`(rules.ts) 직접 호출, prev=nonce 없는 스냅숏 → next=스캔 결과). 지표: Drift 프로그램 ID로 구성한 설정, multisig 2LW6PSE…(vault 0, role admin) | `SIGNER_NONCE_ACCOUNT_CREATED` 2건, severity **CRITICAL**, 제목 "Enough Drift signers to pass a vote now hold never-expiring transactions", 설명 "2 signer(s) now have one; 2 are needed to approve changes", nonce 7s7s…tAeC(권한자 39Jy…)·EmYE…hQnc(6UJb…) 각각. prev=null(첫 관측)이면 **이벤트 0건** | 없음(소스: NonceFacts는 address·authority·blockhash뿐, 생성자 필드·rules.ts에 payer 로직 없음) | **있음**: 서로 다른 보유 멤버 수 ≥ 감시 멀티시그 최소 threshold이면 CRITICAL(본 실행에서 2≥2). 단 투표 권한(mask) 구분 없음, 멀티시그별 계산이 아니라 전체 최소 threshold | 없음(explanation 문장뿐, 조치 명령·초안 없음; `playbook/remediation` 검색 0건) |
| custos-nox | **정식 실행** `src/daemon.ts --validate`(통과: 3계정 exists)와 데몬 75초 실행(`CUSTOS_WATCH`=2LW6PSE+nonce 2개) → 경보 0건(기준 상태만 저장, 변경이 없으면 침묵). **하네스** `registry.dispatch`+detectors 5종에 실제 계정 데이터를 `previousData=null`로 투입 | 2LW6PSE… 멀티시그 계정: 경보 0건(threshold 변화·시간잠금·멤버 변경 없음). nonce 2개: `privileged-nonce` **critical** "Nonce account 7s7s… initialized with authority 39Jy…"/"…EmYE… authority 6UJb…"(첫 관측일 때만. 같은 데이터를 previousData로 주면 0건) | 없음(감시 대상 nonce 주소를 사용자가 `CUSTOS_WATCH`로 미리 알려 줘야 하고 계정별 독립 판정, 지불자 정보 안 읽음) | 없음(소스: detector가 계정 1개의 데이터만 봄, 멀티시그 멤버·threshold와 nonce를 연결하지 않음. 어떤 nonce든 초기화면 critical) | 없음(webhook/stdout 경보 전송만) |
| nonce-guard(기존) | 정식 실행(CLI scan) | 위 "출력 원문 발췌" 참조 | 문구상 개별(created_by 표기) | 없음 | 권고 문구 목록 |

해석(실행 근거):
- Overwatch는 이 Drift 멀티시그에서 정족수 CRITICAL을 낸다. 우리 도구와 같은 결론이지만 (a) 이전 스냅숏이 없으면 못 잡는다(`if (prev)`), (b) 같은 지불자(FMJn…)가 두 멤버의 nonce를 만들었다는 신호가 없다, (c) 대응 초안이 없다.
- custos-nox는 "이미 존재하는" nonce는 침묵한다(75초 실행 0건). 새로 초기화되는 순간 또는 하네스처럼 첫 관측일 때만 경보하고, 이 nonce가 멤버 것인지·정족수인지는 판단하지 않는다.
- Overwatch 하네스 한계: 정식 파이프라인(indexer·DB·알림)은 실행하지 않았다. 규칙 함수가 같은 입력에서 내는 판정이다.

## 오탐 후보 DNJGLJq… 조사 결론
- 추정(근거 아래): **Kash(kash.bot, Solana 예측시장 프로토콜) 팀의 운영 키**이며 nonce는 출시 단계의 사전 서명 용도다. 정상 운영이지만 구조는 위험 패턴과 같아 규칙만으로는 구분되지 않는다.
- 근거(실측): ① nonce 2개 `3iEjjF8M…`(시드 `kash-launch-unpause-1`)·`FWGGpYPd…`(시드 `kash-launch-scorer-hash-1`)가 한 거래(4wa1zupz…, 2026-11-11 19:51 UTC)에서 DNJG가 서명자·수수료 지불자·권한자로 직접 만들었고, 각 nonce 거래 이력은 1건(생성뿐)이라 AdvanceNonce로 실제 쓴 적 없음(2026-12-01 기준). ② 6mEY…·AZTv… 두 멀티시그는 모두 Squads v4 2/N, 시간잠금 0, config authority 없음. AZTv 금고(vault0 `6Az6Kt…`)의 주소가 Kash 메인넷 프로그램 `Jr8Bd8ef…`(docs.kash.bot protocol-sdk 문서의 mainnet-beta 프로그램 ID)의 프로그램 계정 1858개 중 20개 이상 데이터에 들어 있다(전수 대조 일부 출력). 6mEY 금고(vault0 `4ALvpV…`)는 매시간 수준으로 Squads `SpendingLimitUse`(USDC)를 실행한다(최근 20건이 2일 안). 프로그램 업그레이드 권한은 이 두 금고가 아니라 `CrMb7wU8…`(미확인). ③ DNJG 최근 거래 25건: 프로그램은 Squads·System·SPL Token·ATA·Memo, AdvanceNonce 선두 거래 0건, 마지막 활동 2026-11-11.
- 한계: DNJG 주소를 직접 인용하는 공개 문서·라벨은 웹 검색에서 찾지 못했다(검색 0건). Kash 소속이라는 결론은 nonce 시드 이름(kash-launch-*)과 AZTv 금고가 Kash 프로그램 계정에 등장한 것에 의한 추정이다. 이용 목적("unpause", "scorer hash" 사전 서명)도 시드 이름에서 읽은 추정이다.
- 우리 도구에 주는 시사점: 같은 지불자 묶음 신호(F1)가 여기서는 구분점이 된다. Drift 사례는 제3자 FMJn…이 두 멤버의 nonce를 만들었고, DNJG는 본인(멤버)이 자기 nonce를 만들었다(지불자=권한자, 멤버 1명만). 그리고 단독 멤버 보유(k=1 < threshold 2)라 정족수 규칙은 HIGH에 머문다(Overwatch 규칙도 소스상 같은 입력이면 HIGH로 계산됨, 이 입력으로는 실행 안 함).
