# 판정 규칙

코드: `tripwire/rules.py`. 사건을 시간순으로 넣으면 경보가 나온다. 등급은 INFO < WARN < HIGH < CRITICAL.

## 신호
- N1: nonce 권한자 = 멤버. 단독 WARN(아무나 남의 키를 권한자로 지정할 수 있어 스팸 가능).
- 격상: N2(멤버가 생성 tx 서명·수수료 지불) HIGH, A2(멤버 nonce 권한이 비멤버로 이전) HIGH, F1(한 펀더가 서로 다른 멤버 2명 이상의 nonce 생성) CRITICAL.
- 정족수: k = Vote 권한(mask bit 2)을 가진 멤버 중 nonce 보유자 수, r = threshold − k. r ≤ 0 CRITICAL, r = 1 HIGH.
- time_lock == 0은 사건이 아니라 **상태**: 투표 권한 멤버의 nonce가 있을 때(k>0) WARN → HIGH로 올린다(이미 HIGH/CRITICAL이면 유지, 메시지에 표시). 시간잠금 감소(C1)·임계값 인하(C2)는 WARN 사건이며 자세를 올린다. 멤버 변경(C3)·config_authority 변경(C4)은 WARN 사건.
- 지출 한도·수집자: 지출 한도 추가(C5, ConfigAction `AddSpendingLimit` 또는 직접 `multisigAddSpendingLimit`)는 WARN 사건이고 **time_lock이 0이면 HIGH**(지출 한도를 쓰는 멤버는 제안·정족수 없이 쓴다). 지출 한도 제거(C6, `RemoveSpendingLimit`/`multisigRemoveSpendingLimit`)·rent_collector 변경(C7, `SetRentCollector`/`multisigSetRentCollector`)은 WARN 사건. **scan은 `--days` 구간 안의 C5·C6·C7을 실제 사건으로 반영한다(observe_only 아님, WARN, C5는 time_lock 0이면 HIGH).** 근거: C1·C2는 "낮아졌는가"를 이전 값과 비교해야 하는데 이력에서는 이전 값을 알 수 없어 과거 사건을 참고용 INFO로 둔다. C5~C7은 비교가 필요 없다. 사건 자체가 위험(제안 없이 쓰는 지출 경로, 환수 주소 변경)이고, 구간 안에 추가된 한도는 이후 제거(C6)되었더라도 사건으로 남는다(추가된 순간 제안 없이 쓸 수 있었으므로). 지금 한도가 남아 있는지는 SpendingLimit 계정 조회(상태 줄)로 따로 보고한다. 사건과 제거를 짝지어 지우지는 않는다. 이력에서 읽은 C7은 현재 rent_collector 값을 덮어쓰지 않는다(현재 값은 계정에서 읽는다).
- **현재 존재하는 지출 한도(상태)**: scan·watch가 `getProgramAccounts(Squads, SpendingLimit discriminator + multisig@offset 8)`로 SpendingLimit 계정을 읽는다. 한도가 하나라도 있으면 한도마다 C5(상태) **WARN**, time_lock 0이면 **HIGH**(한도를 쓰는 멤버는 제안·정족수 없이 쓴다). 보고서 `spending_limits`와 콘솔에 목록(주소·mint·amount·period·멤버 수·목적지 수)이 나온다. 한 한도가 사건(C5)과 상태(C5) 두 줄로 나올 수 있다. GPA가 실패하면 nonce GPA처럼 `meta.gpa_error`에 기록하고(`scan` 종료 코드 5) 한도 목록은 비어 있다. watch는 폴링마다 다시 읽고, 폴링마다 멀티시그 주소의 새 서명도 읽어 제안(configTransactionCreate)과 지출 한도 추가·제거를 즉시 반영한다(적용된 시간잠금·임계값·멤버·config_authority·rent_collector 변경은 계정 스냅샷 비교가 잡는다).
- 과거 이력에서 읽은 config 사건(`observe_only`)은 참고용 INFO로만 남기고 자세를 올리지 않는다. 현재 값이 이미 사건 뒤의 값이므로, 직전 과거 사건의 값과만 비교한다(첫 과거 사건은 이전 값을 모르므로 하향으로 보지 않는다). 표시는 `(past)`.
- U1: 엔진이 모르는 nonce라도 AdvanceNonce의 권한자가 멤버이면 U1이다. 멤버 nonce의 AdvanceNonce가 **감시 대상 멀티시그**의 Squads 제안·승인·실행과 같은 tx에 있음 → CRITICAL(사후 확인, 이미 늦음). 같은 tx의 Squads 명령은 **그 멀티시그에 대한 알려진 Squads 명령 전부**다(IDL 기준: proposalCreate/Approve/Reject/Cancel(V2)·vaultTransactionCreate/CreateFromBuffer/Execute·batchCreate/AddTransaction/ExecuteTransaction·configTransactionCreate/Execute·spendingLimitUse·multisig 설정 명령 등). 인자를 해독하지 못한 명령도 이름으로 센다. 다른 멀티시그에 대한 Squads 호출은 세지 않는다.
- 화이트리스트 nonce: N1은 INFO, k·F1·N2 계산에서 제외, 안전장치가 약하면(time_lock 0 등) WARN. **예외: 권한이 멤버에서 비멤버로 넘어가면(A2) whitelist여도 HIGH**(알려진 nonce가 외부로 넘어간 것은 정상 운영 범위를 벗어난다).

- F1은 투표 권한이 없는 멤버(mask에 Vote 없음)의 nonce에도 걸린다. 사전서명 위험은 투표권과 무관하게 같은 지불자의 조직적 준비를 보여 주기 때문이다(정족수 k에는 투표 권한 멤버만 센다).
- 권한이 비멤버로 넘어간 nonce는 k에서 빠지므로 정족수 쪽 판정은 낮아질 수 있다. 그 경우에도 A2가 HIGH를 남긴다(A2가 하한).
- 과거 이력에서 읽은 시간잠금·임계값·멤버·config_authority 변경(`observe_only`)은 참고용 INFO이며 C1·C2 경보를 만들지 않는다(C5~C7은 위 예외).

## S1 (자기 생성 nonce, 오탐 완화)
생성 tx의 지불자 = 권한자 = 그 멤버이고, 서명자가 그 멤버와 nonce 키뿐이며, 권한 이전(AuthorizeNonce)이 없으면 N1+N2 대신 S1(WARN)로 본다.
- S1만 있으면 자세는 WARN 상한(time_lock 0이어도 HIGH로 올리지 않음). 단 S1 보유자만으로 r ≤ 0(threshold명 이상)이면 HIGH.
- F1·A2·U1·N2 중 하나가 있거나, **투표 권한 멤버**가 가진 외부 생성 nonce가 하나라도 같이 있으면 원래 규칙(r=1 HIGH, r≤0 CRITICAL)으로 돌아간다. 투표 권한이 없는 멤버의 외부 nonce만으로는 원래 규칙을 복원하지 않는다(그 멤버는 정족수를 채울 수 없다).
- 생성 tx를 못 찾은 nonce는 S1이 아니다. 보고서에는 `creation_unknown: true`로 표시한다(서명 이력이 5000건을 넘거나 생성 거래를 해석하지 못한 경우).
- k 계산: **S1 nonce도 k에 센다**. 공격자는 멤버를 속여 사전서명을 받으면 되고, 멤버가 만든 nonce도 사전서명이 무기한 유효한 점은 같다. 그래서 등급만 낮추고 k에서는 빼지 않는다.
- `--whitelist`에 넣은 nonce는 S1·N1 어느 쪽이든 k·F1·N2에서 빠진다. A2는 whitelist와 무관하게 HIGH다.
- whitelist 파일: 한 줄에 주소 하나, `#`부터는 주석(들여써도, 줄 끝에 붙여도 무시). base58 32바이트가 아닌 항목은 경고를 내고 건너뛴다(오타가 조용히 무시되지 않게).

## 탐지 방식
- InitializeNonce/AuthorizeNonce의 권한자는 instruction data에 있어 `getSignaturesForAddress(멤버)`로 안 잡힌다. 그래서 `getProgramAccounts(System, dataSize=80, memcmp offset 8 = 멤버키)`로 현재 상태를 찾고(state=Initialized만), 생성 tx는 nonce 주소 이력의 가장 오래된 성공 서명으로 찾는다(수수료 지불자·서명자 → N2·F1). 이력이 1000건을 넘으면 `before`로 이어 읽되 5000건에서 멈춘다.
- GPA로 확인한 현재 권한자는 이력의 오래된 AuthorizeNonce가 덮어쓰지 않는다. AuthorizeNonce는 A2 판정에만 쓰고, A2의 이전 권한자는 그 명령에 서명한 권한자다.
- AuthorizeNonce/AdvanceNonce는 멤버가 서명하므로 멤버 이력에서 잡는다. 이력은 `--history`(멤버당 서명 수, 기본 100)와 멀티시그 이력 한도(50건, `--days` 안)까지만 읽는다. 한도에 닿으면(더 오래된 서명이 남아 있으면) 보고서 `meta.history_truncated`·`meta.ms_history_truncated`에 기록하고 콘솔에 WARNING을 낸다. `--strict`면 종료 코드 5.
- **현재 권한자 재확인**: GPA 결과에서 사라졌거나 권한자가 바뀐 nonce는 `watch`가 폴링마다 `getAccountInfo`로 다시 읽어 권한자·alive를 갱신한다(멤버가 아닌 사람에게 이미 확인된 nonce는 다시 묻지 않는다: 멤버에게 돌아오면 GPA에 다시 나온다). 이력만으로 알게 된 nonce는 `scan`이 계정 데이터(80바이트 nonce 구조)로 한 번 읽는다. 권한이 비멤버로 넘어간 nonce는 **k에 세지 않는다**(k는 현재 권한자 기준). 다만 넘어간 사실(A2)은 HIGH 경보로 남긴다: 멤버 키로 미리 서명된 거래가 이미 있을 수 있고, 권한자가 바뀌어도 그 서명이 쓰는 nonce 값은 새 권한자가 제어하기 때문이다.
- System GPA가 막힌 RPC면 오류를 리포트 `meta.gpa_error`에 기록하고 멤버 이력만으로 동작한다(그 경우 InitializeNonce는 못 찾는다). `scan`은 이때 종료 코드 5를 낸다.
- 공개 mainnet-beta는 2026-12-01 실측으로 GPA가 허용됐다.

## 최소 대응 수와 대응 초안
- 교체할 멤버 수 = max(0, k − threshold + 1). 대응 초안은 보유자 전원 교체를 권한다(`tripwire/remediation.py`, 전송하지 않음).
- 시간잠금 중 Approved 제안 취소: scan이 `getProgramAccounts(Squads, Proposal, multisig, 상태 Active/Approved)`로 제안을 목록화한다. Approved는 `proposalCancel`(threshold명) 초안을 만든다. time_lock 0이면 "실행을 막을 시간이 없음"(`effective_window=false`). Active는 취소가 안 되므로(로컬 시험 `InvalidProposalStatus`) 목록과 설명만 있다. 근거: `devnet/RESULT.md`.
