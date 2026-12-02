# 판정 규칙

코드: `tripwire/rules.py`. 사건을 시간순으로 넣으면 경보가 나온다. 등급은 INFO < WARN < HIGH < CRITICAL.

## 신호
- N1: nonce 권한자 = 멤버. 단독 WARN(아무나 남의 키를 권한자로 지정할 수 있어 스팸 가능).
- 격상: N2(멤버가 생성 tx 서명·수수료 지불) HIGH, A2(멤버 nonce 권한이 비멤버로 이전) HIGH, F1(한 펀더가 서로 다른 멤버 2명 이상의 nonce 생성) CRITICAL.
- 정족수: k = Vote 권한(mask bit 2)을 가진 멤버 중 nonce 보유자 수, r = threshold − k. r ≤ 0 CRITICAL, r = 1 HIGH.
- time_lock == 0은 사건이 아니라 **상태**: 투표 권한 멤버의 nonce가 있을 때(k>0) WARN → HIGH로 올린다(이미 HIGH/CRITICAL이면 유지, 메시지에 표시). 시간잠금 감소(C1)·임계값 인하(C2)는 WARN 사건이며 자세를 올린다. 멤버 변경(C3)·config_authority 변경(C4)은 WARN 사건. 같은 서명의 같은 C3 사건은 멤버 이력과 멀티시그 이력에서 두 번 읽혀도 한 번만 기록한다.
- 지출 한도·수집자: 지출 한도 추가(C5, ConfigAction `AddSpendingLimit` 또는 직접 `multisigAddSpendingLimit`)는 WARN 사건이고 **time_lock이 0이면 HIGH**(지출 한도를 쓰는 멤버는 제안·정족수 없이 쓴다). 지출 한도 제거(C6, `RemoveSpendingLimit`/`multisigRemoveSpendingLimit`)·rent_collector 변경(C7, `SetRentCollector`/`multisigSetRentCollector`)은 WARN 사건. **scan은 `--days` 구간 안의 C5·C6·C7을 실제 사건으로 반영한다(observe_only 아님, WARN, C5는 time_lock 0이면 HIGH).** 근거: C1·C2는 "낮아졌는가"를 이전 값과 비교해야 하는데 이력에서는 이전 값을 알 수 없어 과거 사건을 참고용 INFO로 둔다. C5~C7은 비교가 필요 없다. 사건 자체가 위험(제안 없이 쓰는 지출 경로, 환수 주소 변경)이고, 구간 안에 추가된 한도는 이후 제거(C6)되었더라도 사건으로 남는다(추가된 순간 제안 없이 쓸 수 있었으므로). 지금 한도가 남아 있는지는 SpendingLimit 계정 조회(상태 줄)로 따로 보고한다. 사건과 제거를 짝지어 지우지는 않는다. 이력에서 읽은 C7은 현재 rent_collector 값을 덮어쓰지 않는다(현재 값은 계정에서 읽는다).
- **이미 존재하는 지출 한도(상태)**: scan·watch가 `getProgramAccounts(Squads, SpendingLimit discriminator + multisig@offset 8)`로 SpendingLimit 계정을 읽는다. 지출 한도는 Squads의 정상 기능이므로 이미 있는 한도는 한도마다 C5(상태) **INFO**일 뿐이며 time_lock 0이어도 경보 등급을 올리지 않는다(경보 피로 방지). 경보가 되는 것은 `--days` 구간 안에 **새로 추가된 한도(사건)**로, WARN이고 그 시점 time_lock이 0이면 HIGH다. 