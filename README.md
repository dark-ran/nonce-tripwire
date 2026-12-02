# Nonce Tripwire
English: a defensive monitor that flags durable-nonce accounts held by Squads v4 multisig members on Solana (the setup behind the Drift theft of April 2026) before an attack uses them; read-only, standard library only.

![Drift 재생 화면](dashboard/shots/backtest_drift_viewport.png)

**문제.** 솔라나 멀티시그의 멤버 키로 "미리 서명해 둔 거래"를 무기한 쓸 수 있게 하는 계정(durable nonce)이 있으면, 공격자가 서명을 모아 두었다가 한꺼번에 실행할 수 있습니다. Drift는 2026-04-01에 이 방식으로 약 $285M을 잃었습니다.

**쓰는 곳.** 메인넷에는 Squads v4 멀티시그 계정이 161,161개 있습니다(2026-12-01 조회, 무작위 257개 중 최근 30일 활동은 8개라 대부분 휴면, `eval/fp_result.md`). 프로토콜 관리자 권한이나 금고를 멀티시그로 쥔 팀이 GitHub Action(매시간 점검)이나 서버의 `watch`로 돌리고, 이미 쓰는 Slack·Discord·텔레그램 채널로 경보를 받습니다.

**하는 일.** 멀티시그 멤버가 권한자인 nonce 계정을 공격 전에 찾아 경보합니다(`scan` 1회 점검, `watch` 계속 감시). 방어용이며 온체인에 아무것도 보내지 않고 Python 표준 라이브러리만 씁니다.

**결과(Drift 재생, `docs/reproduce.md`).**
- **CRITICAL이 공격 1일 13시간 전**에 울립니다. 공격자가 정족수만큼의 멤버 nonce를 갖춘 그 순간(03-31 02:35 UTC)이라, 그 전에 감시를 시작했다면 언제 시작했든 같은 값입니다. HIGH는 감시 시작 시점에 따라 최대 6일 23시간 전(새 멀티시그 생성 시점부터 감시한 경우), 당시 관리자였던 옛 멀티시그를 감시했다면 CRITICAL이 8일 14시간 전입니다.
- 로컬 검증기의 합성 시나리오 14/14 일치(기대 등급과 실제 등급)했고(`eval/scenarios.md`), 같은 멀티시그 91개 비교는 `docs/comparison.md`, 오탐 표본은 `docs/false_positives.md`에 있습니다.
- 등급(전체 규칙은 `docs/rules.md`): **CRITICAL** 투표 권한 멤버의 nonce가 정족수만큼 모임(멤버 자신이 만든 nonce만이면 HIGH), 한 지불자가 멤버 2명 이상의 nonce를 만듦, nonce가 Squads 명령과 같은 거래에서 쓰임 · **HIGH** 정족수까지 1명, 멤버 nonce 권한이 외부로 넘어감, 시간잠금 0인데 투표 권한 멤버의 nonce가 있음 · **WARN** 그 밖에 멤버 키가 권한자인 nonce가 있음, 구간 안에 새로 추가된 지출 한도(time_lock 0이면 HIGH; 이미 있는 한도는 INFO), 지출 한도 제거·멤버 변경

**용어.**
- 멀티시그: 여러 키 중 정해진 수(threshold) 이상이 서명해야 실행되는 공동 지갑.
- Squads: 솔라나에서 가장 널리 쓰이는 멀티시그 프로그램(v4 대상).
- durable nonce: 보통 약 1~2분이면 만료되는 서명을, nonce 값이 바뀌기 전까지 계속 유효하게 만드는 계정.

## 설치·실행
`scan`·`watch`는 솔라나 RPC(네트워크)가 필요합니다. `backtest drift`와 `pytest`는 네트워크가 필요 없습니다.
```bash
git clone https://github.com/dark-ran/nonce-tripwire && cd nonce-tripwire && pip install -e .   # Python >= 3.10, 외부 의존성 없음
python3 -m pytest -q                                   # 자동 시험
python3 -m tripwire backtest drift                     # Drift 재생 (네트워크 불필요)
python3 -m tripwire scan  <멀티시그주소> [--rpc URL]    # 종료 코드 0 OK, 1 WARN, 2 HIGH, 3 CRITICAL, 4 오류, 5 스캔 불완전
python3 -m tripwire watch <멀티시그주소> --webhook <URL> --webhook-format slack
```
GitHub Action(`.github/workflows/tripwire-scan.yml`)은 공개 RPC가 데이터센터 IP의 getProgramAccounts를 막을 수 있어 `TRIPWIRE_RPC` 시크릿(전용 RPC)을 권장합니다. workflow는 `--full-history --strict`로 `--days` 구간 전체를 읽고, 이력 잘림·GPA 실패·해독 실패는 종료 코드 5(실패 표시)로 냅니다. 조회한 거래는 `actions/cache`(`.tripwire-cache`, 키에 MULTISIG 포함)로 보존해 다음 실행은 이미 읽은 거래를 다시 받지 않습니다(서명 목록·계정 조회는 매번). `--rate`(초당 요청, 기본 2)는 공개 RPC에서는 2로 고정되며, workflow는 `TRIPWIRE_RPC` 시크릿이 있을 때만 `--rate 10`을 씁니다(요금제에 맞게 조정). 첫 실행(캐시 없음)은 공개 RPC에서 제한 시간(30분)을 넘길 수 있습니다.

대시보드는 `dashboard/index.html`을 브라우저로 엽니다. 도구 비교 화면:

![비교 화면](dashboard/shots/compare.png)

## 한계
- 사전서명은 온체인에 없어 "존재할 수 있는 조건"만 경보하며, 공격 사례는 Drift 1건뿐이라 탐지율은 말하지 못합니다.
- 남의 키로 nonce를 만들어 경보를 일부러 일으킬 수 있습니다(Drift 준비와 온체인에서 구분 불가). 규칙은 유지하고, 알려진 nonce는 whitelist로 낮추며 `watch`는 같은 경보를 6시간 안에 반복하지 않습니다. GitHub Action은 매시간 실행되므로 지속되는 HIGH 이상은 매시간 실패 알림이 반복될 수 있습니다.
- 멤버 교체는 이미 Approved가 된 제안을 막지 못하고, 시간잠금이 0이면 취소할 시간이 없습니다.
- 이력은 한도(`--history`)까지만 읽고, 한도에 닿으면 보고서에 표시합니다(`--strict`면 종료 코드 5).
- 데브넷이 아니라 로컬 검증기에서만 시험했고, 오탐 표본은 작고 활동 편향입니다.

## 상세 문서
[판정 규칙](docs/rules.md) · [설치·옵션·구성](docs/usage.md) · [재현(Drift·로컬 검증기)](docs/reproduce.md) · [도구 비교](docs/comparison.md) · [오탐·표본](docs/false_positives.md) · [합성 시나리오](docs/scenarios.md) · [한계 전체](docs/limits.md) · [로컬 시험 결과](devnet/RESULT.md)
