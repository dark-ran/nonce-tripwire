# 설치·실행·구성

`scan`·`watch`는 솔라나 RPC(네트워크)가 필요하다. `backtest drift`와 `pytest`는 네트워크가 필요 없다.

```bash
git clone https://github.com/dark-ran/nonce-tripwire && cd nonce-tripwire      # Python >= 3.10, 외부 의존성 없음
python3 -m pytest -q
python3 -m tripwire backtest drift --json dashboard/backtest_drift.json --dashboard-data dashboard/backtest_drift.js   # 네트워크 불필요
python3 -m tripwire scan  <멀티시그주소> [--rpc URL] [--history 100] [--days 30] [--full-history] [--rate 2] [--whitelist nonce1,nonce2] [--json out.json] [--strict]
python3 -m tripwire watch <멀티시그주소> [--rpc URL] [--interval 10] [--webhook URL(또는 환경변수 TRIPWIRE_WEBHOOK; 리다이렉트는 따라가지 않고 실패로 처리)] [--webhook-format json|slack|discord] [--jsonl alerts.jsonl] [--state state.json]
```

- RPC: `--rpc` 또는 환경변수 `TRIPWIRE_RPC`(키 포함 URL 가능, 빈 값이면 기본 공개 RPC, http/https만 허용). 4xx(429 제외)는 재시도하지 않는다. 기본은 공개 mainnet-beta, 호출은 `--rate`(기본 2)회/초 이하(공개 기본 URL이면 2 초과 시 경고 후 2로 고정, 자체 RPC만 더 높일 수 있음), 429/5xx는 지수 백오프 재시도. 보고서·로그에는 RPC 주소의 호스트 이름만 남긴다.
- 캐시: `getTransaction`을 `--cache`(기본 `$XDG_CACHE_HOME/nonce-tripwire`, 없으면 현재 폴더의 `.tripwire-cache/`)에 원자적으로 쓴다(검증 해시는 거래 결과 전체, meta 포함). 깨진 캐시 파일은 무시하고 다시 받으며, 캐시 폴더를 만들 수 없으면 경고 후 캐시 없이 진행한다.
- `scan` 종료 코드: 0 OK/INFO, 1 WARN, 2 HIGH, 3 CRITICAL, 4 오류(잘못된 인자, RPC 연결 실패, 예기치 못한 오류), 5 스캔 불완전(GPA 실패. `--strict`면 제안 목록 실패·생성 tx 미확인·이력 한도 도달도 5), 130 Ctrl-C. HIGH 이상이면 5로 덮어쓰지 않는다. 인자 오류가 2(HIGH)로 보이지 않도록 argparse 오류도 4다.
- whitelist 파일(`--whitelist-file`): 한 줄에 주소 하나, `#` 주석은 들여써도·줄 끝에 써도 무시, base58 32바이트가 아닌 항목은 경고 후 건너뜀.
- `watch`: 폴링 회차 오류로 죽지 않고, 연속 5회 실패하면 경보(코드 W)를 한 번 보내고, 다시 성공하면 복구 경보(INFO, 코드 W)를 한 번 보낸다. 같은 nonce·같은 문구의 경보는 6시간 안에 다시 보내지 않으며, 이 기록은 `--state` 파일(없으면 `--jsonl` 옆 `<jsonl>.state.json`)에 저장돼 재시작 뒤에도 유지된다(둘 다 없으면 메모리에만). `--interval`은 0보다 커야 한다. getTransaction이 null을 돌려준 서명은 3회 폴링까지 다시 읽고, 그래도 없으면 `meta.tx_unavailable`에 기록한다. 한 회차에 새 서명이 20건을 넘어도 `before`로 끝까지 읽는다.
- 웹훅 형식: `json`(경보 dict), `slack`(`{"text"}`), `discord`(`{"content"}`, 2000자 제한). 실패 출력은 예외 클래스 이름만 남긴다(URL·토큰 노출 금지).
- 텔레그램: `TRIPWIRE_TG_TOKEN`+`TRIPWIRE_TG_CHAT`(또는 `TELEGRAM_BOT_TOKEN`+`TELEGRAM_CHAT_ID`)가 둘 다 있을 때만 전송한다. 시연 기록 `devnet/tg_demo/watch_excerpt.txt`, 화면 `dashboard/shots/telegram_alert.png`.
- GitHub Action 예시 `.github/workflows/tripwire-scan.yml`: 저장소 변수 `MULTISIG`를 매시간 scan. 종료 코드 0·1만 통과(1은 경고), 2·3·4·5는 실패, `MULTISIG`가 비면 실패, 권한은 `contents: read`, 작업 제한 시간 30분, `--full-history --strict`·`actions/cache`(`.tripwire-cache`)·시크릿 RPC일 때만 `--rate 10`, 같은 workflow는 동시에 하나만 실행(`concurrency`).
- 대시보드: `dashboard/index.html`을 브라우저로 연다(번들러·외부 라이브러리 없음). 기본 화면은 Drift 재생이고, 재생에는 제안 목록이 없어 최신 라이브 스캔(`dashboard/sample_scan_drift_live.js`)의 제안 표를 함께 보여 준다. 다른 보고서는 파일 선택으로 불러온다. 비교 화면은 `dashboard/compare.html`.

## 구성
| 모듈 | 내용 |
|---|---|
| `tripwire/rpc.py` | 속도 제한(≤2/s)·재시도·디스크 캐시, System GPA 헬퍼 |
| `tripwire/squads.py` | Squads v4 IDL 기반 borsh 디코더(멀티시그 계정, 모든 명령 인자, config_authority 직접 명령) |
| `tripwire/nonce.py` | 80바이트 nonce 계정 디코딩, 트랜잭션 → nonce·Squads 이벤트 |
| `tripwire/rules.py` | 판정 엔진(`docs/rules.md`) |
| `tripwire/scan.py`, `watch.py` | GPA 기반 멤버 nonce 탐지, 멤버 이력, 폴링 감시·경보 |
| `tripwire/remediation.py` | 대응 초안(KO/EN 설명 + `@sqds/multisig` 호출 파라미터). 전송하지 않는다 |
| `tripwire/report.py`, `backtest.py` | JSON·콘솔 표, Drift 재생 |
| `eval/` | 오탐·비교·합성 시나리오 실행 코드와 결과 |
| `devnet/` | TypeScript 재현(`run.ts`)과 결과 `RESULT.md` |
- 오류·한계 표시: Squads 명령을 해독하지 못한 거래는 `meta.decode_failed`(`--strict`면 종료 코드 5), 읽지 못한 거래(getTransaction null·미지원 버전)는 `meta.tx_unavailable`에 기록하고 scan 콘솔에 WARNING, watch는 W 경보로 알린다. `--history`는 0~1000이며 0이면 A2·U1 검출이 꺼진다는 경고를 낸다. RPC 한 호출은 재시도·대기를 합쳐 90초까지만 쓴다. watch는 웹훅·텔레그램 중 하나라도 전달돼야(채널이 없으면 콘솔 출력으로) 중복 억제 기록을 남기고, 모두 실패하면 지수 백오프(20초에서 시작해 두 배씩, 최대 30분)로 다시 보낸다. 재시도해도 jsonl에는 알림당 한 번만 기록하고, 감시 장애(W)·복구 알림도 같은 재시도 큐를 쓰며, 큐(200개)가 넘으면 버린 개수를 콘솔에 경고한다. 캐시 디렉터리는 0700으로 만들고, getTransaction 캐시는 서명과 transaction.message 해시가 모두 맞을 때만 쓴다(깨졌거나 해시가 없으면 다시 받는다). RPC URL에 공백·제어문자가 있으면 URL을 출력하지 않고 즉시 오류(종료 4)다. `--days`·`--max-polls`는 1 이상, 멀티시그 주소는 base58 32바이트여야 하고(아니면 종료 4) 계정이 없으면 "계정 없음: Squads 멀티시그 주소가 아님"을 출력한다.
