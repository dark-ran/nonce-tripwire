# 메인넷 실시간 감시 장면 (읽기 전용)

- 대상: Drift 새 멀티시그 `2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88` (Solana mainnet-beta, 공식 공개 RPC, 거래 전송 없음)
- 사전 확인: `scan --history 100`(2026-12-02 03:33 UTC) 결과 멤버 nonce 2개가 현재도 살아 있음(`alive=True`): `7s7s6saC…`(authority 39JyWrdb…), `EmYEryTD…`(authority 6UJbu9ut…). 자세는 CRITICAL.
- 명령: `python3 -m tripwire watch <멀티시그> --history 100 --interval 10 --max-polls 3 --jsonl alerts.jsonl` (텔레그램 토큰·대화방은 환경변수로만 전달)
- 시작 시각: 2026-12-02 03:39:43 UTC (첫 폴링 경보 처리 03:40:02 UTC)
- 결과: start posture=CRITICAL, 멤버 5, gpa_ok=True. 경보 4건(HIGH 1, CRITICAL 3; N1·P / F1·N1·P / U1 / U1), 모두 과거 사건을 처음 본 것(발생 2026-03-24~04-01, 감시가 본 시각 2026-12-02 03:40:02 UTC). 3회 폴링 동안 새 사건 없음.
- 텔레그램: 경보 4건 모두 `[telegram] Bot API ok=True` (Bot API 수신 성공 4/4). 휴대폰 화면 수신은 사용자가 캡처.
- 파일: `watch_excerpt.txt`(터미널 출력, `systemd-run` 래퍼가 찍은 "Running as unit" 줄 1개만 제거), `alerts.jsonl`(4줄), `alerts.jsonl.state.json`, `watch.html`(캡처 원본), `../../dashboard/shots/mainnet_watch.png`.
- 토큰·chat id가 위 파일에 없음을 grep으로 확인.
