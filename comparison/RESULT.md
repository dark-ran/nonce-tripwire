# 검증 결과 (2026-12-01 UTC(한국 12-02), 실행·소스 근거만)
분석한 외부 소스(저장소 URL @ 커밋): solana-nonce-guard https://github.com/AaronTan11/solana-nonce-guard @ 6f8ad6a3ba390bfef2988cb3be39d3063794bed0, Overwatch https://github.com/0xzcr/Overwatch @ e5dc2d89fb542af570b3a7d0d73d2a78b9431dbf, custos-nox https://github.com/cryptoyasenka/custos-nox @ f4624c1fe9e39b06dea7f74053841b8687a88ad0, Squads v4 https://github.com/Squads-Protocol/v4 @ 3a39735d0c56249bf2ce4b16b3229d7be87ad55f. 하네스를 다시 돌리려면 위 저장소를 해당 커밋으로 `repos/<이름>`(공개 저장소에서는 `comparison/repos/<이름>`)에 받는다(소스 크기 때문에 이 폴더에는 넣지 않는다). out/: 실행 출력.
- nonce-guard: cargo build --release 후 Drift 멀티시그 2LW6PSE…에 scan 실행(out/nonceguard_scan.json). tx 조회 다수 429(공개 RPC).
- custos-nox: 변경 감시 데몬(스냅숏 scan 명령 없음) → 실행 안 함. Overwatch: pnpm·Postgres 필요, 감시 목록의 Drift 주소는 7qipzLR9…(업그레이드 권한)로 2LW6PSE와 다름 → 실행 안 함, 소스(rules.ts:394-414)만 읽음. (1차, 2차 검증에서 대체)
- 데브넷: Squads v4 프로그램 계정 존재(executable), requestAirdrop은 410 faucet closed.
- 오탐: eval/fp_runs.jsonl 257개 전부 OK, k=0(nonce 보유 멤버 0).

## 2차 검증 (2026-12-01 UTC(한국 12-02), 위 "실행 안 함" 항목을 대체)
- 환경: pnpm·Postgres·psql 없음, docker 설치돼 있으나 사용 안 함. 사용자 공간만 사용(`npm ci`/`npm install`을 custos-nox 저장소 사본과 harness/에서, Overwatch 사본의 node_modules는 harness/node_modules 심볼릭 링크).
- Overwatch: **하네스**. `collectSnapshot`+`diffSnapshots`(packages/core/src) 직접 호출, 실제 RPC 스냅숏·nonce 스캔(`nonceScan: ok`). 결과: SIGNER_NONCE_ACCOUNT_CREATED CRITICAL 2건("2 signer(s) now have one; 2 are needed"), prev=null이면 0건. 원문 out/overwatch_harness_scan.txt, overwatch_harness_known.txt(nonce 주소 주입 방식, 동일 결과).
- custos-nox: **정식 실행**(--validate 통과, 데몬 75초 경보 0건) + **하네스**(registry.dispatch, 첫 관측 이벤트로 privileged-nonce critical 2건, 멀티시그 계정 0건). 원문 out/custosnox_*.txt.
- 같은 지불자 묶음: 두 도구 모두 없음. 정족수: Overwatch만 있음(멤버 수 ≥ 최소 threshold). 대응 초안: 두 도구 모두 없음.
- 오탐 후보(활동 표본의 같은 멤버 키 1개)는 정상 운영 추정(근거: nonce 시드 이름·자기 지불, 소유자 미확인)이다. 소유자를 추적하지 않았고 특정하지 않는다. 결론은 eval/compare_drift.md 마지막 절.
- 못 한 것: Overwatch 정식 파이프라인(indexer+Postgres) 실행, 오탐 후보 키의 소유자 확인(하지 않음).
