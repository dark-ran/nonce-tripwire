# Drift 타임라인 확인 (보도 vs 온체인)

확인일 2026-12-02. 온체인 값은 공개 RPC(api.mainnet-beta.solana.com, 초당 2요청 이하, `tripwire/rpc.py`)로 읽은 것이고, 서명 목록과 원본 응답은 `fixtures/drift/`(`sigs_*.json`, `tx_*.json`, `acct_*.json`)에 있다. 옛 멀티시그 서명 목록은 `fixtures/drift/sigs_old.json`. 읽기 스크립트는 작업 폴더에서만 썼고 저장소에는 넣지 않았다(같은 RPC 호출은 `getSignaturesForAddress`·`getTransaction`).

## 1. 보도 원문 인용

- BlockSec (https://blocksec.com/blog/drift-protocol-incident-multisig-governance-compromise-via-durable-nonce-exploitation): "According to Drift's official timeline [1], on March 23, four durable nonce accounts were created: two linked to Drift Security Council multisig members, and two controlled by the attacker." / "On March 27, Drift executed a planned Security Council migration due to a council member change. This migration invalidated the previously collected signatures under the old configuration. However, by March 30, a new durable nonce account appeared tied to a member of the updated multisig".
- Range (https://range.org/blog/inside-the-drift-exploit-how-to-protect-your-protocol-and-multisigs-against-dprk-threat-actors): "March 23: Four durable nonce accounts were created on Solana. ... Two nonce accounts were associated with compromised multisig members; two were attacker-controlled." / "March 27: Drift executed a planned Security Council migration (prompted by a legitimate member change) to a new 2-of-5 multisig with zero timelock." / "March 30: An additional durable nonce account was created for the updated multisig configuration, restoring the attacker's 2-of-5 access under the new structure."
- QuillAudits (https://www.quillaudits.com/blog/hack-analysis/drift-protocol-multisig-exploit): "On March 27, Drift migrated its Security Council multisig, swapping most signers and keeping only one from the old set."
- 세 글 모두 날짜의 출처로 Drift 공식 스레드(트위터, 보관본 https://threadreaderapp.com/scrolly/2039564437795836039)를 따른다. 그 스레드는 3/23 nonce 4개의 권한자를 직접 적는다: "a. 45cZ5Fj9…cQRvhw — multisig member / b. 39JyWrdb…7Aq8 — multisig member / c. CZRBcHAv…mfYW — attacker-controlled / d. 48cV6Mw5…agh3 — attacker-controlled", 3/30은 "6UJbu9ut5VAsFYQFgPEa5xPfoyF5bB5oi4EknFPvu924".

## 2. 온체인 확인

### 2-1. 지불자 FMJn…(FMJnBkVpHj5JzN7w4XFysCwY931CYSYk1DsXzqNi7YPF)가 만든 nonce
`getSignaturesForAddress`로 03-20 ~ 12-02 구간을 끝까지 읽으니 FMJn의 서명은 **6개**뿐이다(`fixtures/drift/sigs_FMJn.json`). 첫 건은 FnYXwy7q…가 보낸 입금(03-24 01:12:24), 나머지 5건이 전부 `CreateAccount(space 80)` + `InitializeNonce`이고 모두 성공이다.

| 시각(UTC) | 미국 동부(EDT) | 서명(앞 12) | nonce 계정 | 권한자 | 권한자의 정체 |
|---|---|---|---|---|---|
| 03-24 01:16:59 | 03-23 21:16 | 43GonZECYsSA | 41zpDnNbCMJRzUrtBd9oXfaYYDvmovsqQeFXMfC9bhgH | 45cZ5Fj9…cQRvhw | 옛 멀티시그(61ApQqLo…)의 멤버, 새 멀티시그(2LW6PSE…) 비멤버. Drift 스레드 a |
| 03-24 01:22:06 | 03-23 21:22 | LJuBqSWpfW6G | 7s7s6saC5LHZoLyBXLM3pCjpWaA7meyQdP8NiH9ktAeC | 39JyWrdb…7Aq8 | 옛·새 멀티시그 둘 다의 멤버. 스레드 b |
| 03-24 04:21:29 | 03-24 00:21 | 2S2WqzzbbQaP | 5yLrZEm1gqGnqGmdYgwFZfecoFe9pgt37vz258NQjgkg | CZRBcHAv…mfYW | 두 멀티시그 모두 비멤버(공격자 통제, 스레드 c) |
| 03-24 04:21:59 | 03-24 00:21 | 2emng4wK82hA | 9n2ckqxtnB9JYcUErz9E2bbcxnGVoNjjCYZ6tr6m3RA8 | 48cV6Mw5…agh3 | 두 멀티시그 모두 비멤버(공격자 통제, 스레드 d) |
| 03-31 02:35:49 | 03-30 22:35 | 59yWWZjnLeu3 | EmYEryTDXtuVCxrjNqJXbiwr4hfiJajd4g5P58vvhQnc | 6UJbu9ut…u924 | 새 멀티시그(2LW6PSE…) 멤버. 스레드의 3/30 계정 |

- **3/23의 4개와 3/30의 1개가 모두 있다.** 보도의 "3/23"·"3/30"은 미국 시간 기준이다. 03-24 01:16~01:22 UTC는 미국 동부 3/23 저녁, 서부(PDT) 3/23 18시대이고, 03-24 04:21 UTC는 서부 기준 3/23 21:21(동부 기준 3/24 00:21)이다. 03-31 02:35 UTC는 미국 동부 3/30 22:35이다. 같은 지불자·같은 개수(4+1)·스레드가 적은 권한자 주소 5개와 온체인 권한자가 일치하므로 같은 사건으로 판단한다(근거: 주소 일치, 개수 일치. 보도 시각의 시간대 자체는 보도에 적혀 있지 않아 추정).
- 우리 재생이 다루던 것은 이 중 7s7s…(3/24 01:22)와 EmYE…(3/31 02:35) 둘뿐이었다. 나머지 3개(41zp…, 5yLr…, 9n2c…)를 `fixtures/drift/tx_43GonZ.json`, `tx_2S2Wqz.json`, `tx_2emng4.json`로 추가했다.
- 새 멀티시그(2LW6PSE…) 기준으로 새 nonce 3개의 권한자는 모두 비멤버라 경보에 영향이 없다. 재생의 첫 HIGH(03-25 16:58:31)·첫 CRITICAL(03-31 02:35:49)은 **바뀌지 않았다**(`dashboard/backtest_drift.json`의 `first_high_lead_seconds` 601607, `first_critical_lead_seconds` 134969가 이전과 같다).

### 2-2. 멀티시그 2LW6PSE… 의 생성 이후 변경
- 서명 30건(`fixtures/drift/sigs_multisig_all.json`, 2026-12-02에 다시 읽어도 30건): 03-25 16:58:31 생성(`multisigCreateV2`, threshold 2, time_lock 0, 멤버 5명, config_authority A1eC8n2t…) 뒤로는 vault 거래(create/approve/execute/close)와 04-01 20:03~20:06의 실패한 RemoveMember 4건뿐이다. **멤버·threshold·time_lock을 바꾼 config 거래는 없다.** 현재 계정의 멤버·config_authority·time_lock은 생성 거래의 값과 같다(`fixtures/drift/acct_multisig.json` 대 `tx_3aKRMv.json`, 시험 `tests/test_history_and_drift_replay.py`).

### 2-3. 3/27에는 무슨 일이 있었나
- 새 멀티시그 vault(AiLGdNitMjv8n5HMS7HAdV2kaeJZZFd4jdfn5xp1PKrW)는 03-25 19:04:50에 MK6bTj…가 1,000,000 lamports를 보내면서 처음 쓰였다. 이 vault가 Drift 프로그램의 admin이 된 거래를 찾았다.
- **03-26 01:46:35 UTC(slot 408886958, 서명 9zJGhyotEes1…, `fixtures/drift/tx_9zJGhy.json`)**: 옛 멀티시그 61ApQqLoWVfTuzua9c22SWMj78RGv77x6Z2kzcJVGNjP(threshold 2/5, time_lock 0, 현재 멤버 MK6bTj…, 39Jy…, 45cZ…, 6WU7…, BW9B…)의 vault E1admb4tW2Y6bpbnpE5jYZsc4TE2NArG7siZqDsafnob가 `vaultTransactionExecute`로 Drift `update_admin`을 실행해 admin을 새 vault AiLGdN…으로 넘겼다(명령 데이터의 새 admin = AiLGdN…). 이후 옛 admin의 `update_perp_market_status` 시도 2건(03-26 02:05:09, 02:05:30)은 실패했다(오류 상태).
- 옛 멀티시그의 멤버 5명 중 39Jy…만 새 멀티시그에도 남았다(새: 13GX…, 39Jy…, 6UJb…, 7TxY…, Hgjy…). QuillAudits의 "keeping only one from the old set"와 일치한다.
- 옛 멀티시그에는 03-20~03-26 구간에 config(멤버·threshold·time_lock) 변경 거래가 없다(해독한 Squads 명령은 vault 거래 생성·제안·승인·실행뿐). 따라서 현재 계정의 멤버·threshold는 03-24 시점의 상태이기도 하다(추정: 03-20 이전 변경은 보지 않았으나 03-24~03-26 사이 변경이 없으면 충분).
- **"3/27" 자체를 뒷받침하는 온체인 사건은 이 주소들에서 찾지 못했다.** 옛 멀티시그·새 멀티시그·새 vault 어디에도 3/27에 서명이 없다(옛 멀티시그의 마지막 거래는 03-26 02:05, 새 멀티시그는 03-26 16:08:57 다음이 03-31 03:08:55, 새 vault는 03-26 16:08:57 다음이 03-31 07:16:19). 가장 가까운 이주 사건은 03-26 01:46:35 UTC(미국 동부 3/25 21:46, 한국 3/26 10:46)로 시간대 차이로는 3/27이 되지 않는다. 보도의 3/27은 온체인과 하루 이상 어긋난다(원인은 모름; 보도가 공식 스레드를 그대로 따른 것으로 보이며 스레드가 3/27을 어떤 기준으로 적었는지 확인하지 못했다).

### 2-4. UTC·미국 시간대 차이
위 2-1 표의 시간대 열 참조. 3/23(보도) = 03-24 UTC의 4건, 3/30(보도) = 03-31 UTC의 1건이다. 멀티시그 이주는 시간대로 설명되지 않는다(2-3).

## 3. 재생 결과 변화와 선행 시간 (공격 거래 = 04-01 16:05:18 UTC, U1)
모두 `python3 -m tripwire backtest drift`(결과 파일 `dashboard/backtest_drift.json`)의 값이다.

| 기준 | 첫 HIGH 선행 | 첫 CRITICAL 선행 | 출처(필드) |
|---|---|---|---|
| 새 멀티시그 생성 03-25 16:58:31 | 601607초 = 6일 23시간 6분 47초 | 134969초 = 1일 13시간 29분 29초 | `first_high_lead_seconds`·`first_critical_lead_seconds` |
| 온체인 admin 이전 03-26 01:46:35(감시 대상이 실제 Drift admin이 된 시각) | 569923초 = 6일 14시간 18분 43초 | 134969초 | `handover` |
| 보도된 이주일 03-27(00:00 UTC 상한 / 하루 뒤 하한) | 489918초 = 5일 16시간 5분 18초 / 403518초 = 4일 16시간 5분 18초 | 134969초(변화 없음) | `press_migration` |
| 옛 멀티시그 61ApQqLo… (실제 Drift admin이던 때, 03-24 01:16:59 첫 member nonce) | 744499초 = 8일 14시간 48분 19초 | 744192초 = 8일 14시간 43분 12초(03-24 01:22:06, 두 멤버에 같은 지불자 F1) | `old_multisig` |

- **새로 드러난 것**: 3/26 01:46 UTC 전에 Drift의 admin을 쥐고 있던 것은 옛 멀티시그였고, 3/24의 member nonce 2개(41zp…의 권한자 45cZ…, 7s7s…의 39Jy…)는 둘 다 옛 멀티시그의 멤버였다. 옛 멀티시그를 감시했다면 03-24 01:16:59에 HIGH, 01:22:06에 CRITICAL이었을 것이다(재생 값). 그 멀티시그는 03-26에 폐기돼 새 멀티시그로 갈아탔으므로, 공격에 쓰인 새 멀티시그만 감시한 기존 6일 23시간·1일 13시간 수치는 "새 멀티시그 감시 시작 시점부터"의 값이다.
- 한계: 옛 멀티시그의 멤버 구성은 03-24 시점 값을 현재 계정으로 대신했다(2-3). 재생은 fixtures에 있는 nonce만 본다(GPA가 아님).


## 4. 04-05 Drift post-mortem
QuillAudits 글과 The Hacker News 04-05 기사(https://thehackernews.com/2026/04/285-million-drift-hack-traced-to-six.html)가 2026-04-05 Drift의 사후 분석 공개를 언급한다(6개월 사회공학, UNC4736 추정). Drift 원문은 열지 못했고(확인일 2026-12-02), The Hacker News 기사에도 3/27 이주의 기준은 없다. 따라서 3/27의 의미는 확인하지 못했다. Drift 스레드 보관본은 "March 27: Multisig Migration - Drift executed a planned Security Council migration due to a council member change"라고만 적는다.
