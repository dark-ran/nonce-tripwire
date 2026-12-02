# 같은 조건 비교: Tripwire --history 100 vs history 0 vs nonce-guard(이력 100건)

표본 91개(Drift 1 + 활동 40 + 독립 50 중 Tripwire h100을 끝낸 것). Tripwire h100 = `eval/run_tripwire_sample_h100.py`(`scan(history=100, days=30, ms_history=50)`, 속도 제한 프록시 `rl_proxy.py` 경유, 실행 `run_h100_official.sh`). 같은 규칙·공식 RPC로 다시 돌린 것은 h100 91개와 h0의 Drift·6mEY2i82…·AZTvQJTW… 3개(`run_h0_three.sh`)다. 나머지 h0 88개는 경보가 없던 이전 실행(공식+publicnode, 옛 규칙) 결과를 그대로 썼다. 프록시는 getSignaturesForAddress·getTransaction을 공식 RPC로만 보내고 현재 상태 조회(getProgramAccounts 등)는 공식과 publicnode에 나눠 보냈다.. 원자료 `compare_tripwire_h100_raw.jsonl`.

## 등급 분포

| 도구 | 실패 | CRITICAL | HIGH | INFO | MEDIUM | NONE | OK | WARN |
|---|---|---|---|---|---|---|---|---|
| Tripwire history=0 | 0 | 1 | 0 | 0 | 0 | 0 | 88 | 2 |
| Tripwire history=100 | 0 | 1 | 3 | 44 | 0 | 0 | 39 | 4 |
| solana-nonce-guard (100건) | 0 | 1 | 2 | 11 | 77 | 0 | 0 | 0 |
| Overwatch (하네스) | 0 | 1 | 2 | 0 | 0 | 88 | 0 | 0 |

## 경보 합계 (전체)

| 도구 | 경보 수 합 | critical 합 | 경보가 있는 멀티시그 수 |
|---|---|---|---|
| Tripwire history=0 | 7 | 1 | 3 |
| Tripwire history=100 | 84 | 3 | 52 |
| solana-nonce-guard (100건) | 9 | 3 | 3 |
| Overwatch (하네스) | 6 | 2 | 3 |

## 경보 합계 (Drift 제외)

| 도구 | 경보 수 합 | critical 합 | 경보가 있는 멀티시그 수 |
|---|---|---|---|
| Tripwire history=0 | 5 | 0 | 2 |
| Tripwire history=100 | 80 | 0 | 51 |
| solana-nonce-guard (100건) | 4 | 0 | 2 |
| Overwatch (하네스) | 4 | 0 | 2 |

## 어느 도구든 경보가 있거나 h0과 h100이 달라진 멀티시그

| 멀티시그 | 표본 | Tripwire h0 (경보, critical, 코드) | Tripwire h100 | nonce-guard | Overwatch |
|---|---|---|---|---|---|
| `2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88` | drift | CRITICAL (2, 1, F1,N1,P) | CRITICAL (4, 3, F1,N1,P,U1) | CRITICAL (5, 3) | CRITICAL (2, 2) |
| `Eth5FJMLkdbG6fpbCstoJ44vapa1BBdcyGsJ5ovsjDNU` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `AV9q5GGJEKGHFUR8woCx2nU8kwc9n3cqg2sFJLtemCaS` | first40 | OK (0, 0) | INFO (1, 0, C3) | MEDIUM (0, 0) | NONE (0, 0) |
| `6Zox8VCXKTKQq66bFo6sfJkB2BeTsZUUAdRheo7GQGXN` | first40 | OK (0, 0) | WARN (1, 0, C7) | MEDIUM (0, 0) | NONE (0, 0) |
| `J65C29CcSdEgHepQTrsNMnEK76uKcDUh82w9q3Dtgums` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `8K4cYeue4QCUbXFYCFacrvdkUPWxiHZCEujgMHNdS8Ge` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `81S2mzdgrTGVjHHiJGiN2bCt8hjaiBvoNqVmYyRVzuJf` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `3uW4GXKhiit97gfrWyW3YfZFcUcvg6SiezBPZ5LByhcs` | first40 | OK (0, 0) | INFO (2, 0, C3,C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `FkkxPjiJtfCSsX3eMiZ4bX4xfysSaNuk4K3kDP75Xrww` | first40 | OK (0, 0) | INFO (2, 0, C3) | MEDIUM (0, 0) | NONE (0, 0) |
| `F9r93ahTn4CsDjg1SNbf8oq1Bu2DPuuSTu1rSD9gq42o` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `4PwsUF8FzJ7ZFK4nUHdzhDTUARoH9NBKnJqwQLhAXLQQ` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `5imyuiSfQ7vabstAPZzXPCDCvthpGB2KEQXz3reVciat` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `CCxNkCFpCbsffJJEn4Vcq8b2RDpoqMetHPauB8HUANae` | first40 | OK (0, 0) | HIGH (2, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `EKSAmxnKSsLh58s6B7hquET6y3WT6upSZFg9tppMyjqh` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `71yLYS1AfL3S7K3YN671UPPd5GV9m8eFJRA6V9yV48AD` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `81zXyF2sdLAGwS3tHSkBDhogRR4Pf8Q3dVUamp7pZmga` | first40 | OK (0, 0) | INFO (6, 0, C3,C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `6Y5zQgsVgvak1Cg7poRvUFgidtJCqRdW7f51tKcqAyJ6` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `6mEY2i82Axh16G3T8WzcbXiAjpipp5WT5QqWdHs6SHiw` | first40 | WARN (3, 0, C5,S1) | WARN (3, 0, C5,S1) | HIGH (2, 0) | HIGH (2, 0) |
| `7wFBtNXauGeDdknnM9LUuGHiTJXTf6iUMzDivnVRZyVB` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `AZTvQJTWmH9Yn88hR8CQFfeF8xYkr1xa71rHnP4DMdC6` | first40 | WARN (2, 0, S1) | WARN (2, 0, S1) | HIGH (2, 0) | HIGH (2, 0) |
| `Guq5svXeSGNZuacAekJYv6eJn57fYLzn4iYSmjKmYmbF` | first40 | OK (0, 0) | HIGH (6, 0, C3,C5,C6) | MEDIUM (0, 0) | NONE (0, 0) |
| `CvaLi2wdrjF3XQbYmT5xYuqGQ1sZMhxMHZuiAhKoiqZ6` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `J1LGC1H81xnWGLGvkq4LT4cb8hdi4r8Cm66zee33R3du` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `Br8rpXqR2YEHbX1BAoY9S6ea6ruCPTv5ZcjQ4XRBN7tV` | first40 | OK (0, 0) | INFO (5, 0, C3,C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `FEHZC5LUYusbN5sKDWKTFwFKSmkGCZfCoXdy5xSgsZks` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `FRTNeWzkR217o3ASTksjkcTERfEwNYP2bQbe9ypQ9x3K` | first40 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `1AAphRm6MZbvpMd1fa2jdsw5VucRTgh6HcwYsnakPVT` | indep50 | OK (0, 0) | INFO (1, 0, C3) | MEDIUM (0, 0) | NONE (0, 0) |
| `8VxVVmfi7STPu8WVuE1cUWRFLhkJzCmqQTyRCKe4sMrc` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `BXe3MSPaMYuKu8sPHtYdkjTqhLwEeheiVQBWdPMLXS2E` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `FZBC9J8o7i28udmgeNKQo61EbTyB5rkufHRNpXkAYEik` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `GLke7iqyB2z82phLpS3TNePpu1LcFGQjofeiQEmJcMsA` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `5b3MPv3EHeYZtvRmBa3KoZabR1BayKZpVSPwDb6EMPfF` | indep50 | OK (0, 0) | INFO (1, 0, C3) | INFO (0, 0) | NONE (0, 0) |
| `6mgQk4PGeGf5zHYoEihN8P8LnDzF5D4yZmxN61C1SSPb` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `CSykNBSerUKu52VtRECx4ik6HQ5jdxsqSsfzyYbtPp5X` | indep50 | OK (0, 0) | HIGH (2, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `2KBzUu7TYRN33TscvhWSCmVEiQxNDfCGFsEJo53357bd` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `7Z9TAZ7HevdYbvMCQNWsXuqWPfbcLKFfDQrqpHGp7mbH` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `4tWSgXr2ZptBzUBzqh9HhUutVRxN1Bs3jpbgt9JWaimQ` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `HTYwxumnCQ6y62SnNvVBwMCzdEdNsSBeLLo2T5mrYs4G` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `BZnkG7sFu3VsDLL8SawJdxPM4wc3G6Ui5KpVSbfdKQ4q` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `7TGQ1nFYabLTc7gpBZbySWERzAzNz8aoqspWsEEPdUY3` | indep50 | OK (0, 0) | INFO (5, 0, C3,C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `EdDNLpYNUbA1zkS86jj1raETnvZTNTUA9EYoS9afJzqi` | indep50 | OK (0, 0) | INFO (2, 0, C3) | MEDIUM (0, 0) | NONE (0, 0) |
| `AmJLDDa4NNcYY5fYJTx5dHwxBpZBF3GbMrRddb6vTJNQ` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `E1jfHMvLRf3sNXBaCGnjPmAtdudobJT6yqpAgTV5KHw1` | indep50 | OK (0, 0) | INFO (3, 0, C3) | MEDIUM (0, 0) | NONE (0, 0) |
| `EgHcowtUuh7XHB4CohGH4esAKN3z4z6DLYAR4Ci37g4D` | indep50 | OK (0, 0) | WARN (1, 0, C7) | MEDIUM (0, 0) | NONE (0, 0) |
| `hAYXYXotJZEj4uyDnSyyVk1XRt2xzB1FNchfG33F5Ks` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `4Kc19NgQBa4drPVE1vsS6pD8J3SnTj8XgMfu25FqiU4r` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `8NTSztJDyJP9wGPDZGTqWcLixTMhVJxaJdaBVXBipwLC` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `7K1DxKE638H43tzRg9rUCAhkhvDWZ8XLaDCgLAMCAcax` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `De5FNyHKwDF4RUnb2ekpyDtZLGcKBiDAUmVDZrHb5YN` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |
| `2zHx9rbqs4jib7PbJ8p51ZuibwVGMNwBcUGgpjj6jiz9` | indep50 | OK (0, 0) | INFO (1, 0, C3) | INFO (0, 0) | NONE (0, 0) |
| `5LataiaQHU6xhWkWMD4NVSACkHbec9wC1oK8bo42agSZ` | indep50 | OK (0, 0) | INFO (2, 0, C3) | MEDIUM (0, 0) | NONE (0, 0) |
| `7VMiWy7X5jN5cWNFz5QMRF16FggSamqe8c4wNLKtV6dW` | indep50 | OK (0, 0) | INFO (1, 0, C5) | MEDIUM (0, 0) | NONE (0, 0) |

## nonce 신호와 설정(C*) 신호 분리 (최종 신호 수, WARN 이상만 센다. INFO는 따로)

Tripwire: 멀티시그마다 `eng.signals()`의 최종 신호를 N1·N2·F1·A2·U1·S1·P(nonce)와 C*(설정)로 나눈다. nonce-guard는 모든 발견이 nonce·nonce 거래 신호라 nonce 열에만 넣었다. Overwatch는 원자료에 신호군 구분이 없어 뺐다.

| 도구 | nonce 신호 합 | nonce 경보 멀티시그 수 | nonce 신호 HIGH 이상 멀티시그 | 설정 신호 합 | 설정 경보 멀티시그 수 | 설정 신호 HIGH 이상 멀티시그 | 설정 INFO 합(이미 있는 한도·과거 사건) |
|---|---|---|---|---|---|---|---|
| Tripwire history=0 | 8 | 3 | 1 | 0 | 0 | 0 | 3 |
| Tripwire history=100 | 10 | 3 | 1 | 6 | 5 | 3 | 92 |
| nonce-guard (100건) | 9 | 3 | 3 | - | - | - | - |

## 이전 실행(공식+publicnode 프록시, 옛 규칙)과 nonce 코드가 달라진 멀티시그

| 멀티시그 | 표본 | 이전 h100 코드 | 이번 h100 코드 | 이번 nonce 신호 | 이전 등급 -> 이번 등급 |
|---|---|---|---|---|---|
| `2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88` | drift | N1,P,U1 | F1,N1,P,U1 | {'F1': 1, 'N1': 2, 'P': 1, 'U1': 2} | CRITICAL -> CRITICAL |
| `6mEY2i82Axh16G3T8WzcbXiAjpipp5WT5QqWdHs6SHiw` | first40 | C5,N1,P,S1 | C5,S1 | {'C5': 0, 'S1': 2} | HIGH -> WARN |
| `AZTvQJTWmH9Yn88hR8CQFfeF8xYkr1xa71rHnP4DMdC6` | first40 | N1,P,S1 | S1 | {'S1': 2} | HIGH -> WARN |

## nonce가 닫혀 결과가 바뀐 곳

없다. 이전 실행과 nonce 코드가 달라진 곳은 위 3개뿐이고, 원인은 닫힘이 아니라 publicnode가 nonce 계정의 서명 이력을 0건으로 답한 것이다(`compare_h100_explain.md` 4절). 그 nonce 4개는 모두 지금 존재한다.

상세 원인(멀티시그별 신호 설명, 한계): `compare_h100_explain.md`. 원문 경보: `compare_h100_explain.json`.
