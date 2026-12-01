### extra (controlled, time_lock 0)
| 시험 | 1회 | 2회 | 3회 |
|---|---|---|---|
| A1 | NotSupportedForControlled (6020) | NotSupportedForControlled (6020) | NotSupportedForControlled (6020) |
| A2-1 | OK | OK | OK |
| A2-2 | OK | OK | OK |
| b1 | NotAMember (6005) | NotAMember (6005) | NotAMember (6005) |
| b1c | StaleProposal (6007) | StaleProposal (6007) | StaleProposal (6007) |
| b2 | NotAMember (6005) | NotAMember (6005) | NotAMember (6005) |
| b2c | OK | OK | OK |
| c | OK | OK | OK |
| scan | exit 3 CRITICAL k=2 r=0 | exit 3 CRITICAL k=2 r=0 | exit 3 CRITICAL k=2 r=0 |

### timelock controlled
| 시험 | 1회 | 2회 | 3회 |
|---|---|---|---|
| a 시간잠금 중 공격자 m1 execute | TimeLockNotReleased (6021) [t+9s, time_lock 60] | TimeLockNotReleased (6021) [t+9s, time_lock 60] | TimeLockNotReleased (6021) [t+9s, time_lock 60] |
| b 취소 후 m1 execute | InvalidProposalStatus (6008) [t+1s, time_lock 60] | InvalidProposalStatus (6008) [t+1s, time_lock 60] | InvalidProposalStatus (6008) [t+1s, time_lock 60] |
| d time_lock 0으로 낮춘 뒤 P5 execute(창 안) | OK [t+3s, time_lock 0] | OK [t+3s, time_lock 0] | OK [t+3s, time_lock 0] |
| b 취소 투표(m2,e4,상태) | ['OK', 'OK', 'Cancelled'] | ['OK', 'OK', 'Cancelled'] | ['OK', 'OK', 'Cancelled'] |
| Active 제안에 proposalCancel | InvalidProposalStatus (6008) | InvalidProposalStatus (6008) | InvalidProposalStatus (6008) |
| c 교체 뒤 제거된 m1 execute | NotAMember (6005) [t+191s, time_lock 60] | NotAMember (6005) [t+186s, time_lock 60] | NotAMember (6005) [t+173s, time_lock 60] |
| c 교체 뒤 정상 m2 execute | OK [t+192s, time_lock 60] | OK [t+188s, time_lock 60] | OK [t+174s, time_lock 60] |
| d time_lock 올린 직후 이미 Approved였던 제안 execute(올린 시간 전) | TimeLockNotReleased (6021) [t+62s, time_lock 100] | TimeLockNotReleased (6021) [t+62s, time_lock 100] | TimeLockNotReleased (6021) [t+62s, time_lock 100] |
| d 올린 시간 경과 뒤 같은 제안 execute | OK [t+101s, time_lock 100] | OK [t+101s, time_lock 100] | OK [t+101s, time_lock 100] |
| 대조 P1 시간잠금 뒤 execute | OK [t+197s, time_lock 60] | OK [t+192s, time_lock 60] | OK [t+179s, time_lock 60] |
| 대조 취소된 P2 시간잠금 뒤 execute | InvalidProposalStatus (6008) [t+184s, time_lock 60] | InvalidProposalStatus (6008) [t+180s, time_lock 60] | InvalidProposalStatus (6008) [t+166s, time_lock 60] |
| setup P1~P4(공격자 사전서명 2건씩, 결과·상태) | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved |
| tripwire scan | exit 3 CRITICAL {'k': 2, 'r': 0} | exit 3 CRITICAL {'k': 2, 'r': 0} | exit 3 CRITICAL {'k': 2, 'r': 0} |

### timelock plain
| 시험 | 1회 | 2회 | 3회 |
|---|---|---|---|
| a 시간잠금 중 공격자 m1 execute | TimeLockNotReleased (6021) [t+6s, time_lock 60] | TimeLockNotReleased (6021) [t+7s, time_lock 60] | TimeLockNotReleased (6021) [t+7s, time_lock 60] |
| b 취소 후 m1 execute | InvalidProposalStatus (6008) [t+0s, time_lock 60] | InvalidProposalStatus (6008) [t+0s, time_lock 60] | InvalidProposalStatus (6008) [t+1s, time_lock 60] |
| b 취소 투표(m2,e4,상태) | ['OK', 'OK', 'Cancelled'] | ['OK', 'OK', 'Cancelled'] | ['OK', 'OK', 'Cancelled'] |
| Active 제안에 proposalCancel | InvalidProposalStatus (6008) | InvalidProposalStatus (6008) | InvalidProposalStatus (6008) |
| c 교체 뒤 제거된 m1 execute | NotAMember (6005) [t+198s, time_lock 60] | NotAMember (6005) [t+204s, time_lock 60] | NotAMember (6005) [t+223s, time_lock 60] |
| c 교체 뒤 정상 m2 execute | OK [t+198s, time_lock 60] | OK [t+205s, time_lock 60] | OK [t+223s, time_lock 60] |
| d time_lock 올린 직후 이미 Approved였던 제안 execute(올린 시간 전) | TimeLockNotReleased (6021) [t+65s, time_lock 130] | TimeLockNotReleased (6021) [t+64s, time_lock 130] | TimeLockNotReleased (6021) [t+65s, time_lock 130] |
| d 올린 시간 경과 뒤 같은 제안 execute | OK [t+132s, time_lock 130] | OK [t+131s, time_lock 130] | OK [t+132s, time_lock 130] |
| 대조 P1 시간잠금 뒤 execute | OK [t+204s, time_lock 60] | OK [t+211s, time_lock 60] | OK [t+229s, time_lock 60] |
| 대조 취소된 P2 시간잠금 뒤 execute | InvalidProposalStatus (6008) [t+195s, time_lock 60] | InvalidProposalStatus (6008) [t+202s, time_lock 60] | InvalidProposalStatus (6008) [t+220s, time_lock 60] |
| setup P1~P4(공격자 사전서명 2건씩, 결과·상태) | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved | OK/OK/Approved; OK/OK/Approved; OK/OK/Approved; OK/OK/Approved |
| tripwire scan | exit 3 CRITICAL {'k': 2, 'r': 0} | exit 3 CRITICAL {'k': 2, 'r': 0} | exit 3 CRITICAL {'k': 2, 'r': 0} |
