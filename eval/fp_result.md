# False-positive measurement (mainnet Squads v4, measured values only)

## random sample of ALL multisig accounts

- run date: 2026-12-01 12:11 UTC, seed 1, RPC: public mainnet-beta (<=2 req/s)
- population: 161161 Squads Multisig accounts (getProgramAccounts count at run time)
- scanned multisigs (>=2 members, scan finished): **257**; skipped (single member / error): not recorded
- active = at least one transaction in the last 30 days: 8 of 257

| posture | all scanned | active only |
|---|---|---|
| OK | 257 | 8 |
| INFO | 0 | 0 |
| WARN | 0 | 0 |
| HIGH | 0 | 0 |
| CRITICAL | 0 | 0 |

alert codes seen (multisigs): {}

time_lock==0 multisigs in sample: 255 of 257 (this is a state; it alone raises nothing)

Multisigs with any member-held nonce (details):

| multisig | level | threshold/members | k | codes | active |
|---|---|---|---|---|---|

## BEFORE (S1 도입 전; rules v2, no S1): multisigs seen in the newest Squads program transactions (activity-biased)

- run date: 2026-12-01 13:08 UTC, seed 1, RPC: public mainnet-beta (<=2 req/s)
- population: n/a (newest Squads program txs) Squads Multisig accounts (getProgramAccounts count at run time)
- scanned multisigs (>=2 members, scan finished): **40**; skipped (single member / error): 5 = single member 5 / error 0 (basis: `fp_active_run.log` has no `skip <address>` line; the log is not stored in the repository)
- active = at least one transaction in the last 30 days: 40 of 40

| posture | all scanned | active only |
|---|---|---|
| OK | 38 | 38 |
| INFO | 0 | 0 |
| WARN | 0 | 0 |
| HIGH | 2 | 2 |
| CRITICAL | 0 | 0 |

alert codes seen (multisigs): {'N1': 2, 'N2': 2, 'P': 2}

time_lock==0 multisigs in sample: 38 of 40 (this is a state; it alone raises nothing)

Multisigs with any member-held nonce (details):

| multisig | level | threshold/members | k | codes | active |
|---|---|---|---|---|---|
| 6mEY2i82Axh16G3T8WzcbXiAjpipp5WT5QqWdHs6SHiw | HIGH | 2/4 | 1 | N1,N2,P | True |
| AZTvQJTWmH9Yn88hR8CQFfeF8xYkr1xa71rHnP4DMdC6 | HIGH | 2/5 | 1 | N1,N2,P | True |

## AFTER (rules v2.1 with S1): the same multisigs re-scanned

- run date: 2026-12-01 13:27 UTC, seed 1, RPC: public mainnet-beta (<=2 req/s)
- population: n/a (newest Squads program txs; rescan = same addresses as the earlier run) Squads Multisig accounts (getProgramAccounts count at run time)
- scanned multisigs (>=2 members, scan finished): **40**; skipped (single member / error): 0
- active = at least one transaction in the last 30 days: 40 of 40

| posture | all scanned | active only |
|---|---|---|
| OK | 38 | 38 |
| INFO | 0 | 0 |
| WARN | 2 | 2 |
| HIGH | 0 | 0 |
| CRITICAL | 0 | 0 |

alert codes seen (multisigs): {'S1': 2}

time_lock==0 multisigs in sample: 38 of 40 (this is a state; it alone raises nothing)

Multisigs with any member-held nonce (details):

| multisig | level | threshold/members | k | codes | active |
|---|---|---|---|---|---|
| 6mEY2i82Axh16G3T8WzcbXiAjpipp5WT5QqWdHs6SHiw | WARN | 2/4 | 1 | S1 | True |
| AZTvQJTWmH9Yn88hR8CQFfeF8xYkr1xa71rHnP4DMdC6 | WARN | 2/5 | 1 | S1 | True |

## INDEPENDENT SAMPLE (rules v2.1 as is, none of these multisigs was scanned or used to tune a rule before)

- run date: 2026-12-01 14:55 UTC, seed 1, RPC: public mainnet-beta (<=2 req/s)
- population: n/a (newest Squads program txs, excluding every multisig of the earlier runs) Squads Multisig accounts (getProgramAccounts count at run time)
- scanned multisigs (>=2 members, scan finished): **50**; skipped (single member / error): 15 = single member 15 / error 0 (basis: the run log `fp_indep_run.log` has no `skip <address>` line, which the script prints for every error; single-member skips print nothing; the log is not stored in the repository)
- active = at least one transaction in the last 30 days: 50 of 50

| posture | all scanned | active only |
|---|---|---|
| OK | 50 | 50 |
| INFO | 0 | 0 |
| WARN | 0 | 0 |
| HIGH | 0 | 0 |
| CRITICAL | 0 | 0 |

alert codes seen (multisigs): {}

time_lock==0 multisigs in sample: 45 of 50 (this is a state; it alone raises nothing)

Multisigs with any member-held nonce (details):

| multisig | level | threshold/members | k | codes | active |
|---|---|---|---|---|---|

## Method and limits

- Detection uses getProgramAccounts on the System program (80-byte accounts, authority = member). Only live nonces are visible; closed ones are not.
- Member signature history (AuthorizeNonce/AdvanceNonce) and multisig history were NOT read here (history=0): A2, U1 and C-events cannot appear in this table.
- First table is uniform random over all Multisig accounts (mostly dormant/test); second table is biased to multisigs active right now and to the busiest ones.
- A WARN/HIGH here means a member key is the authority of a live nonce account; it was not investigated whether it is benign or spam.

## Analysis, S1 re-measurement, independent sample

See `eval/fp_analysis.md` (single copy; not repeated here). The Tripwire / nonce-guard / Overwatch comparison on 91 multisigs is `eval/compare_sample.md`.
