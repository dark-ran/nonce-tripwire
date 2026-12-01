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

## multisigs seen in the newest Squads program transactions (activity-biased)

- run date: 2026-12-01 13:08 UTC, seed 1, RPC: public mainnet-beta (<=2 req/s)
- population: n/a (newest Squads program txs) Squads Multisig accounts (getProgramAccounts count at run time)
- scanned multisigs (>=2 members, scan finished): **40**; skipped (single member / error): 5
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

## Method and limits

- Detection uses getProgramAccounts on the System program (80-byte accounts, authority = member). Only live nonces are visible; closed ones are not.
- Member signature history (AuthorizeNonce/AdvanceNonce) and multisig history were NOT read here (history=0): A2, U1 and C-events cannot appear in this table.
- First table is uniform random over all Multisig accounts (mostly dormant/test); second table is biased to multisigs active right now and to the busiest ones.
- A WARN/HIGH here means a member key is the authority of a live nonce account; it was not investigated whether it is benign or spam.

## Analysis (written by hand from the tables above and eval/fp_detail_*.json; appended automatically by fp_sample.py)

Sampling
- Random sample: uniform random (seed 1) over the 161161 Multisig accounts counted by getProgramAccounts on 2026-12-01; 257 multisigs with >=2 members scanned. Only 8 of 257 had a transaction in the last 30 days, so this sample is mostly dormant/test accounts and says little about active treasuries.
- Active sample: NOT random. Method = read the 276 newest successful Squads program transactions (public RPC, <=2 req/s, newest first), collect distinct multisig addresses (72 found), scan them in discovery order until 40 were done (5 skipped: single member or error). Biased to multisigs busy at the time of the run (2026-12-01 about 13:08 UTC). Run inside `systemd-run --user --scope -p MemoryMax=2G`, exit code 0.
- Population size of the active sample is not defined (no count). No confidence interval was computed. With 0 hits in 257 the rule-of-three upper bound (95%) would be about 1.2%, but that is for the random sample only and is a calculation from the count, not a measured value.

Result
- Random sample: 257/257 OK, 0 multisigs with a member-held nonce.
- Active sample: 40 scanned, 38 OK, 2 HIGH (5%), 0 WARN, 0 CRITICAL.
- The 2 HIGH multisigs are `6mEY2i82Axh16G3T8WzcbXiAjpipp5WT5QqWdHs6SHiw` (2/4) and `AZTvQJTWmH9Yn88hR8CQFfeF8xYkr1xa71rHnP4DMdC6` (2/5). Both contain the same member `DNJGLJqV6kd43S2gepkbGFHi4mumdHeaiUb8AA6memqS` (mask 7, Vote right), which is the authority of 2 live nonce accounts (`3iEjjF8My2gckHxzZ5RCfWVfm8zWhsG9ENu1wTPzXo9o`, `FWGGpYPdh8EiBnCWbLGhNuYKYjtADs4P16BuPqHwLcRz`). Both nonces were created in ONE transaction (2026-11-11 19:51:12 UTC, signature 4wa1zupz...NAaNcD) in which that member itself is the only signer and the fee payer. Both multisigs: time_lock 0, config_authority none. Tripwire result for each: k=1, r=1 -> HIGH (codes N1, N2, P).
- Cause of HIGH: N1 (member = nonce authority) + N2 (member created it) + r=1 + time_lock 0.
- Is it benign? Estimate (not verified): a member creating nonces for its OWN key with its own payment looks like the key owner using durable nonces itself (e.g. an operations wallet or a bot), not the Drift pattern where an outside funder created nonces for other members. This was not confirmed with the owner. Under the rules as designed it is still HIGH, so it counts as a likely false positive of the HIGH rule: 2 of 40 active multisigs, both caused by one shared member key (one independent case, not two).
- Whitelist: running `--whitelist 3iEj...,FWGG...` would turn N1 into INFO (rules.py), not tested here.
- No sampled multisig had nonces held by an outside-funded member (F1) and none reached CRITICAL.

Limits
- Active sample is 40 multisigs and activity-biased; the 2 HIGH share one member key, so the effective number of independent cases is 1.
- history=0 in the 297 sample scans: A2/U1/C events were not read. Only the 2 HIGH multisigs were rescanned with history 30 (`eval/fp_detail_*.json`); that rescan shows no A2/U1 alert, only N1/N2/P.
- Only live nonces are visible; nonces closed before 2026-12-01 are not.
- No two-tool comparison (nonce-guard etc.) was run on these samples.
