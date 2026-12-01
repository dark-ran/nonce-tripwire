#!/bin/bash
# Re-run of the time_lock tests only (3 repetitions, each on a NEW multisig). Needs the local validator on :8899.
cd "$(dirname "$0")"; export RPC=http://127.0.0.1:8899
for n in 1 2 3; do
  for t in controlled plain; do
    RUN=$n npx tsx run.ts timelock $t > "runs_timelock_${t}_$n.out" 2>&1; echo "run $n timelock $t exit $?"
  done
done
