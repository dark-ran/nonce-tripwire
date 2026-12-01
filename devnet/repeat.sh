#!/bin/bash
# 3 repetitions, each on a NEW multisig: extra (controlled, time_lock 0), timelock controlled, timelock plain. Needs the local validator on :8899.
cd "$(dirname "$0")"; export RPC=http://127.0.0.1:8899
for n in 1 2 3; do
  for t in "extra" "timelock controlled" "timelock plain"; do
    RUN=$n npx tsx run.ts $t > "runs_$(echo $t | tr ' ' _)_$n.out" 2>&1; echo "run $n $t exit $?"
  done
done
