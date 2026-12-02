#!/bin/bash
# rescan only the 3 h0 rows whose rows were removed from compare_tripwire_raw.jsonl (resumable script does just the missing ones)
cd "$(dirname "$0")/.."
python3 eval/rl_proxy.py 18903 2> eval/rl_proxy_h0_three.log & P=$!
sleep 1
systemd-run --user --scope -p MemoryMax=3G python3 eval/run_tripwire_sample.py http://127.0.0.1:18903 > eval/run_h0_three.log 2>&1; rc=$?
kill $P
echo "exit=$rc"; tail -n 3 eval/run_h0_three.log
