#!/bin/bash
# h100 re-run through the rate-limit proxy: official + publicnode for current-state calls, official only for getSignaturesForAddress/getTransaction (see rl_proxy.py)
cd "$(dirname "$0")/.."
python3 eval/rl_proxy.py 18902 2> eval/rl_proxy_h100_official.log & P=$!
sleep 1
systemd-run --user --scope -p MemoryMax=3G python3 eval/run_tripwire_sample_h100.py http://127.0.0.1:18902 > eval/run_h100_official.log 2>&1; rc=$?
rc=$rc
curl -s http://127.0.0.1:18902/ > eval/rl_proxy_stats_h100_official.json
kill $P
echo "exit=$rc"; tail -n 2 eval/run_h100_official.log
