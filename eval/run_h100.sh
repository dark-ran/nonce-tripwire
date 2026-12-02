#!/bin/bash
cd "$(dirname "$0")/.."
python3 eval/rl_proxy.py 18901 2> eval/rl_proxy_h100.log & P=$!
sleep 1
systemd-run --user --scope -p MemoryMax=3G python3 eval/run_tripwire_sample_h100.py http://127.0.0.1:18901 > eval/run_h100.log 2>&1; rc=$?
curl -s http://127.0.0.1:18901/ > eval/rl_proxy_stats_h100.json
kill $P
echo "exit=$rc"; tail -n 2 eval/run_h100.log
