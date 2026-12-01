#!/bin/bash
cd "$(dirname "$0")/.."
python3 eval/rl_proxy.py 18900 2> eval/rl_proxy_ng.log & P=$!
sleep 1
python3 eval/run_nonceguard_sample.py http://127.0.0.1:18900; rc=$?
curl -s http://127.0.0.1:18900/ > eval/rl_proxy_stats_ng.json
kill $P; sleep 1; ss -ltn | grep -c ':18900 ' || true
echo "nonceguard exit=$rc"; cat eval/rl_proxy_stats_ng.json
