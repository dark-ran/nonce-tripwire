#!/bin/bash
cd "$(dirname "$0")/.."
python3 eval/rl_proxy.py 18902 2> eval/rl_proxy_explain.log & P=$!
sleep 1
systemd-run --user --scope -q -p MemoryMax=3G python3 eval/explain_h100.py http://127.0.0.1:18902 > eval/explain_h100.log 2>&1; rc=$?
kill $P; echo "exit=$rc"; tail -n 2 eval/explain_h100.log
