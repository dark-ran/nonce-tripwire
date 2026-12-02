#!/bin/bash
# starts the rate-limited proxy, runs nonce-guard and the Overwatch harness over the sample in parallel (they share the proxy's global limit), kills the proxy by PID.
cd "$(dirname "$0")/.."
CMP=comparison; [ -d "$CMP/harness" ] || CMP=../검증_Tripwire  # 공개 저장소: comparison/, 작업 폴더에서만: ../검증_Tripwire
python3 eval/rl_proxy.py 18900 2> eval/rl_proxy.log & P=$!
sleep 1
(cd $CMP/harness && RPC=http://127.0.0.1:18900 npx tsx overwatch_sample.ts > ../out/overwatch_sample_run.log 2>&1; echo "overwatch exit=$?" >> ../out/overwatch_sample_run.log) & O=$!
python3 eval/run_nonceguard_sample.py http://127.0.0.1:18900; rc=$?
wait $O
curl -s http://127.0.0.1:18900/ > eval/rl_proxy_stats.json
kill $P; sleep 1; ss -ltn | grep -c ':18900 ' || true
echo "nonceguard exit=$rc"; tail -n 1 $CMP/out/overwatch_sample_run.log; cat eval/rl_proxy_stats.json
