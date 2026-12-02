"""Run solana-nonce-guard (scan, as built) over the same 90 multisigs as the Tripwire false-positive samples (+ the Drift multisig)
through eval/rl_proxy.py (<=1.8 req/s). Failures are recorded as failures. Output: eval/compare_nonceguard_raw.jsonl (append, resumable).
usage: python3 eval/run_nonceguard_sample.py PROXY_URL"""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
# 공개 저장소: comparison/repos/ (comparison/RESULT.md의 URL@커밋으로 받아 빌드), 작업 폴더에서만: ../검증_Tripwire/repos/
_REL = ("repos", "solana-nonce-guard", "target", "release", "solana-nonce-guard")
BIN = next((p for p in (os.path.join(ROOT, "comparison", *_REL), os.path.join(ROOT, "..", "검증_Tripwire", *_REL)) if os.path.exists(p)), os.path.join(ROOT, "comparison", *_REL))
OUT = os.path.join(HERE, "compare_nonceguard_raw.jsonl")
DRIFT = "2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88"


def sample():
    rows = [("drift", DRIFT)]
    for tag, f in (("first40", "fp_runs_active.jsonl"), ("indep50", "fp_runs_indep.jsonl")):
        rows += [(tag, r["multisig"]) for r in map(json.loads, open(os.path.join(HERE, f))) if "level" in r]
    return rows


if __name__ == "__main__":
    done = {json.loads(l)["multisig"] for l in open(OUT)} if os.path.exists(OUT) else set()
    for tag, addr in sample():
        if addr in done: continue
        t0 = time.time()
        try:
            p = subprocess.run([BIN, "scan", "--multisig", addr, "--rpc", sys.argv[1], "--format", "json"], capture_output=True, text=True, timeout=1800)
            err = p.stderr.replace("\x1b", "")
            row = {"set": tag, "multisig": addr, "exit": p.returncode, "secs": round(time.time() - t0), "tx_fetch_warnings": err.count("failed to fetch tx"), "stderr_tail": err.strip().splitlines()[-1][:200] if err.strip() else ""}
            try: rep = json.loads(p.stdout); row.update(ok=True, risk=rep["risk_level"], nonce_findings=len(rep["nonce_findings"]), nonce_critical=sum(1 for n in rep["nonce_findings"] if n["risk"] == "critical"), tx_findings=len(rep["tx_findings"]), tx_critical=sum(1 for n in rep["tx_findings"] if n["risk"] == "critical"), threshold=rep["threshold"], signers=len(rep["signers"]))
            except Exception: row.update(ok=False, error=(p.stderr or p.stdout)[-300:])
        except subprocess.TimeoutExpired: row = {"set": tag, "multisig": addr, "ok": False, "error": "timeout 1800s", "secs": 1800}
        open(OUT, "a").write(json.dumps(row, ensure_ascii=False) + "\n"); print(addr, row.get("risk", "FAIL"), row["secs"], flush=True)
