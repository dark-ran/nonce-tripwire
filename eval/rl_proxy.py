"""Rate-limited JSON-RPC forwarding proxy for running third-party tools against the public mainnet RPC.
All clients share per-upstream limits (<= 1.8 req/s each, official + publicnode). Upstream 429/5xx are retried with backoff here, so a tool that has no
retry logic still sees the real answer; every upstream attempt is counted in stats and logged. getTransaction is cached on disk.
usage: python3 eval/rl_proxy.py PORT   (stop with kill PID; stats printed to stderr every 200 calls)"""
import hashlib, http.server, json, os, sys, threading, time, urllib.request
UPS = os.environ.get("UPSTREAM", "https://api.mainnet-beta.solana.com,https://solana-rpc.publicnode.com").split(",")
GAP = 1 / 1.8  # per upstream; each public endpoint stays <= 1.8 req/s
SLOTS = [{"url": u, "lock": threading.Lock(), "last": 0.0} for u in UPS]
PICK = threading.Lock()
CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".cache", "proxy")
os.makedirs(CACHE, exist_ok=True)
STATS = {"client_calls": 0, "upstream_attempts": 0, "upstream_429_or_5xx": 0, "cache_hits": 0, "gave_up": 0}


HISTORY = {'getSignaturesForAddress', 'getTransaction'}  # publicnode returns partial/empty history for these: official only; current-state calls use both upstreams


def upstream(body, method=None):
    for i in range(8):
        pool = SLOTS if (i == 0 and method not in HISTORY) or not SLOTS[1:] else SLOTS[:1]  # after any failure fall back to the first (archive) upstream
        with PICK: s = min(pool, key=lambda x: x["last"]); s["last"] = max(s["last"], time.time() - GAP) + GAP  # reserve the earliest free upstream
        with s["lock"]:  # per-upstream lock keeps each endpoint under its own limit
            time.sleep(max(0, s["last"] - time.time()))
        UP = s["url"]
        STATS["upstream_attempts"] += 1
        try:
            req = urllib.request.Request(UP, body, {"Content-Type": "application/json", "User-Agent": "rl-proxy"})
            out = urllib.request.urlopen(req, timeout=120).read()
            j = json.loads(out)
            if j.get("error", {}).get("code") in (-32005, 429, -32020): raise RuntimeError("busy or history not on this node")  # publicnode is not an archive node
            return out
        except Exception:
            STATS["upstream_429_or_5xx"] += 1; time.sleep(min(2 ** i, 30))
    STATS["gave_up"] += 1
    return json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": 429, "message": "proxy gave up after 8 upstream tries"}}).encode()


class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])); STATS["client_calls"] += 1
        try: m = json.loads(body).get("method")
        except Exception: m = None
        cp = os.path.join(CACHE, hashlib.sha256(body).hexdigest() + ".json") if m == "getTransaction" else None
        if cp and os.path.exists(cp): out = open(cp, "rb").read(); STATS["cache_hits"] += 1
        else:
            out = upstream(body, m)
            if cp and b'"result":null' not in out and b'"error"' not in out: open(cp, "wb").write(out)
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
        if STATS["client_calls"] % 200 == 0: print(json.dumps(STATS), file=sys.stderr, flush=True)
    def do_GET(self):
        out = json.dumps(STATS).encode(); self.send_response(200); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
