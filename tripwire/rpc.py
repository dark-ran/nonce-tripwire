"""JSON-RPC client: rate limit (default 2 req/s), retry with backoff, on-disk cache for immutable calls."""
import hashlib, json, os, threading, time, urllib.request

DEFAULT_URL = "https://api.mainnet-beta.solana.com"
IMMUTABLE = {"getTransaction"}  # finalized transactions never change


class RPCError(Exception):
    pass


class RPC:
    def __init__(self, url=None, rate=2.0, retries=6, cache_dir=None, timeout=60):
        self.url = url or os.environ.get("TRIPWIRE_RPC", DEFAULT_URL)
        self.min_gap = 1.0 / min(rate, 2.0)  # hard cap: public RPC <= 2 req/s
        self.retries, self.timeout, self.cache_dir = retries, timeout, cache_dir
        self._last, self._lock, self.calls = 0.0, threading.Lock(), 0
        if cache_dir:
            os.makedirs(cache_dir, exist_ok=True)

    def _cpath(self, method, params):
        h = hashlib.sha256(json.dumps([self.url, method, params], sort_keys=True).encode()).hexdigest()
        return os.path.join(self.cache_dir, h + ".json")

    def call(self, method, params):
        cp = self._cpath(method, params) if self.cache_dir and method in IMMUTABLE else None
        if cp and os.path.exists(cp):
            return json.load(open(cp))
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        err = None
        for i in range(self.retries):
            with self._lock:
                wait = self.min_gap - (time.time() - self._last)
                if wait > 0:
                    time.sleep(wait)
                self._last = time.time()
            self.calls += 1
            try:
                req = urllib.request.Request(self.url, body, {"Content-Type": "application/json", "User-Agent": "nonce-tripwire"})
                out = json.loads(urllib.request.urlopen(req, timeout=self.timeout).read())
                if "error" in out:
                    code = out["error"].get("code")
                    if code in (-32005, 429):  # node busy / rate limited
                        raise RPCError(str(out["error"]))
                    raise RPCError("fatal:" + str(out["error"]))
                res = out.get("result")
                if cp and res is not None:
                    json.dump(res, open(cp, "w"))
                return res
            except RPCError as e:
                if str(e).startswith("fatal:"):
                    raise
                err = e
            except Exception as e:  # HTTP 429/5xx, timeouts
                err = e
            time.sleep(min(2 ** i, 30))
        raise RPCError(f"{method} failed after {self.retries} tries: {err}")

    # thin helpers
    def account(self, addr):
        v = self.call("getAccountInfo", [addr, {"encoding": "base64", "commitment": "confirmed"}])["value"]
        return v

    def signatures(self, addr, limit=1000, before=None, until=None):
        p = {"limit": limit}
        if before: p["before"] = before
        if until: p["until"] = until
        return self.call("getSignaturesForAddress", [addr, p])

    def tx(self, sig):
        try: return self.call("getTransaction", [sig, {"encoding": "json", "maxSupportedTransactionVersion": 0}])
        except RPCError as e:
            if 'not supported by the requesting client' in str(e): return None  # shortcut: tx version >0 (-32015) is skipped, not decoded; revisit if v1 txs matter
            raise

    def nonces_by_authority(self, authority):
        """Exact live-nonce lookup: System-owned 80-byte accounts whose authority field (offset 8) == key."""
        return self.call("getProgramAccounts", ["11111111111111111111111111111111", {"encoding": "base64", "filters": [
            {"dataSize": 80}, {"memcmp": {"offset": 8, "bytes": authority}}]}])
