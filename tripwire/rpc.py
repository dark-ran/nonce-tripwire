"""JSON-RPC client: rate limit (default 2 req/s), retry with backoff, on-disk cache for immutable calls."""
import hashlib, http.client, json, os, re, socket, sys, threading, time, urllib.error, urllib.request
from urllib.parse import urlsplit

DEFAULT_URL = "https://api.mainnet-beta.solana.com"
IMMUTABLE = {"getTransaction"}  # finalized transactions never change


class RPCError(Exception):
    pass


class RPCConnectError(RPCError):
    """The RPC host cannot be reached at all (refused, DNS failure, no route): not worth the long retry/backoff meant for 429/5xx."""


CALL_BUDGET = 90  # seconds of cumulative time (requests + backoff) one call() may use before it gives up
CONNECT_TRIES = 3  # attempts before "RPC connection failed"; each failed attempt waits 1 s


def _tx_hash(res): return hashlib.sha256(json.dumps(res, sort_keys=True).encode()).hexdigest()  # whole result: message AND meta (balances, inner instructions) are what the events are built from


def _is_tx(res):
    try: res['transaction']['message'], res['transaction']['signatures'][0]; return True
    except Exception: return False


class RPC:
    def __init__(self, url=None, rate=2.0, retries=6, cache_dir=None, timeout=60):
        self.url = url or os.environ.get("TRIPWIRE_RPC") or DEFAULT_URL  # empty env var = unset
        if re.search(r'[\s\x00-\x1f\x7f]', self.url): raise RPCError('RPC URL이 올바르지 않음: 공백·제어문자가 있다 (RPC URL contains whitespace or control characters)')  # no URL in the message: it may hold an API key
        if rate > 2 and self.url == DEFAULT_URL:  # the public endpoint: never above 2 req/s; a private RPC (own URL / TRIPWIRE_RPC) may go higher
            print('tripwire: warning: --rate above 2 is not allowed on the public RPC; using 2 req/s', file=sys.stderr); rate = 2.0
        self.min_gap = 1.0 / rate
        self.retries, self.timeout, self.cache_dir = retries, timeout, cache_dir
        self.budget = CALL_BUDGET
        self._last, self._lock, self.calls = float('-inf'), threading.Lock(), 0  # monotonic clock: a wall-clock jump must not stall or burst the rate limit
        if cache_dir:
            try: os.makedirs(cache_dir, mode=0o700, exist_ok=True)
            except OSError as e:
                print(f'tripwire: warning: cache directory unusable ({type(e).__name__}), running without cache', file=sys.stderr); self.cache_dir = None

    def check_connect(self, timeout=5):
        """Fast reachability probe (TCP connect only): raises RPCConnectError instead of letting the first call hang for a minute."""
        u = urlsplit(self.url)
        if u.scheme not in ('http', 'https') or not u.hostname: raise RPCConnectError(f'RPC URL must be http(s)://host (got scheme {u.scheme!r})')
        if urllib.request.getproxies().get(u.scheme) and not urllib.request.proxy_bypass(u.hostname): return  # via http(s)_proxy: a direct TCP probe would fail or bypass the proxy
        try: socket.create_connection((u.hostname, u.port or (443 if u.scheme == 'https' else 80)), timeout=timeout).close()
        except OSError as e: raise RPCConnectError(f'RPC 연결 실패 (RPC connection failed): {u.hostname} ({type(e).__name__})')

    def _cpath(self, method, params):  # no URL in the key: finalized transactions are the same on every RPC
        h = hashlib.sha256(json.dumps([method, params], sort_keys=True).encode()).hexdigest()
        return os.path.join(self.cache_dir, h + ".json")

    def call(self, method, params):
        cp = self._cpath(method, params) if self.cache_dir and method in IMMUTABLE else None
        if cp and os.path.exists(cp):
            try:
                with open(cp) as f: c = json.load(f)
                res = c['result']; tx = res['transaction']  # stored as {result, tx_sha256}; a bare/legacy file has no hash to check and is refetched
                if tx['signatures'][0] == params[0] and c['tx_sha256'] == _tx_hash(res): return res
            except Exception: pass  # broken/partial/tampered cache file (any shape): ignore and refetch
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        err, conn_fails, t0 = None, 0, time.monotonic()
        for i in range(self.retries):
            left = self.budget - (time.monotonic() - t0)
            if i and left <= 0: err = f'time budget {self.budget}s exceeded'; break
            with self._lock:
                wait = self.min_gap - (time.monotonic() - self._last)
                if wait > 0:
                    time.sleep(wait)
                self._last = time.monotonic()
            self.calls += 1
            try:
                req = urllib.request.Request(self.url, body, {"Content-Type": "application/json", "User-Agent": "nonce-tripwire"})
                out = json.loads(urllib.request.urlopen(req, timeout=max(1, min(self.timeout, left))).read())
                if "error" in out:
                    code = out["error"].get("code")
                    if code in (-32005, 429):  # node busy / rate limited
                        raise RPCError(str(out["error"]))
                    raise RPCError("fatal:" + str(out["error"]))
                res = out.get("result")
                if cp and res is not None:
                    tmp = f"{cp}.{os.getpid()}.{threading.get_ident()}.tmp"
                    try:
                        with open(tmp, "w") as f: json.dump({'result': res, 'tx_sha256': _tx_hash(res)} if _is_tx(res) else res, f)
                        os.replace(tmp, cp)  # atomic: readers never see a half-written file
                    except OSError: pass  # cache is optional: a full disk must not fail the call
                return res
            except RPCError as e:
                if str(e).startswith("fatal:"):
                    raise
                err, conn_fails = e, 0
            except urllib.error.HTTPError as e:
                if 400 <= e.code < 500 and e.code != 429: raise RPCError(f'{method}: HTTP {e.code}')  # client error: retrying cannot help
                err, conn_fails = e, 0  # 429/5xx: normal backoff
            except (urllib.error.URLError, ConnectionError, socket.gaierror) as e:  # refused / DNS / unreachable (timeouts are OSError, not URLError-only: keep retrying those)
                err = e
                if isinstance(getattr(e, 'reason', e), socket.timeout): conn_fails = 0
                else:
                    conn_fails += 1
                    if conn_fails >= CONNECT_TRIES: raise RPCConnectError(f'RPC 연결 실패 (RPC connection failed): {urlsplit(self.url).hostname} ({type(getattr(e, "reason", e)).__name__})')
                    if i < self.retries - 1: time.sleep(min(1, max(0, left)))
                    continue
            except http.client.InvalidURL: raise RPCError('RPC URL이 올바르지 않음 (invalid RPC URL)')  # retrying cannot help; no URL in the message
            except Exception as e:  # timeouts, bad JSON
                err, conn_fails = e, 0
            if i < self.retries - 1: time.sleep(max(0, min(2 ** i, 30, left)))  # no pause after the last attempt
        raise RPCError(f"{method} failed after {self.retries} tries: {err}")

    # thin helpers
    def account(self, addr):
        r = self.call("getAccountInfo", [addr, {"encoding": "base64", "commitment": "confirmed"}])
        return r.get("value") if isinstance(r, dict) else None  # result null / no such account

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
