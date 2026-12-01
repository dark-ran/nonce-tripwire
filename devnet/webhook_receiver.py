"""Local webhook receiver for the alert demo: appends every POST (with receive time) to a jsonl file; exits after --max posts or --timeout s."""
import argparse, http.server, json, threading, time
ap = argparse.ArgumentParser(); ap.add_argument('--port', type=int, default=18787); ap.add_argument('--out', default='webhook_received.jsonl')
ap.add_argument('--max', type=int, default=2); ap.add_argument('--timeout', type=float, default=300); a = ap.parse_args()
n = 0
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(s):
        global n
        body = s.rfile.read(int(s.headers.get('Content-Length', 0)))
        rec = {'received_ms': int(time.time() * 1000), 'path': s.path, 'user_agent': s.headers.get('User-Agent'), 'body': json.loads(body)}
        open(a.out, 'a').write(json.dumps(rec, ensure_ascii=False) + '\n'); n += 1
        s.send_response(200); s.end_headers(); s.wfile.write(b'ok')
        if n >= a.max: threading.Thread(target=srv.shutdown).start()
    def log_message(s, *x): pass
srv = http.server.HTTPServer(('127.0.0.1', a.port), H)
t = threading.Timer(a.timeout, srv.shutdown); t.daemon = True; t.start()  # daemon: must not keep the process alive after --max posts
srv.serve_forever(); srv.server_close()
