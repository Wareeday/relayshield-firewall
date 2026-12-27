#!/usr/bin/env python3
"""RelayShield screening HTTP service for Railway. Stdlib only.

POST /screen {"target": "...", "type": "mcp-server|url|wallet|email"}
Auth: Authorization: Bearer $SCREEN_API_KEY (required, fail closed if unset)
Wraps relayshield-screen 0.3.0 --json. Exit 0 unknown/no flags (never safe),
1 flagged BLOCK, 2 check did not run BLOCK, 3 quarantine REVIEW.
"""
import hmac, json, os, subprocess, time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_TYPES = {"mcp-server", "url", "wallet", "email"}
_hits = defaultdict(deque)

def decision(exit_code):
    return {0: ("ALLOW_UNKNOWN", 200), 1: ("BLOCK", 200),
            3: ("REVIEW", 200)}.get(exit_code, ("BLOCK_CHECK_NOT_RUN", 502))

def rate_ok(ip, now=None, limit=60):
    now = time.time() if now is None else now
    q = _hits[ip]
    while q and q[0] < now - 60:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True

def run_screen(target, typ):
    cmd = ["relayshield-screen", target, "--json"]
    if typ:
        cmd += ["--type", typ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    try:
        result = json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        result = {"detail": (p.stdout or p.stderr or "")[:1000]}
    return p.returncode, result

class H(BaseHTTPRequestHandler):
    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {"ok": True, "service": "relayshield-screen"})
        elif self.path == "/":
            self.send_json(200, {"service": "RelayShield Screen",
                "usage": "POST /screen with Bearer SCREEN_API_KEY, body target and optional type",
                "note": "Unknown means no flags found. It never means safe."})
        else:
            self.send_json(404, {"error": "not_found"})
    def do_POST(self):
        if self.path != "/screen":
            return self.send_json(404, {"error": "not_found"})
        key = os.environ.get("SCREEN_API_KEY", "")
        if not key:
            return self.send_json(503, {"decision": "BLOCK_CHECK_NOT_RUN",
                "error": "SCREEN_API_KEY is not configured"})
        auth = self.headers.get("authorization", "")
        if not hmac.compare_digest(auth, "Bearer " + key):
            return self.send_json(401, {"error": "unauthorized"})
        if not rate_ok(self.client_address[0]):
            return self.send_json(429, {"error": "rate_limited"})
        try:
            n = int(self.headers.get("content-length", "0"))
            if n <= 0 or n > 8192:
                raise ValueError("body size")
            data = json.loads(self.rfile.read(n))
            target = str(data["target"]).strip()
            typ = data.get("type")
            if not target or len(target) > 2048 or target.startswith("-"):
                raise ValueError("target")
            if typ is not None and typ not in ALLOWED_TYPES:
                raise ValueError("type")
        except Exception:
            return self.send_json(400, {"error": "invalid_request",
                "usage": {"target": "https://example.com/mcp", "type": "mcp-server"}})
        try:
            code, result = run_screen(target, typ)
        except Exception as e:
            return self.send_json(502, {"decision": "BLOCK_CHECK_NOT_RUN",
                "error": type(e).__name__})
        dec, http = decision(code)
        self.send_json(http, {"decision": dec, "exit_code": code,
            "target": target, "type": typ, "result": result,
            "note": "Unknown means no flags found. It never means safe."})
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
