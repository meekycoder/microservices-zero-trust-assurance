import os, json, hmac, hashlib, base64, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
MODE = os.getenv("ASSURANCE_MODE", "baseline")
SEC = b"secret123" if MODE == "baseline" else os.getenv("JWT_SECRET", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08").encode()
KEY = os.getenv("INTERNAL_SVC_TOKEN", "zt-internal-hmac-key-2026")
def vjwt(h):
    if not h.startswith("Bearer "): return None
    p = h.split(" ", 1)[1].split(".")
    if len(p) != 3: return None
    e = base64.urlsafe_b64encode(hmac.new(SEC, f"{p[0]}.{p[1]}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    if not hmac.compare_digest(p[2], e): return None
    return json.loads(base64.urlsafe_b64decode(p[1] + "=" * (-len(p[1]) % 4)))
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/api/ledger": self.send_response(404); self.end_headers(); return
        if MODE == "baseline":
            if self.headers.get("X-User-Role", "user") != "admin": self.send_response(403); self.end_headers(); self.wfile.write(b"{\"error\": \"admin required\"}"); return
            req = urllib.request.Request("http://172.29.10.30:8002/records")
        else:
            c = vjwt(self.headers.get("Authorization", ""))
            if not c or c.get("role") != "admin": self.send_response(403); self.end_headers(); self.wfile.write(b"{\"error\": \"valid admin JWT required\"}"); return
            req = urllib.request.Request("http://172.29.10.30:8002/records", headers={"X-Service-Token": KEY, "X-Verified-Role": c["role"]})
        with urllib.request.urlopen(req, timeout=3) as r:
            self.send_response(200); self.end_headers(); self.wfile.write(r.read())
HTTPServer(("0.0.0.0", 8000), H).serve_forever()
