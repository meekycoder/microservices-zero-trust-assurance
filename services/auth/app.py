import os, json, hmac, hashlib, base64
from http.server import BaseHTTPRequestHandler, HTTPServer
MODE = os.getenv("ASSURANCE_MODE", "baseline")
SECRET = b"secret123" if MODE == "baseline" else os.getenv("JWT_SECRET", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08").encode()
def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def sign_jwt(p):
    h = b64e(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    d = b64e(json.dumps(p).encode())
    s = b64e(hmac.new(SECRET, f"{h}.{d}".encode(), hashlib.sha256).digest())
    return f"{h}.{d}.{s}"
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        b = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or "{}")
        u = b.get("username", "analyst")
        r = "user" if MODE == "hardened" else b.get("role", "user")
        self.send_response(200); self.end_headers()
        self.wfile.write(json.dumps({"token": sign_jwt({"sub": u, "role": r}), "role": r}).encode())
HTTPServer(("0.0.0.0", 8001), H).serve_forever()
