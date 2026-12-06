import os, json, hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
MODE = os.getenv("ASSURANCE_MODE", "baseline")
KEY = os.getenv("INTERNAL_SVC_TOKEN", "zt-internal-hmac-key-2026")
REC = {"vault_balance_eur": 450000, "swift_routing": "ENABLED", "audit_status": "ACTIVE", "classification": "RESTRICTED-LEDGER"}
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if MODE == "hardened":
            if not hmac.compare_digest(self.headers.get("X-Service-Token", ""), KEY) or self.headers.get("X-Verified-Role", "") != "admin":
                self.send_response(403); self.end_headers(); self.wfile.write(b"{\"error\": \"Zero-Trust policy denied\"}"); return
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps({"records": REC}).encode())
HTTPServer(("0.0.0.0", 8002), H).serve_forever()
