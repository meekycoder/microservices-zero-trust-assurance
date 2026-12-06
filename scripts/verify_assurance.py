import subprocess, json, datetime, hmac, hashlib, base64, urllib.request, urllib.error

def sh(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()

def req(url, hdrs=None, data=None):
    r = urllib.request.Request(url, headers=hdrs or {}, data=data)
    try:
        with urllib.request.urlopen(r, timeout=3) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

checks = []
for svc in ["api-gateway", "auth-service", "ledger-service"]:
    _, ro = sh(["docker", "inspect", "-f", "{{.HostConfig.ReadonlyRootfs}}", svc])
    _, cd = sh(["docker", "inspect", "-f", "{{.HostConfig.CapDrop}}", svc])
    _, uid = sh(["docker", "exec", svc, "id", "-u"])
    checks.append({"control": f"CIS-Docker: {svc} Read-Only RootFS + Drop ALL Caps + Non-Root UID", "expected": "true | [ALL] | 10001", "actual": f"{ro} | {cd} | {uid}", "pass": ro == "true" and cd == "[ALL]" and uid == "10001"})

st1, b1 = req("http://127.0.0.1:8000/api/ledger", {"X-User-Role": "admin"})
checks.append({"control": "Zero-Trust Gateway: Spoofed X-User-Role Header Blocked", "expected": "HTTP 403", "actual": f"HTTP {st1} | {b1}", "pass": st1 == 403})

st2, b2 = req("http://127.0.0.1:8001/token", data=b"{\"username\":\"attacker\",\"role\":\"admin\"}")
issued_role = json.loads(b2).get("role") if st2 == 200 else "err"
checks.append({"control": "Zero-Trust Auth: Self-Asserted Admin Privilege Escalation Blocked", "expected": "role=user", "actual": f"role={issued_role}", "pass": issued_role == "user"})

_, forged = req("http://127.0.0.1:8001/token", data=b"{\"username\":\"attacker\"}")
st3, b3 = req("http://127.0.0.1:8000/api/ledger", {"Authorization": "Bearer " + json.loads(forged)["token"]})
checks.append({"control": "Zero-Trust RBAC: Non-Admin Valid JWT Denied at Gateway", "expected": "HTTP 403", "actual": f"HTTP {st3} | {b3}", "pass": st3 == 403})

py_probe = "import urllib.request, urllib.error\ntry: urllib.request.urlopen('http://172.29.10.30:8002/records')\nexcept urllib.error.HTTPError as e: print(e.code, e.read().decode())"
_, out4 = sh(["docker", "exec", "auth-service", "python3", "-c", py_probe])
checks.append({"control": "East-West Microsegmentation: Unauthenticated Lateral Ledger Read Blocked", "expected": "403 Zero-Trust policy denied", "actual": out4, "pass": "403" in out4})

sec = b"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"  # local testbed fixture
b64 = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
h, d = b64(b"{\"alg\":\"HS256\",\"typ\":\"JWT\"}"), b64(b"{\"sub\":\"auditor\",\"role\":\"admin\"}")
adm_tok = f"{h}.{d}.{b64(hmac.new(sec, f"{h}.{d}".encode(), hashlib.sha256).digest())}"
st5, b5 = req("http://127.0.0.1:8000/api/ledger", {"Authorization": f"Bearer {adm_tok}"})
checks.append({"control": "Authorized Zero-Trust Flow: Valid Admin JWT + Internal HMAC Token", "expected": "HTTP 200 with vault_balance_eur", "actual": f"HTTP {st5} | {b5}", "pass": st5 == 200 and "450000" in b5})

rep = {"timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "overall_status": "PASS" if all(c["pass"] for c in checks) else "FAIL", "checks": checks}
print(json.dumps(rep, indent=2))
open("evidence/phase3_assurance_report.json", "w").write(json.dumps(rep, indent=2) + "\n")
