# Experiment Walkthrough & Empirical Evidence

## Phase 1: Microservices Mesh Provisioning
- `api-gateway` (`172.29.10.10:8000` — North-South Ingress)
- `auth-service` (`172.29.10.20:8001` — Token Issuer)
- `ledger-service` (`172.29.10.30:8002` — Internal Restricted Data Store)

## Phase 2: Baseline Exploitation & Telemetry

### 1. North-South Header Spoofing (`phase2_header_spoof.txt`)
```text
HTTP/1.0 200 OK
Server: BaseHTTP/0.6 Python/3.12.16
Date: Sun, 06 Dec 2026 08:42:26 GMT

{"records": {"vault_balance_eur": 450000, "swift_routing": "ENABLED", "audit_status": "ACTIVE", "classification": "RESTRICTED-LEDGER"}}
```

### 2. Self-Asserted JWT Privilege Escalation (`phase2_jwt_privilege_escalation.txt`)
```text
{"token": "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJzdWIiOiAiYXR0YWNrZXIiLCAicm9sZSI6ICJhZG1pbiJ9.PmqeY1WLCB7UQXMld0i_T7CxlTMz94P3kCEpzHCYGZs", "role": "admin"}
```

### 3. East-West Unauthenticated Lateral Ledger Read (`phase2_lateral_ledger_read.txt`)
```text
{"records": {"vault_balance_eur": 450000, "swift_routing": "ENABLED", "audit_status": "ACTIVE", "classification": "RESTRICTED-LEDGER"}}
```

## Phase 3: Zero-Trust Hardening & Automated Assurance (`phase3_assurance_report.json`)
```json
{
  "timestamp_utc": "2026-12-06T08:45:11.772087+00:00",
  "overall_status": "PASS",
  "checks": [
    {
      "control": "CIS-Docker: api-gateway Read-Only RootFS + Drop ALL Caps + Non-Root UID",
      "expected": "true | [ALL] | 10001",
      "actual": "true | [ALL] | 10001",
      "pass": true
    },
    {
      "control": "CIS-Docker: auth-service Read-Only RootFS + Drop ALL Caps + Non-Root UID",
      "expected": "true | [ALL] | 10001",
      "actual": "true | [ALL] | 10001",
      "pass": true
    },
    {
      "control": "CIS-Docker: ledger-service Read-Only RootFS + Drop ALL Caps + Non-Root UID",
      "expected": "true | [ALL] | 10001",
      "actual": "true | [ALL] | 10001",
      "pass": true
    },
    {
      "control": "Zero-Trust Gateway: Spoofed X-User-Role Header Blocked",
      "expected": "HTTP 403",
      "actual": "HTTP 403 | {\"error\": \"valid admin JWT required\"}",
      "pass": true
    },
    {
      "control": "Zero-Trust Auth: Self-Asserted Admin Privilege Escalation Blocked",
      "expected": "role=user",
      "actual": "role=user",
      "pass": true
    },
    {
      "control": "Zero-Trust RBAC: Non-Admin Valid JWT Denied at Gateway",
      "expected": "HTTP 403",
      "actual": "HTTP 403 | {\"error\": \"valid admin JWT required\"}",
      "pass": true
    },
    {
      "control": "East-West Microsegmentation: Unauthenticated Lateral Ledger Read Blocked",
      "expected": "403 Zero-Trust policy denied",
      "actual": "403 {\"error\": \"Zero-Trust policy denied\"}",
      "pass": true
    },
    {
      "control": "Authorized Zero-Trust Flow: Valid Admin JWT + Internal HMAC Token",
      "expected": "HTTP 200 with vault_balance_eur",
      "actual": "HTTP 200 | {\"records\": {\"vault_balance_eur\": 450000, \"swift_routing\": \"ENABLED\", \"audit_status\": \"ACTIVE\", \"classification\": \"RESTRICTED-LEDGER\"}}",
      "pass": true
    }
  ]
}
```
