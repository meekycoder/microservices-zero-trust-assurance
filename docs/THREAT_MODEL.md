# Threat Model & MITRE ATT&CK Mapping — Microservices Zero-Trust Assurance

## 1. System Architecture & Trust Boundaries
- **North-South Edge (`127.0.0.1:8000` -> `api-gateway` `172.29.10.10`):** Ingress entry point mediating external API traffic into the internal service mesh (`zt_mesh` `172.29.10.0/24`).
- **Identity Plane (`127.0.0.1:8001` -> `auth-service` `172.29.10.20`):** Issues signed HS256 JSON Web Tokens (JWTs) representing caller identity and role claims.
- **Restricted Data Plane (`ledger-service` `172.29.10.30:8002`):** Internal-only financial ledger service (`RESTRICTED-LEDGER`) with zero host port exposure.

## 2. Adversarial Threat Scenarios & MITRE ATT&CK Mapping

| Threat Vector | MITRE ATT&CK | Baseline Vulnerability | Zero-Trust Assurance Control |
| :--- | :--- | :--- | :--- |
| **North-South Header Spoofing** | `T1190` / `T1078` (Exploit Public-Facing Application / Valid Accounts) | `api-gateway` trusts client-supplied `X-User-Role: admin` headers without cryptographic verification. | Stateless HMAC-SHA256 JWT signature verification on `Authorization: Bearer` tokens (`403` on missing/invalid/non-admin claims). |
| **Token Claim Privilege Escalation** | `T1550.001` (Use Alternate Authentication Material: Application Access Token) | `auth-service` accepts client-asserted `"role": "admin"` in `/token` requests and signs with a weak static key (`secret123`). | Server-side role enforcement (`role="user"` on self-service issuance) paired with 256-bit cryptographic signing keys (`JWT_SECRET`). |
| **East-West Lateral Movement** | `T1021` / `T1552` (Remote Services / Unsecured Credentials) | `ledger-service` implicitly trusts any source IP inside `172.29.10.0/24` without service-to-service authentication. | Service-level microsegmentation requiring constant-time verified `X-Service-Token` (`INTERNAL_SVC_TOKEN`) and gateway-verified `X-Verified-Role: admin`. |
| **Container Escape & Persistence** | `T1611` / `T1055` (Escape to Host / Process Injection) | Default writable container rootfs and ambient Linux capabilities allow post-exploitation binary drops. | CIS Docker hardening: `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and non-root execution (`UID 10001`). |
