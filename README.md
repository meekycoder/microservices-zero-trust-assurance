# Zero-Trust Assurance & East-West Microsegmentation for Distributed Microservices

An open-source, containerized testbed demonstrating how implicit network trust inside a microservice mesh (`172.29.10.0/24`) enables north-south header spoofing, token privilege escalation, and unauthenticated east-west lateral data exfiltration—paired with Infrastructure-as-Code (IaC) Zero-Trust controls and automated security assurance verification.

## Architecture (Zero-Trust Control Plane)

```mermaid
flowchart LR
    Client[External Client] -->|Bearer HS256 JWT| GW[api-gateway<br/>172.29.10.10:8000]
    Client -->|POST /token| Auth[auth-service<br/>172.29.10.20:8001]
    subgraph ZTMesh[Internal Service Mesh 172.29.10.0/24]
        GW -->|X-Service-Token + X-Verified-Role| Ledger[ledger-service<br/>172.29.10.30:8002]
        Auth -.->|Lateral Probe Blocked 403| Ledger
    end
```

## Quickstart
1. **Deploy Vulnerable Baseline & Capture Exploits:** `docker compose up -d --build && ./scripts/red_team_simulate.sh`
2. **Deploy Zero-Trust Hardened Stack & Run Assurance Audit:** `docker compose -f docker-compose.hardened.yml up -d --build && python3 scripts/verify_assurance.py`

## Documentation & Evidence
- [Threat Model & MITRE ATT&CK Mapping](docs/THREAT_MODEL.md)
- [Step-by-Step Experiment Walkthrough & Captured Logs](docs/EXPERIMENT_WALKTHROUGH.md)

## Limitations & Future Work
- **Cryptographic Transport & Workload Identity:** Service-to-service authentication currently relies on symmetric HMAC tokens over HTTP within an isolated Docker bridge network; production Zero-Trust deployments should upgrade to mutual TLS (mTLS) with SPIFFE/SPIRE X.509 SVIDs and asymmetric RS256/ES256 JWKS rotation.
- **Policy Decoupling:** Authorization checks are implemented directly inside the Python service handlers; future iterations will externalize policy evaluation to an Open Policy Agent (OPA) / Envoy sidecar proxy.
