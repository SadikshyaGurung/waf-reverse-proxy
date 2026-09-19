# Custom Web Application Firewall (WAF) & Reverse Proxy

An inline Web Application Firewall (WAF) reverse proxy built in Python to inspect, detect, and mitigate application-layer web attacks in real time.

## Architecture

```text
[ Web Client / Attacker ]
           │
           ▼
[ WAF Proxy (Port 5000) ] ──( Attack Detected? )──► [ 403 Forbidden Response ]
           │
     (Clean Request)
           ▼
[ Backend App (Port 8000) ]
