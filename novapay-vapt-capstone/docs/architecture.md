# NovaPay VAPT Capstone — Architecture

A fictional fintech company, **NovaPay**, built from scratch as an intentionally
vulnerable target, plus the tooling to assess it end-to-end — mirroring a real
client engagement across all six skill areas:

| Skill area (from curriculum) | Where it lives in this project |
|---|---|
| Recon & Information Gathering | `recon/` — nmap automation + subdomain/service enumeration against the NovaPay network |
| Web Application Security | `webapp/` — NovaPay's customer web portal (HTML/session-based) |
| API Security Testing | `webapp/app.py` `/api/*` routes — NovaPay's mobile/partner REST API |
| Network & Infrastructure Testing | `network-lab/` — docker-compose network of vulnerable supporting services (FTP, legacy TCP service, SSH) |
| Mobile Application Security | `mobile-app/` — NovaPay Android app (Kotlin source) that talks to the same API |
| Reporting & Client Communication | `reporting/` — takes structured findings and generates a client-ready PDF/HTML report |

## Build phases

This is being built in phases across messages (it's a genuinely large project):

1. **Phase 1 (this message):** The core NovaPay web app + API — the main
   target, with OWASP Top 10-style web vulns and API-specific vulns
   (BOLA, mass assignment, excessive data exposure, weak JWT secret).
2. **Phase 2:** Network lab (docker-compose: vulnerable FTP, a custom legacy
   TCP service, weak-credential SSH) + recon scripts (nmap automation,
   service fingerprinting).
3. **Phase 3:** Mobile app source (Android/Kotlin) with realistic mobile
   vulns (hardcoded secrets, insecure storage, no cert pinning, exported
   components) + the automated report generator + a sample finished
   PDF report + final GitHub push.

## Why one fictional company instead of separate toy apps

Real engagements assess one target's full attack surface, not six unrelated
apps. Having NovaPay's web portal, API, network services, and mobile app all
belong to the same fictional company — sharing the same user accounts, JWT
secret, and backend — means findings in one area (e.g. a leaked JWT secret
in a `.git` folder found during recon) can be *chained* into another (forging
tokens to bypass the API's auth), which is exactly the kind of finding that
makes a real pentest report compelling and is rare in portfolio projects.

## Safety note

Every vulnerable service here only runs locally (localhost / your own Docker
network) against intentionally-built fake targets you own. Nothing in this
project should ever be pointed at a real, third-party system.
