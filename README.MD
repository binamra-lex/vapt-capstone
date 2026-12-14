# NovaPay VAPT Capstone




A full-scope penetration test, performed against a fictional fintech
company I built myself from scratch — covering recon, web, API, network,
and mobile security, finishing with a client-style report. Built to mirror
a real VAPT engagement end to end, not six disconnected toy exercises.

See `docs/architecture.md` for the full design and `docs/vulnerabilities.md`
for every planted vulnerability, its CWE/OWASP mapping, and proof-of-concept
commands confirming it's exploitable.

## Status

- [x] **Phase 1 — Target built: NovaPay web portal + REST API** (`webapp/`)
      11 intentional vulnerabilities across OWASP Top 10 and OWASP API
      Security Top 10 categories, every one confirmed exploitable.
- [x] **Phase 2 — Network lab + recon** (`network-lab/`, `recon/`)
      5 more vulnerabilities (unauthenticated legacy service, command
      injection, anonymous FTP, EOL software, weak SSH creds) — including a
      full chained finding: anonymous FTP leaks the API's JWT secret,
      letting an attacker forge an admin token with zero valid credentials.
      nmap + custom recon scripts confirmed working against live services.
- [x] **Phase 3a — Mobile app** (`mobile-app/`) 5 more vulnerabilities
      (insecure storage, logged credentials, exported activity, hardcoded
      secrets, no cert pinning), mapped to OWASP Mobile Top 10 2024.
      **Caveat:** unlike everything else in this repo, this was NOT
      compiled/run during development (no Android SDK available) — build it
      yourself in Android Studio to confirm before relying on it.
- [x] **Phase 3b — Automated report generator** (`reporting/`) Generates a
      17-page client-ready PDF from `findings.json` — cover page, executive
      summary, severity breakdown, scope, methodology, findings table, 23
      detailed write-ups, and a remediation roadmap. Actually rendered and
      visually reviewed page-by-page (not just generated), which caught
      and fixed two real layout bugs. A sample is in `reporting/output/`.

## The complete project

All six curriculum areas are now built: Recon, Web, API, Network/Infra,
Mobile, and Reporting. See `docs/vulnerabilities.md` for the full 23-finding
catalog and `reporting/output/NovaPay_Pentest_Report.pdf` for the generated
report.

## Running the web app + API (Phase 1)

```bash
cd webapp
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then visit `http://127.0.0.1:5000`. Demo accounts: `alice`/`alicepw123`,
`bob`/`bobpw456`, `admin`/`n0vapay_adm1n!` — all deliberately weak, as a real
engagement would often find in practice.

## Running the full network lab + recon (Phase 2)

```bash
cd network-lab
docker compose up --build
```

Then, in another terminal:

```bash
cd recon
python3 nmap_scan.py --scope scope.txt --out output/nmap_results.json
python3 banner_grab.py --scope scope.txt --out output/banners.json
```

See `network-lab/README.md` and `recon/README.md` for details, and
`docs/vulnerabilities.md` for the full findings catalog including the
anonymous-FTP-to-forged-admin-JWT chained finding.

## Safety note

Every vulnerable service in this repo is for **local-only, authorized
testing against a target I built myself**. Nothing here should be deployed
anywhere internet-reachable or pointed at systems you don't own.
