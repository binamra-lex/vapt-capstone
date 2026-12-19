# NovaPay VAPT Capstone

A full-scope Vulnerability Assessment and Penetration Testing (VAPT) engagement against a fictional fintech company built from scratch. Covers reconnaissance, web application, API, network infrastructure, and mobile security, followed by automated penetration testing report generation.

Designed to simulate an end-to-end professional security assessment rather than a collection of isolated vulnerability demonstrations.

See `docs/architecture.md` for the project architecture and `docs/vulnerabilities.md` for the complete vulnerability catalog, CWE/OWASP mappings, and proof-of-concept commands.

## Project Scope

| Phase | Area | Description |
|---|---|---|
| 1 | Web & API | Fintech portal with 11 intentionally vulnerable scenarios |
| 2 | Network & Recon | Docker-based network lab, Nmap scanning, banner grabbing, and 5 vulnerabilities |
| 3a | Mobile Security | Android application with 5 vulnerabilities mapped to OWASP Mobile Top 10 2024 |
| 3b | Reporting | Automated 17-page PDF penetration testing report with 23 detailed findings |

**Total: 23 documented vulnerabilities across six security assessment areas.**

## Features

- Web application and REST API security testing.
- Network reconnaissance and service enumeration.
- Mobile application security assessment.
- Vulnerability validation with proof-of-concept commands.
- Chained attack demonstration involving anonymous FTP and JWT forgery.
- CWE and OWASP vulnerability mapping.
- Automated PDF report generation.
- Severity classification and remediation recommendations.

## Running the Project

### 1. Web Application & API

```bash
cd webapp
python3 -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows
.venv\Scripts\activate

pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

Demo accounts:

| Username | Password |
|---|---|
| alice | alicepw123 |
| bob | bobpw456 |
| admin | n0vapay_adm1n! |

### 2. Network Lab

```bash
cd network-lab
docker compose up --build
```

### 3. Reconnaissance

In another terminal:

```bash
cd recon

python3 nmap_scan.py --scope scope.txt --out output/nmap_results.json

python3 banner_grab.py --scope scope.txt --out output/banners.json
```

### 4. Mobile Application

Open the `mobile-app/` directory in Android Studio and build the application.

**Note:** The mobile application has not yet been compiled or runtime-tested because an Android SDK was unavailable during development. Its findings should be independently verified before relying on them.

### 5. Automated Reporting

The reporting module generates a client-ready PDF from `findings.json`.

See `reporting/output/NovaPay_Pentest_Report.pdf` for the sample report.

## Documentation

- `docs/architecture.md` — System architecture and design.
- `docs/vulnerabilities.md` — Complete vulnerability catalog and validation details.
- `network-lab/README.md` — Network lab setup.
- `recon/README.md` — Reconnaissance tools and usage.
- `reporting/output/` — Generated penetration testing report.

## Safety & Disclaimer

This project is an educational security testing environment. All vulnerable services are intentionally configured for local, authorized testing against infrastructure built for this project.

**Do not expose the vulnerable environment to the public internet or test systems without explicit authorization.**
