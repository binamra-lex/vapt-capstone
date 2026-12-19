


# NovaPay VAPT Capstone

An end-to-end Vulnerability Assessment and Penetration Testing (VAPT) project targeting a fictional fintech company. Covers web, API, network, and mobile security, with automated penetration testing reports.

## Project Scope

| Phase | Area | Description |
|---|---|---|
| 1 | Web & API | 11 vulnerable scenarios |
| 2 | Network & Recon | Docker lab, Nmap, banner grabbing, 5 vulnerabilities |
| 3a | Mobile | 5 OWASP Mobile Top 10 findings |
| 3b | Reporting | Automated 17-page PDF with 23 findings |

**Total: 23 documented vulnerabilities across six assessment areas.**

## Features

- Web, API, network, and mobile security testing.
- Reconnaissance and service enumeration.
- Proof-of-concept vulnerability validation.
- Chained attack demonstration (FTP and JWT forgery).
- CWE/OWASP mapping and remediation guidance.
- Automated PDF report generation.

## Running the Project

### 1. Web Application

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

**Demo accounts:**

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

```bash
cd recon
python3 nmap_scan.py --scope scope.txt --out output/nmap_results.json
python3 banner_grab.py --scope scope.txt --out output/banners.json
```

### 4. Mobile Application

Open `mobile-app/` in Android Studio and build.

*Note: Not yet compiled or runtime-tested due to Android SDK unavailability.*

### 5. Reporting

Sample report: `reporting/output/NovaPay_Pentest_Report.pdf`

## Documentation

- `docs/architecture.md` — Architecture.
- `docs/vulnerabilities.md` — Vulnerability details and PoCs.
- `network-lab/README.md` — Network setup.
- `recon/README.md` — Recon tools.
- `reporting/output/` — Generated reports.

## Safety Disclaimer

Educational environment containing intentionally vulnerable services for authorized local testing only.

**Never expose it publicly or test systems without explicit authorization.**
