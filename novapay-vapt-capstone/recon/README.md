# NovaPay recon

Automated service discovery against the NovaPay engagement scope — the
step every real assessment starts with, before any exploitation happens.

## Running it

With the NovaPay services up (either as plain `python3` processes per their
own READMEs, or via `../network-lab/docker-compose.yml`):

```bash
cd recon
python3 nmap_scan.py --scope scope.txt --out output/nmap_results.json
python3 banner_grab.py --scope scope.txt --out output/banners.json
```

`output/nmap_results.json` and `output/banners.json` are both consumed
directly by the Phase 3 report generator as the recon section's findings.

## What this actually caught, confirmed against a live run

nmap's automated service-version detection **misidentified every single
service** in this project:

| Port | What it really is | What nmap guessed |
|---|---|---|
| 5000 | NovaPay web portal / API (Flask) | `upnp?` |
| 2121 | Vulnerable FTP service | `ccproxy-ftp?` |
| 9000 | Legacy core banking protocol | `cslistener?` |

This is a genuinely useful thing to put in a report's recon section: **automated
fingerprinting is a starting point, not ground truth.** `banner_grab.py`
exists specifically to manually verify what nmap only guessed at, by
connecting directly and reading what the service actually says — which is
how the two FTP/legacy service banners above got correctly identified even
though nmap's own guess was wrong for all three.
