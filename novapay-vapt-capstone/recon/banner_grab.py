"""
banner_grab.py — Phase 2 of recon: manual verification of what nmap guessed.

nmap's -sV service detection is a best-effort fingerprint match, not ground
truth — it can and does misidentify custom/unusual services (this project's
own legacy banking service on port 9000 gets misidentified by nmap as
"LANDesk remote management", for example). A real recon phase always
manually connects to interesting ports to confirm what's actually there
before planning the next phase of testing.

Usage:
    python3 banner_grab.py --scope scope.txt --out output/banners.json
"""

import argparse
import json
import socket
import os


def grab_banner(host: str, port: int, timeout=3) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(b"\r\n")  # a nudge — many text protocols greet on connect anyway
            data = s.recv(1024)
            return data.decode(errors="replace").strip()
    except Exception as e:
        return f"<no banner / connection failed: {e}>"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scope", default="scope.txt")
    ap.add_argument("--out", default="output/banners.json")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    results = []
    with open(args.scope) as f:
        for line in f:
            line = line.split("#")[0].strip()
            if not line:
                continue
            host, port = line.split(":")
            banner = grab_banner(host, int(port))
            print(f"[*] {host}:{port} -> {banner[:80]}")
            results.append({"host": host, "port": port, "banner": banner})

    with open(args.out, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n[+] Wrote {args.out}")


if __name__ == "__main__":
    main()
