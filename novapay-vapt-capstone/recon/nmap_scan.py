"""
nmap_scan.py — Phase 1 of recon: automated service discovery across the
engagement scope.

Reads recon/scope.txt (host:port, one per line), runs an nmap service-version
scan (-sV) against each, and writes structured JSON results to
recon/output/nmap_results.json — which the Phase 3 report generator will
read in directly as recon findings.

Requires nmap installed (`apt install nmap` / `brew install nmap`).

Usage:
    python3 nmap_scan.py --scope scope.txt --out output/nmap_results.json
"""

import argparse
import json
import re
import subprocess
import os


def parse_scope(path: str):
    targets = []
    with open(path) as f:
        for line in f:
            line = line.split("#")[0].strip()
            if not line:
                continue
            host, port = line.split(":")
            targets.append((host.strip(), port.strip()))
    return targets


def nmap_scan_port(host: str, port: str) -> dict:
    """Run `nmap -sV` against one host:port and return a parsed summary.

    Some services (this project's own Flask dev server included) hang on
    certain nmap version-detection probes. A real scan against a slow or
    unusual service shouldn't take down the whole recon run, so a timeout
    here is recorded as a result (it's informative on its own — "times out
    under probing" is itself worth noting) rather than raised as a crash.
    """
    try:
        result = subprocess.run(
            ["nmap", "-p", port, "-sV", "--version-intensity", "2", host],
            capture_output=True, text=True, timeout=30,
        )
        output = result.stdout
    except subprocess.TimeoutExpired:
        return {
            "host": host, "port": port, "state": "unknown",
            "nmap_service_guess": "unknown",
            "nmap_version_info": "nmap version-detection probe timed out (service likely hung or very slow to respond to unexpected input)",
            "raw_output": "",
        }

    state_match = re.search(rf"{port}/tcp\s+(\S+)\s+(\S+)(?:\s+(.*))?", output)
    state = state_match.group(1) if state_match else "unknown"
    service_guess = state_match.group(2) if state_match else "unknown"
    version_info = state_match.group(3).strip() if state_match and state_match.group(3) else ""

    return {
        "host": host,
        "port": port,
        "state": state,
        "nmap_service_guess": service_guess,
        "nmap_version_info": version_info,
        "raw_output": output,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scope", default="scope.txt")
    ap.add_argument("--out", default="output/nmap_results.json")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    targets = parse_scope(args.scope)

    results = []
    for host, port in targets:
        print(f"[*] Scanning {host}:{port} ...")
        results.append(nmap_scan_port(host, port))

    with open(args.out, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\n[+] Wrote {args.out}")
    print("\n[*] Summary:")
    for r in results:
        print(f"    {r['host']}:{r['port']}  {r['state']}  nmap guessed: {r['nmap_service_guess']}  {r['nmap_version_info']}")


if __name__ == "__main__":
    main()
