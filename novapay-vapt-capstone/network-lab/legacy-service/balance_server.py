"""
NovaPay Legacy Core Banking Service

A fictional "internal only" legacy TCP service that the real NovaPay web/API
app would talk to behind the scenes for balance lookups — the kind of old
internal protocol real banks still run, trusted implicitly because it's
"only reachable from the internal network."

Plaintext line-based protocol on TCP port 9000:
  PING                  -> PONG
  VERSION               -> version banner
  BALANCE <account_id>  -> VULN-12: returns ANY account's balance, no auth at all
  DIAG <shell command>  -> VULN-13: runs the command on the host shell — a
                            "diagnostics backdoor" that should never exist

Run directly for local testing:
    python3 balance_server.py
"""

import socket
import subprocess
import threading

HOST = "0.0.0.0"
PORT = 9000

# Simulates the legacy core banking DB (shared conceptually with webapp/novapay.db)
ACCOUNTS = {
    "1": 4200.50,
    "2": 980.00,
    "3": 999999.00,
}

# VULN-14: Use of Unsupported / End-of-Life software stack (CWE-1104).
# Real version banner intentionally reports something years out of support —
# a classic network/infra finding even before any protocol-level bug is found.
VERSION_BANNER = "NovaPay-CoreBankingLegacy/1.2 (EOL since 2014, unsupported)"


def handle_client(conn, addr):
    with conn:
        conn.sendall(b"NovaPay Legacy Core Banking Service - ready\n")
        buf = b""
        while True:
            try:
                data = conn.recv(1024)
            except ConnectionResetError:
                break
            if not data:
                break
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                response = handle_command(line.decode(errors="replace").strip())
                conn.sendall(response.encode() + b"\n")


def handle_command(line: str) -> str:
    parts = line.split(" ", 1)
    cmd = parts[0].upper() if parts else ""

    if cmd == "PING":
        return "PONG"

    if cmd == "VERSION":
        return VERSION_BANNER

    if cmd == "BALANCE":
        # VULN-12: Missing Authentication for Critical Function (CWE-306).
        # This "internal only" legacy protocol has NO auth whatsoever — anyone
        # who can reach port 9000 can query any account's balance. This is
        # exactly the kind of implicit-trust-in-the-internal-network finding
        # that shows up constantly in real infra pentests.
        if len(parts) < 2:
            return "ERR missing account id"
        acct = parts[1].strip()
        if acct in ACCOUNTS:
            return f"OK {acct} {ACCOUNTS[acct]:.2f}"
        return "ERR unknown account"

    if cmd == "DIAG":
        # VULN-13: OS Command Injection via an undocumented "diagnostics"
        # command (CWE-78). This kind of leftover maintenance backdoor is a
        # realistic, high-impact finding in legacy internal services —
        # worse here because the service also has no authentication (VULN-12),
        # so VULN-12 + VULN-13 together mean an unauthenticated attacker who
        # can merely reach this port gets full remote command execution.
        if len(parts) < 2:
            return "ERR missing diagnostic command"
        try:
            result = subprocess.run(
                parts[1], shell=True, capture_output=True, text=True, timeout=5
            )
            return (result.stdout + result.stderr).strip() or "OK (no output)"
        except Exception as e:
            return f"ERR {e}"

    return "ERR unknown command"


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen()
        print(f"NovaPay legacy core banking service listening on {HOST}:{PORT}")
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
