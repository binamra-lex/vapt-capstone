"""
NovaPay FTP service — intentionally vulnerable.

VULN-15: Anonymous FTP access enabled with read access to a 'backups'
directory (CWE-284 Improper Access Control). Combined with the leaked
.env.old file inside it (CWE-200 Information Exposure), this lets an
unauthenticated attacker recover the API's JWT signing secret (same one
hardcoded as VULN-10 in webapp/app.py) — demonstrating how a network-layer
misconfiguration can fully defeat the API's authentication.

Run directly for local testing:
    python3 ftp_server.py
"""

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer
import os

FTP_ROOT = os.path.join(os.path.dirname(__file__), "ftproot")


def main():
    authorizer = DummyAuthorizer()
    # VULN-15: anonymous login allowed, with read access to the whole share.
    authorizer.add_anonymous(FTP_ROOT, perm="elr")

    handler = FTPHandler
    handler.authorizer = authorizer
    handler.banner = "NovaPay internal file transfer service ready."

    server = FTPServer(("0.0.0.0", 2121), handler)
    print("NovaPay vulnerable FTP service listening on 0.0.0.0:2121 (anonymous login enabled)")
    server.serve_forever()


if __name__ == "__main__":
    main()
