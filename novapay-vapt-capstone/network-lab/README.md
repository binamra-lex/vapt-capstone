# NovaPay network-lab

Docker-compose stack that runs the whole NovaPay environment as separate
containers on their own network — the webapp, a vulnerable FTP server, the
legacy core banking service, and a weak-credential SSH service. This is
what turns "a few local Python processes" into something that actually
behaves like a small internal network worth doing recon against.

## Running it

```bash
cd network-lab
docker compose up --build
```

This starts:

| Service | Host port | What it is |
|---|---|---|
| `novapay-web` | 5000 | The web portal + REST API from Phase 1 |
| `novapay-ftp` | 2121 | Anonymous FTP with a leaked `.env.old` in `backups/` |
| `novapay-legacy` | 9000 | The legacy core banking TCP service (unauthenticated balance lookup + command-injection "diagnostics" backdoor) |
| `novapay-ssh` | 2222 | SSH with a weak service-account password and root login permitted |

Then point the recon scripts in `../recon/` at these same ports (the
included `scope.txt` already lists all four) to redo the full recon →
exploitation chain against the containerized version.

## Manually confirming each service once it's running

```bash
# legacy service — unauthenticated balance lookup + command injection
nc 127.0.0.1 9000
BALANCE 3
DIAG whoami

# anonymous FTP
ftp 127.0.0.1 2121
# login: anonymous / (any password)
ls backups
get backups/.env.old

# weak SSH credentials
ssh svcaccount@127.0.0.1 -p 2222
# password: Summer2024!
```

## Why this part isn't included pre-tested

Everything in `webapp/`, this folder's FTP server, and the legacy service
was already run and exploited directly as plain Python processes during
development (see `docs/vulnerabilities.md` for the proof-of-concept output).
Docker itself just wasn't available in the environment used to build this,
so the docker-compose wiring here hasn't been run end-to-end — if
`docker compose up` surfaces any small issue (a port clash, a build
context path), it should be a quick fix rather than a sign the underlying
services don't work, since each one is already confirmed functional on
its own.
