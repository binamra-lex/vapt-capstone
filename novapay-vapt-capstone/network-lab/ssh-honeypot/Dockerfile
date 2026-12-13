# NovaPay weak-credential SSH service — intentionally vulnerable.
#
# VULN-16: Weak, guessable service-account password + root login permitted
# (CWE-521 Weak Password Requirements, CWE-250 Execution with Unnecessary
# Privileges). This is the kind of finding brute-force tools like Hydra or
# Medusa are built for, and is one of the single most common findings in
# real internal network pentests — a service account with a weak, never-
# rotated password, often set up once years ago and forgotten.
FROM ubuntu:22.04

RUN apt-get update && apt-get install -y openssh-server sudo && rm -rf /var/lib/apt/lists/*
RUN mkdir /var/run/sshd

# Weak, dictionary-guessable password — a real pentest would find this with
# a small, targeted wordlist in minutes.
RUN useradd -m -s /bin/bash svcaccount && echo "svcaccount:Summer2024!" | chpasswd
RUN usermod -aG sudo svcaccount

# Further weakens the config: password auth allowed (no key-only policy),
# and root login over SSH permitted outright.
RUN echo "root:ToorAdmin!23" | chpasswd
RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config
RUN sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
