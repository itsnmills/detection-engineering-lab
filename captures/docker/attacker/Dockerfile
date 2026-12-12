# detlab attacker: hydra + ssh client + sshpass, and the lab wordlist.
# Runs only on the --internal detlab-net; no ports published.
FROM ubuntu:24.04
# Marks every layer built from here on, so run_capture.sh can clean up exactly its own build layers.
LABEL detlab.run="1"

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        hydra openssh-client sshpass ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY keys/id_ed25519 /root/.ssh/id_ed25519
COPY wordlist.txt /opt/detlab/wordlist.txt
COPY users.txt /opt/detlab/users.txt
COPY attacker-scripts/ssh_bruteforce.sh /opt/detlab/ssh_bruteforce.sh
COPY attacker-scripts/ssh_logins.sh /opt/detlab/ssh_logins.sh
COPY attacker-scripts/sudo.sh /opt/detlab/sudo.sh

RUN chmod 700 /root/.ssh \
 && chmod 600 /root/.ssh/id_ed25519 \
 && chmod +x /opt/detlab/*.sh

ENTRYPOINT ["sleep", "infinity"]
