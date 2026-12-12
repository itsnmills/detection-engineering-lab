# detlab victim: Ubuntu 24.04 with real OpenSSH, sudo, shadow-utils and rsyslog.
# Built on the default bridge (needs apt); scenarios run on the --internal detlab-net.
FROM ubuntu:24.04
# Marks every layer built from here on, so run_capture.sh can clean up exactly its own build layers.
LABEL detlab.run="1"

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        openssh-server sudo rsyslog passwd login adduser util-linux ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# alice: sudo-capable, password. bob: no sudo, password. root: weak password.
RUN useradd -m -s /bin/bash alice \
 && useradd -m -s /bin/bash bob \
 && echo 'root:letmein123' | chpasswd \
 && echo 'alice:AlicePass1!' | chpasswd \
 && echo 'bob:BobPass1!' | chpasswd \
 && usermod -aG sudo alice

COPY victim/sshd-detlab.conf /etc/ssh/sshd_config.d/99-detlab.conf
COPY keys/id_ed25519.pub /home/alice/.ssh/authorized_keys
RUN chown -R alice:alice /home/alice/.ssh \
 && chmod 700 /home/alice/.ssh \
 && chmod 600 /home/alice/.ssh/authorized_keys \
 && ssh-keygen -A

COPY victim/10-traditional.conf /opt/detlab/10-traditional.conf
COPY victim/victim-scripts/accounts.sh /opt/detlab/accounts.sh
COPY victim/victim-entrypoint.sh /usr/local/bin/victim-entrypoint.sh
RUN chmod +x /usr/local/bin/victim-entrypoint.sh /opt/detlab/accounts.sh

ENTRYPOINT ["/usr/local/bin/victim-entrypoint.sh"]
