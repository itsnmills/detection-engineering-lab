#!/bin/bash
# Scenario b: one SSH login per authentication method, success and failure.
set -u
T=$1
OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10"

echo "== 1 alice password"
timeout 30 sshpass -p 'AlicePass1!' ssh $OPTS -o PreferredAuthentications=password alice@"$T" 'id -un' || true

echo "== 2 alice publickey"
timeout 30 ssh $OPTS -i /root/.ssh/id_ed25519 -o IdentitiesOnly=yes -o PreferredAuthentications=publickey \
    alice@"$T" 'id -un' || true

echo "== 3 root password"
timeout 30 sshpass -p 'letmein123' ssh $OPTS -o PreferredAuthentications=password root@"$T" 'id -un' || true

echo "== 4 alice keyboard-interactive"
timeout 30 sshpass -p 'AlicePass1!' ssh $OPTS -o PreferredAuthentications=keyboard-interactive alice@"$T" 'id -un' || true

echo "== 5 alice failed password"
timeout 30 sshpass -p 'WrongPass!' ssh $OPTS -o PreferredAuthentications=password alice@"$T" 'id -un' || true

# Failed keyboard-interactive with a client that answers all three PAM rounds, so the
# exchange completes (sshpass aborts after the first prompt and is not representative).
echo "== 6 alice failed keyboard-interactive (3 answered rounds)"
{ printf 'WrongPass!\n'; sleep 1; printf 'WrongPass!\n'; sleep 1; printf 'WrongPass!\n'; } \
    | timeout 30 ssh -tt $OPTS -o PreferredAuthentications=keyboard-interactive -o NumberOfPasswordPrompts=3 \
        alice@"$T" 'id -un' || true
