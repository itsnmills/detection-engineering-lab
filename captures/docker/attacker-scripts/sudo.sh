#!/bin/bash
# Scenario c: sudo from alice (in the sudo group) and bob (not in sudoers).
# phase1   = stock sudoers (/etc/sudoers line 15 already sets "Defaults use_pty")
# loghost  = after "Defaults log_host,use_pty" was added on the victim
set -u
T=$1
PHASE=${2:-phase1}
PW='AlicePass1!'
OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10"

# sudo flushes pending tty input before running the command, so send the password,
# wait for the child shell, then send "exit" (a pre-buffered "exit" would be discarded).
run_shell() {
    { printf '%s\n' "$PW"; sleep 2; printf 'exit\n'; } \
        | timeout 30 ssh -tt $OPTS alice@"$T" "$1" || true
}

# Non-interactive command: only the password is needed, ssh exits when the command ends.
run_cmd() {
    { printf '%s\n' "$PW"; sleep 2; } \
        | timeout 30 ssh -tt $OPTS alice@"$T" "$1" || true
}

if [ "$PHASE" = "loghost" ]; then
    echo "== log_host: sudo ls -la /root"
    run_cmd 'sudo ls -la /root'
    echo "== log_host: sudo -i"
    run_shell 'sudo -i'
    exit 0
fi

echo "== sudo -i"
run_shell 'sudo -i'

echo "== sudo -s"
run_shell 'sudo -s'

echo "== sudo bash"
run_shell 'sudo bash'

echo "== sudo /bin/sh -c id"
run_cmd 'sudo /bin/sh -c id'

echo "== sudo env bash"
run_shell 'sudo env bash'

echo "== sudo su -"
run_shell 'sudo su -'

echo "== sudo -u bob bash"
run_shell 'sudo -u bob bash'

echo "== sudo ls -la /root (harmless)"
run_cmd 'sudo ls -la /root'

# Two wrong-password attempts, one on a harmless command and one on a shell: a typo on
# "sudo bash" is the realistic case and shows whether the rule fires on failed auth.
echo "== wrong sudo password: sudo id"
{ printf 'WrongPass!\n'; sleep 1; printf 'WrongPass!\n'; sleep 2; } \
    | timeout 25 ssh -tt $OPTS alice@"$T" 'sudo id' || true

echo "== wrong sudo password: sudo bash"
{ printf 'WrongPass!\n'; sleep 1; printf 'WrongPass!\n'; sleep 2; } \
    | timeout 25 ssh -tt $OPTS alice@"$T" 'sudo bash' || true

echo "== bob denied sudo (sudo id)"
timeout 25 sshpass -p 'BobPass1!' ssh -tt $OPTS -o PubkeyAuthentication=no -o PreferredAuthentications=password \
    bob@"$T" 'sudo id' || true

echo "== bob denied sudo (sudo bash)"
timeout 25 sshpass -p 'BobPass1!' ssh -tt $OPTS -o PubkeyAuthentication=no -o PreferredAuthentications=password \
    bob@"$T" 'sudo bash' || true
