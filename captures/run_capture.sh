#!/usr/bin/env bash
#
# detlab auth.log capture harness.
#
# Builds two throwaway Ubuntu 24.04 images (victim: real openssh-server, sudo,
# rsyslog, shadow-utils; attacker: hydra, ssh client, sshpass), runs the lab
# scenarios on an --internal network, copies the real /var/log/auth.log out
# byte-for-byte, and removes everything it created.
#
#   captures/raw/default/<scenario>.log      stock rsyslog file template (ISO-8601)
#   captures/raw/traditional/<scenario>.log  RSYSLOG_TraditionalFileFormat (RFC 3164)
#
# Safety: refuses to start if any detlab-* docker object already exists, never
# publishes ports, never uses host networking, never touches containers it did
# not create, and deletes every container/network/image it created on exit.
#
# Usage:  bash captures/run_capture.sh
#         YEAR=2026 bash captures/run_capture.sh   # year is only used for logging
#
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CTX="$HERE/docker"
YEAR=${YEAR:-$(date +%Y)}

VICTIM=detlab-victim
ATTACKER=detlab-attacker
NET=detlab-net
IMG_VICTIM=detlab-victim:latest
IMG_ATTACKER=detlab-attacker:latest
BASE=ubuntu:24.04

log() { printf '\n=== %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# 0. One run at a time. The container, network and image names are fixed, so two overlapping
#    runs would clean up each other's objects.
# ---------------------------------------------------------------------------
command -v flock >/dev/null || die "flock (util-linux) is required to prevent two runs from overlapping"
exec 9>"$HERE/.run_capture.lock"
flock -n 9 || die "another run_capture.sh is already running (lock: $HERE/.run_capture.lock)"

# ---------------------------------------------------------------------------
# 1. Refuse to run over leftover state from an earlier (crashed) run.
# ---------------------------------------------------------------------------
leftover=$(
    {
        docker ps -a --format '{{.Names}}'
        docker network ls --format '{{.Name}}'
        docker images --format '{{.Repository}}:{{.Tag}}'
        docker volume ls --format '{{.Name}}'
        # untagged build layers left by an earlier crashed run carry this label (see the Dockerfiles)
        docker images -a -q --filter 'label=detlab.run=1' | sed 's/^/detlab-image-layer:/'
    } | grep -E '^detlab-' || true
)
if [ -n "$leftover" ]; then
    printf 'refusing to run: pre-existing detlab- objects found:\n%s\n' "$leftover" >&2
    exit 1
fi

BASE_EXISTED=no
docker image inspect "$BASE" >/dev/null 2>&1 && BASE_EXISTED=yes

mkdir -p "$HERE/raw/default" "$HERE/raw/traditional" "$HERE/baseline" "$HERE/driver-logs"

# Throwaway SSH key for the publickey-login scenario. Generated per checkout and never committed
# (captures/docker/keys/ is gitignored); it only ever authorizes `alice` inside the victim container.
command -v ssh-keygen >/dev/null || die "ssh-keygen is required on the host to generate the throwaway test key"
mkdir -p "$CTX/keys"
[ -f "$CTX/keys/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C detlab-throwaway -f "$CTX/keys/id_ed25519"

# ---------------------------------------------------------------------------
# 2. Baseline snapshots (before/after must match; see the end of the script).
# ---------------------------------------------------------------------------
snapshot() { # $1 = directory
    local d=$1
    mkdir -p "$d"
    { date -Is; df -h /; } > "$d/df.txt"
    # Identity fields only. The default `docker ps` / `docker images` output has relative columns
    # ("Up 5 minutes", "2 days ago") that change by themselves while the script runs.
    docker ps -a --format '{{.ID}} {{.Image}} {{.Names}}'               | sort > "$d/ps.txt"
    docker images -a --format '{{.ID}} {{.Repository}}:{{.Tag}}'        | sort > "$d/images.txt"
    docker network ls --format '{{.ID}} {{.Name}}'                      | sort > "$d/networks.txt"
    docker volume ls --format '{{.Name}}'                               | sort > "$d/volumes.txt"
}

snapshot "$HERE/baseline/before"

# ---------------------------------------------------------------------------
# 3. Cleanup: remove only objects this run created.
# ---------------------------------------------------------------------------
CLEANED=0
cleanup() {
    [ "$CLEANED" = 1 ] && return 0
    CLEANED=1
    set +e
    log "cleanup"
    docker rm -f "$VICTIM" "$ATTACKER" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
    docker rmi -f "$IMG_VICTIM" "$IMG_ATTACKER" >/dev/null 2>&1

    # Untagged build layers from the legacy builder: every layer of ours carries LABEL detlab.run=1
    # (set right after FROM in both Dockerfiles), so prune only dangling images with that label.
    # Never sweep "every image id that is new since the start": that would also delete unrelated
    # images that appear on the host while this script runs.
    docker image prune -f --filter "label=detlab.run=1" >/dev/null 2>&1
    # The pulled base image, only if this run pulled it. No -f: it stays if anything else uses it.
    if [ "$BASE_EXISTED" = no ]; then docker rmi "$BASE" >/dev/null 2>&1; fi

    snapshot "$HERE/baseline/after"
    log "leftover detlab- objects after cleanup"
    {
        docker ps -a --format '{{.Names}}' | grep -E '^detlab-' || true
        docker network ls --format '{{.Name}}' | grep -E '^detlab-' || true
        docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^detlab-' || true
        docker images -a -q --filter 'label=detlab.run=1' | sed 's/^/detlab-image-layer:/'
    }
}
# The EXIT trap keeps the script's own exit status. INT/TERM exit explicitly so an interrupted run
# never reports success.
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

# ---------------------------------------------------------------------------
# 4. Build. BuildKit cannot resolve DNS on this host (its RUN steps get the
#    systemd-resolved stub 127.0.0.53 and every apt fetch fails), so the legacy
#    builder is used: it runs build containers with the daemon's real resolvers.
# ---------------------------------------------------------------------------
if [ "$BASE_EXISTED" = no ]; then
    log "pull $BASE"
    docker pull "$BASE"
else
    # Not pulling: a pull could re-point a stale local tag and make the before/after check fail
    # for an image this script did not create. The image digest is recorded in PROVENANCE.md.
    log "using the local $BASE (not pulling)"
fi

log "build $IMG_VICTIM"
DOCKER_BUILDKIT=0 docker build -t "$IMG_VICTIM" -f "$CTX/victim/Dockerfile" "$CTX"

log "build $IMG_ATTACKER"
DOCKER_BUILDKIT=0 docker build -t "$IMG_ATTACKER" -f "$CTX/attacker/Dockerfile" "$CTX"

log "create internal network $NET"
docker network create --internal "$NET" >/dev/null

start_victim() { # $1 = default|traditional
    docker run -d --name "$VICTIM" --hostname "$VICTIM" --network "$NET" \
        -e "RSYSLOG_MODE=$1" "$IMG_VICTIM" >/dev/null
    local i
    for i in $(seq 1 60); do
        if docker exec "$VICTIM" bash -c 'exec 3<>/dev/tcp/127.0.0.1/22' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    die "victim sshd did not start"
}

start_attacker() {
    docker run -d --name "$ATTACKER" --hostname "$ATTACKER" --network "$NET" "$IMG_ATTACKER" >/dev/null
}

reset_log()  { docker exec "$VICTIM" sh -c ': > /var/log/auth.log'; sleep 0.3; }
snap_log()   { sleep 2; docker cp "$VICTIM:/var/log/auth.log" "$HERE/raw/$1/$2.log" >/dev/null; }

expect() { # mode scenario regex description
    grep -qE "$3" "$HERE/raw/$1/$2.log" \
        || die "scenario '$2' ($1): expected $4 (/$3/) not found in raw/$1/$2.log"
}

run_scenarios() { # $1 = default|traditional
    local mode=$1 n

    log "[$mode] scenario a: ssh_bruteforce"
    reset_log
    docker exec "$ATTACKER" /opt/detlab/ssh_bruteforce.sh "$VICTIM" \
        >"$HERE/driver-logs/$mode-ssh_bruteforce.txt" 2>&1 || true
    snap_log "$mode" ssh_bruteforce
    expect "$mode" ssh_bruteforce 'Failed password for invalid user ' 'invalid-user failures'
    expect "$mode" ssh_bruteforce 'Failed password for root from ' 'root failures'
    expect "$mode" ssh_bruteforce 'Accepted password for root from ' 'root success'
    n=$(grep -cE 'Failed password for (invalid user )?\S+ from ' "$HERE/raw/$mode/ssh_bruteforce.log" || true)
    r=$(grep -c 'message repeated' "$HERE/raw/$mode/ssh_bruteforce.log" || true)
    # 15 invalid-user attempts + 10 root attempts; rsyslog collapses identical lines, so
    # the log has fewer lines than attempts (reported in FINDINGS.md).
    [ "$n" -ge 10 ] || die "ssh_bruteforce ($mode): only $n failed password lines"
    printf '    %s failed password lines, %s rsyslog "message repeated" lines (25 hydra attempts)\n' "$n" "$r"

    log "[$mode] scenario b: ssh_logins"
    reset_log
    docker exec "$ATTACKER" /opt/detlab/ssh_logins.sh "$VICTIM" \
        >"$HERE/driver-logs/$mode-ssh_logins.txt" 2>&1 || true
    snap_log "$mode" ssh_logins
    expect "$mode" ssh_logins 'Accepted password for alice from ' 'alice password success'
    expect "$mode" ssh_logins 'Accepted publickey for alice from ' 'alice publickey success'
    expect "$mode" ssh_logins 'Accepted password for root from ' 'root password success'
    expect "$mode" ssh_logins 'Accepted keyboard-interactive/pam for alice from ' 'alice kbdint success'
    expect "$mode" ssh_logins 'Failed password for alice from ' 'alice password failure'
    expect "$mode" ssh_logins 'error: PAM: Authentication failure for alice from ' 'alice kbdint failure'

    log "[$mode] scenario c: sudo"
    reset_log
    docker exec "$ATTACKER" /opt/detlab/sudo.sh "$VICTIM" phase1 \
        >"$HERE/driver-logs/$mode-sudo.txt" 2>&1 || true
    # Optional HOST= field: stock 24.04 sudoers already has "Defaults use_pty".
    docker exec "$VICTIM" sh -c \
        'printf "%s\n" "Defaults log_host,use_pty" > /etc/sudoers.d/90-detlab-loghost && chmod 440 /etc/sudoers.d/90-detlab-loghost'
    docker exec "$ATTACKER" /opt/detlab/sudo.sh "$VICTIM" loghost \
        >>"$HERE/driver-logs/$mode-sudo.txt" 2>&1 || true
    snap_log "$mode" sudo
    expect "$mode" sudo 'COMMAND=/bin/bash' 'sudo -i / sudo -s'
    expect "$mode" sudo 'COMMAND=/usr/bin/bash' 'sudo bash'
    expect "$mode" sudo 'COMMAND=/usr/bin/env bash' 'sudo env bash'
    expect "$mode" sudo 'COMMAND=/usr/bin/su -' 'sudo su -'
    expect "$mode" sudo 'USER=bob ; COMMAND=/usr/bin/bash' 'sudo -u bob bash'
    expect "$mode" sudo 'user NOT in sudoers' 'bob denied sudo'
    expect "$mode" sudo 'incorrect password attempt' 'wrong sudo password'
    expect "$mode" sudo 'HOST=' 'log_host HOST= field'

    log "[$mode] scenario d: accounts"
    reset_log
    docker exec "$VICTIM" /opt/detlab/accounts.sh \
        >"$HERE/driver-logs/$mode-accounts.txt" 2>&1 || true
    snap_log "$mode" accounts
    expect "$mode" accounts 'new user: name=backdoor, ' 'useradd -m backdoor'
    expect "$mode" accounts "add 'u2' to group 'sudo'" 'useradd -G sudo u2'
    expect "$mode" accounts "add 'backdoor' to group 'sudo'" 'usermod -aG sudo backdoor'
    expect "$mode" accounts 'user bob added by root to group sudo' 'gpasswd -a bob sudo'
    expect "$mode" accounts 'user bob removed by root from group sudo' 'gpasswd -d bob sudo'
    expect "$mode" accounts 'new user: name=svc1, ' 'adduser --system svc1'
    expect "$mode" accounts "delete user 'u3'" 'deluser u3'
    expect "$mode" accounts 'password changed for alice' 'passwd alice'

    printf '    lines: '
    for s in ssh_bruteforce ssh_logins sudo accounts; do
        printf '%s=%s ' "$s" "$(wc -l < "$HERE/raw/$mode/$s.log")"
    done
    printf '\n'
}

for mode in default traditional; do
    log "start victim ($mode rsyslog template) and attacker"
    start_victim "$mode"
    start_attacker
    run_scenarios "$mode"
    docker rm -f "$VICTIM" "$ATTACKER" >/dev/null
done

# ---------------------------------------------------------------------------
# 5. Clean up first, then the docker object lists must equal the baseline.
# ---------------------------------------------------------------------------
cleanup
set -e   # cleanup() disables errexit; turn it back on for the rest of the success path

log "verifying docker objects match the baseline"
rc=0
for f in ps images networks volumes; do
    d=$(diff "$HERE/baseline/before/$f.txt" "$HERE/baseline/after/$f.txt" || true)
    gone=$(printf '%s\n' "$d" | grep '^<' || true)
    added=$(printf '%s\n' "$d" | grep '^>' || true)
    if [ -n "$gone" ]; then
        printf 'FAIL: docker %s: objects that existed before the run are gone:\n%s\n' "$f" "$gone" >&2
        rc=1
    fi
    if printf '%s' "$added" | grep -q 'detlab'; then
        printf 'FAIL: docker %s: detlab objects remain:\n%s\n' "$f" "$added" >&2
        rc=1
    elif [ -n "$added" ]; then
        printf 'WARNING: docker %s gained objects that are not ours (created by something else while this ran; left alone):\n%s\n' "$f" "$added" >&2
    fi
done
layers=$(docker images -a -q --filter 'label=detlab.run=1')
if [ -n "$layers" ]; then
    printf 'FAIL: detlab build layers remain (they contain the throwaway key):\n%s\n' "$layers" >&2
    rc=1
fi
[ "$rc" -eq 0 ] || exit 1

log "done (year=$YEAR)"
printf 'raw logs: %s/raw/{default,traditional}/\n' "$HERE"
printf 'disk before/after:\n'
tail -q -n 1 "$HERE/baseline/before/df.txt" "$HERE/baseline/after/df.txt"
