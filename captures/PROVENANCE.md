# Provenance: real auth.log captures for the detection-engineering lab

These are byte-for-byte copies of `/var/log/auth.log` produced by real OpenSSH,
sudo, shadow-utils/adduser and rsyslog inside throwaway Docker containers on
2026-10-30. No line was hand-written or edited; each file is the output of
`docker cp detlab-victim:/var/log/auth.log ...` after the log was truncated
immediately before the scenario.

Two full passes were made:

| Directory | rsyslog file template | Timestamp shape |
|---|---|---|
| `raw/default/` | stock Ubuntu 24.04 config (nothing changed) | ISO-8601 (`RSYSLOG_FileFormat`) |
| `raw/traditional/` | stock config + `$ActionFileDefaultTemplate RSYSLOG_TraditionalFileFormat` | classic RFC 3164 |

Both passes ran the same four scenarios with the same images, so the only
intended difference is the timestamp.

## Images

| Object | Value |
|---|---|
| Base | `ubuntu:24.04` `sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852` |
| Victim | `detlab-victim:latest`, image id `38aeded2fecf` (final run; removed after) |
| Attacker | `detlab-attacker:latest`, image id `76a0a6e28954` (final run; removed after) |

Locally built images were never pushed, so they have no registry digest. The
base image was **not** present before this work and was removed afterwards.

## Package versions (dpkg, victim image)

```
openssh-server  1:9.6p1-3ubuntu13.20
openssh-client  1:9.6p1-3ubuntu13.20
sudo            1.9.15p5-3ubuntu5.24.04.4
passwd          1:4.13+dfsg1-4ubuntu3.2
login           1:4.13+dfsg1-4ubuntu3.2
rsyslog         8.2312.0-3ubuntu9.4
adduser         3.137ubuntu1
```

Attacker image: `hydra 9.5-1build3`, `sshpass 1.09-1`,
`openssh-client 1:9.6p1-3ubuntu13.20`.

`sshd -V`: `OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024`.

## Configuration

**sshd** (`/etc/ssh/sshd_config.d/99-detlab.conf`, everything else stock):

```
PermitRootLogin yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
UsePAM yes
UseDNS no
```

Host keys generated at build time with `ssh-keygen -A`.

**Accounts**

| Account | Password | Groups |
|---|---|---|
| root | `letmein123` | root |
| alice | `AlicePass1!` | alice, sudo |
| bob | `BobPass1!` | bob |

alice also has an ed25519 key in `~/.ssh/authorized_keys`; the private key was
baked into the attacker image (generated on the host into
`docker/keys/`, not committed anywhere else).

**sudo** – stock `/etc/sudoers`. Ubuntu 24.04 ships `Defaults use_pty` at
`/etc/sudoers:15`; nothing else was changed for phase 1. During scenario c a
drop-in `/etc/sudoers.d/90-detlab-loghost` with `Defaults log_host,use_pty` was
added and two commands repeated (the `HOST=` lines). A separate probe container
(not part of the raw captures) used `Defaults log_input` to show the `TSID=`
field; its output is quoted verbatim in `captures/probe-optional-fields.txt`.

**rsyslog** – stock `/etc/rsyslog.conf`, which on Ubuntu 24.04 means:

* the default file template is `RSYSLOG_FileFormat` (ISO-8601 with microseconds
  and offset), *not* the classic RFC 3164 form;
* `$RepeatedMsgReduction on` is set at `/etc/rsyslog.conf:32` (the default);
* `/etc/rsyslog.d/50-default.conf` routes `auth,authpriv.*` to
  `/var/log/auth.log`.

The traditional pass installs `docker/victim/10-traditional.conf`
(`$ActionFileDefaultTemplate RSYSLOG_TraditionalFileFormat`) as
`/etc/rsyslog.d/10-detlab-traditional.conf` at container start.

**Credentials used by the attacker** – `docker/wordlist.txt` has 10 passwords
(the last one, `letmein123`, is root's real password); `docker/users.txt` has 15
usernames, of which 14 do not exist on the host and `ubuntu` exists in the base
image. No downloaded wordlist was used.

## Commands

Everything is scripted and idempotent:

```bash
bash captures/run_capture.sh
```

The script refuses to run if any `detlab-*` Docker object already exists,
builds the two images, creates `detlab-net` with `docker network create
--internal`, runs each scenario (truncating `/var/log/auth.log` first), copies
the log out, and removes every container, network and image it created. It also
verifies afterwards that no object that existed before the run is gone and that no `detlab`
container, image, build layer, network or volume remains. Unrelated objects that appear during the
run are reported as warnings and left alone.

Scenario drivers (baked into the images, sources in `docker/`):

| Scenario | Driver | Runs as |
|---|---|---|
| a. ssh_bruteforce | `attacker-scripts/ssh_bruteforce.sh` | hydra in `detlab-attacker` |
| b. ssh_logins | `attacker-scripts/ssh_logins.sh` | ssh/sshpass in `detlab-attacker` |
| c. sudo | `attacker-scripts/sudo.sh` | ssh as alice/bob from `detlab-attacker` |
| d. accounts | `victim/victim-scripts/accounts.sh` | root in `detlab-victim` (`docker exec`) |

Exact hydra invocations (25 attempts total):

```
hydra -t 1 -I -L /opt/detlab/users.txt -p 'not-the-password' ssh://detlab-victim
hydra -t 1 -I -f -l root -P /opt/detlab/wordlist.txt ssh://detlab-victim
```

No ports were published, no `--network host`, no privileged containers, no host
bind mounts. The only network is `detlab-net` (`--internal`), so the victim has
no route out; the attacker can reach only the victim.

## Reproducibility notes

* **BuildKit cannot resolve DNS on this host.** `docker build` with BuildKit
  fails every `apt-get update` with `Temporary failure resolving
  'archive.ubuntu.com'` (BuildKit's RUN steps get the systemd-resolved stub
  `127.0.0.53`; ordinary `docker run` containers get the daemon's working
  resolvers). The script therefore builds with `DOCKER_BUILDKIT=0`; the legacy
  builder runs build containers with the daemon's resolvers and works. No host
  setting was changed.
* hydra reuses one SSH connection for up to `MaxAuthTries` (6) attempts, then
  sshd disconnects it and hydra waits ~30 s before reconnecting. The 10-word
  root pass therefore takes about 90 s. The sshpass loop used for the
  failed-login scenarios opens a fresh connection per attempt and takes 2-5 s.
* Container hostname is `detlab-victim`; the attacker is `172.21.0.3` in both
  passes (Docker assigns addresses in creation order).

## Cleanup evidence

`run_capture.sh` snapshots the four Docker object lists and `df` output into
`baseline/before/` and `baseline/after/` (local only, gitignored: they list the host's unrelated
containers). The check passed: nothing that existed before the run was gone, and no
`detlab-` object remained. The counts, 7 containers, 8 images, 7 networks and 10 volumes before
and after, belong to unrelated work on the host, which the harness never touches:

```
$ docker ps -a --format '{{.Names}}' | grep detlab      # (no output)
$ docker images --format '{{.Repository}}:{{.Tag}}' | grep detlab   # (no output)
```

Disk (`/dev/sda1`, 38G):

```
session start (00:56): 29G used, 7.4G available (80%)
session end   (03:05): 29G used, 7.4G available (80%)
```

The script's own before/after snapshots (`baseline/before/df.txt`,
`baseline/after/df.txt`) both read 7.3G available at the moment they were taken
(the ~30 MB of BuildKit cache left by one earlier failed BuildKit attempt was
still present; it was pruned afterwards with `docker builder prune -f`,
restoring build cache to its exact pre-run size of 445.8 MB). Peak added disk
was the pulled base plus two Ubuntu-based images with a few hundred MB of
packages, comfortably inside the 1.5 GB budget.
