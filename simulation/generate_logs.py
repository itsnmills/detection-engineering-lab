#!/usr/bin/env python3
"""Generate a reproducible synthetic Linux auth.log with a scripted intrusion in it.

Nothing here touches a real sshd or a real host: every line is written by this
script in the Debian/Ubuntu auth.log format. The output is deterministic (fixed
seed, fixed date), so the committed log and alerts can be regenerated and diffed.

Scenario, host web01, 2026-10-28:
  * all day: normal admin/cron/login noise, plus a few lines that look
    suspicious but are not (sub-threshold failures, nologin service account)
  * 16:45:  alice runs `sudo -i` for maintenance (benign, but the sudo-shell rule
            fires: recorded in the ground truth as a known false positive)
  * 02:13+: attacker 203.0.113.50 brute-forces SSH, logs in as root with the
            guessed password, creates a backdoor user, adds it to sudo, logs in
            as that user and opens a root shell
"""
import argparse
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

HOST = "web01"
DAY = datetime(2026, 10, 28)
ATTACKER = "203.0.113.50"


class Log:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.lines = []          # (datetime, order, text)
        self._pid = 900

    def pid(self):
        self._pid += self.rng.randint(1, 40)
        return self._pid

    def add(self, when, program, message, pid=True):
        tag = f"{program}[{self.pid()}]" if pid else program
        stamp = f"{when:%b} {when.day:>2} {when:%H:%M:%S}"
        self.lines.append((when, len(self.lines), f"{stamp} {HOST} {tag}: {message}"))

    def sudo(self, when, user, target, command, tty="pts/0", pwd=None):
        pwd = pwd or f"/home/{user}"
        self.add(when, "sudo", f"{user:>8} : TTY={tty} ; PWD={pwd} ; USER={target} ; COMMAND={command}", pid=False)

    def render(self):
        return "\n".join(t for _, _, t in sorted(self.lines)) + "\n"


def at(h, m, s=0):
    return DAY + timedelta(hours=h, minutes=m, seconds=s)


def benign_noise(log):
    rng = log.rng
    for h in range(24):                                   # hourly cron
        t = at(h, 17)
        log.add(t, "CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")
        log.add(t + timedelta(seconds=1), "CRON", "pam_unix(cron:session): session closed for user root")
    log.add(at(6, 30, 1), "useradd", "new user: name=_chrony, UID=113, GID=121, home=/var/lib/chrony, shell=/usr/sbin/nologin, from=none")
    for hh, mm in ((9, 5), (13, 30)):                     # alice, key-based
        log.add(at(hh, mm), "sshd", f"Accepted publickey for alice from 10.0.0.5 port {rng.randint(40000, 60000)} ssh2: RSA SHA256:Zk3...")
        log.add(at(hh, mm, 1), "sshd", "pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)")
    for cmd, mm, ss in (("/usr/bin/apt update", 10, 0), ("/usr/bin/systemctl restart nginx", 12, 30),
                        ("/usr/bin/journalctl -u nginx", 14, 10)):
        log.sudo(at(9, mm, ss), "alice", "root", cmd)
    for i, ss in enumerate((0, 6)):                       # bob fumbles twice, then logs in
        log.add(at(9, 40, ss), "sshd", f"Failed password for bob from 10.0.0.8 port {52000 + i} ssh2")
    log.add(at(9, 40, 15), "sshd", "Accepted password for bob from 10.0.0.8 port 52002 ssh2")
    for hh, mm in ((3, 5), (11, 42), (20, 9)):            # internet background noise, below threshold
        log.add(at(hh, mm), "sshd", f"Failed password for invalid user ubnt from 192.0.2.77 port {rng.randint(30000, 60000)} ssh2")
    log.add(at(10, 1), "sshd", "Connection closed by authenticating user bob 10.0.0.8 port 52010 [preauth]")


def known_false_positive(log):
    t = at(16, 45)
    log.sudo(t, "alice", "root", "/bin/bash")
    return {"time": t, "rule_title": "Sudo Used To Spawn A Root Shell", "technique": "T1548.003",
            "label": "known_false_positive",
            "note": "alice opened a root shell with sudo -i during planned maintenance."}


def attack(log):
    rng, truth = log.rng, []
    t = at(2, 13, 0)
    users = ["admin", "test", "oracle", "ubuntu", "postgres", "user", "root", "root", "root", "root", "root", "root", "root", "root"]
    failure_times = []
    for i, user in enumerate(users):
        t += timedelta(seconds=rng.randint(2, 4))
        failure_times.append(t)
        who = "root" if user == "root" else f"invalid user {user}"
        log.add(t, "sshd", f"Failed password for {who} from {ATTACKER} port {41000 + i} ssh2")
    truth.append({"time": failure_times[4], "rule_title": "SSH Password Brute Force From One Source",
                  "technique": "T1110.001", "label": "attack",
                  "note": f"{len(users)} failures from {ATTACKER}; alert fires on the 5th."})

    t += timedelta(seconds=5)
    log.add(t, "sshd", f"Accepted password for root from {ATTACKER} port 41020 ssh2")
    log.add(t, "sshd", "pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)")
    truth.append({"time": t, "rule_title": "Successful SSH Root Login With Password",
                  "technique": "T1078.003", "label": "attack", "note": "Brute force succeeded."})

    t += timedelta(seconds=70)
    log.add(t, "groupadd", "new group: name=sysupd, GID=1002")
    log.add(t, "useradd", "new user: name=sysupd, UID=1002, GID=1002, home=/home/sysupd, shell=/bin/bash, from=/dev/pts/0")
    truth.append({"time": t, "rule_title": "Local Interactive User Account Created",
                  "technique": "T1136.001", "label": "attack", "note": "Backdoor account sysupd."})
    log.add(t + timedelta(seconds=15), "passwd", "pam_unix(passwd:chauthtok): password changed for sysupd")

    t += timedelta(seconds=25)
    log.add(t, "usermod", "add 'sysupd' to group 'sudo'")
    log.add(t, "usermod", "add 'sysupd' to shadow group 'sudo'")
    truth.append({"time": t, "rule_title": "User Added To A Privileged Local Group",
                  "technique": "T1098.007", "label": "attack", "note": "sysupd granted sudo."})

    t += timedelta(seconds=110)
    log.add(t, "sshd", f"Accepted password for sysupd from {ATTACKER} port 41090 ssh2")
    log.add(t, "sshd", "pam_unix(sshd:session): session opened for user sysupd(uid=1002) by (uid=0)")
    t += timedelta(seconds=25)
    log.sudo(t, "sysupd", "root", "/bin/bash", tty="pts/1", pwd="/home/sysupd")
    truth.append({"time": t, "rule_title": "Sudo Used To Spawn A Root Shell",
                  "technique": "T1548.003", "label": "attack", "note": "Root shell via the backdoor account."})
    return truth


def generate(seed=1337):
    log = Log(seed)
    benign_noise(log)
    truth = [known_false_positive(log)] + attack(log)
    truth.sort(key=lambda e: e["time"])
    for e in truth:
        e["time"] = e["time"].isoformat()
    return log.render(), truth


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--seed", type=int, default=1337)
    args = ap.parse_args()
    text, truth = generate(args.seed)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "auth.log").write_text(text)
    (out / "ground_truth.json").write_text(json.dumps(truth, indent=2) + "\n")
    print(f"wrote {out / 'auth.log'} ({text.count(chr(10))} lines) and ground_truth.json ({len(truth)} expected alerts)")


if __name__ == "__main__":
    main()
