# Findings: real Ubuntu 24.04 auth.log vs. the lab's assumptions

> **Status.** This report was written against commit `2d72f6d` (the first version of the parser and rules), as
> validation only, and is kept as the record of what the real logs showed. **Items 1 to 5 below have since been
> fixed** in `detlab/parser.py` and `rules/`, and the captures are now regression tests (`tests/run_tests.py`,
> section 5, with `expected_alerts.json`); the tables in sections 4 and 6 and the alert counts describe the
> *pre-fix* behaviour. Corrections made when the report was reviewed: the rsyslog repeated-message summaries hide
> **8** failure events, not 7 (25 failures in total: 17 plain lines plus 8 inside two summary lines), and after the
> fixes each format raises 16 alerts, not 18. The per-run CLI output mentioned below (`analysis/`) is not kept in the
> repository; regenerate it with the command shown.

Raw captures are in `raw/default/` and `raw/traditional/` (see `PROVENANCE.md`).

Every file below was produced by real software in the containers:

```
cd <repo root>
PYTHONDONTWRITEBYTECODE=1 python3 -m detlab.detect --rules rules \
    --logs captures/raw/<format>/<scenario>.log --year 2026
```

## Headline results

| File | lines | parsed | skipped | gaps | alerts |
|---|---:|---:|---:|---:|---:|
| `raw/default/ssh_bruteforce.log` | 105 | **0** | **105** | 0 | **0** |
| `raw/default/ssh_logins.log` | 30 | **0** | **30** | 0 | **0** |
| `raw/default/sudo.log` | 132 | **0** | **132** | 0 | **0** |
| `raw/default/accounts.log` | 25 | **0** | **25** | 0 | **0** |
| `raw/traditional/ssh_bruteforce.log` | 105 | 105 | 0 | 0 | 2 |
| `raw/traditional/ssh_logins.log` | 30 | 30 | 0 | 0 | 1 |
| `raw/traditional/sudo.log` | 132 | 132 | 0 | 0 | 9 |
| `raw/traditional/accounts.log` | 25 | 25 | 0 | 0 | 6 |

292 lines per format. On the **default** Ubuntu 24.04 log every single line is
unparseable, so the project's rules see nothing at all. On the traditional
format the parser handles every line with **0 extraction gaps**, and 18 alerts
are raised — but 2 of those 18 are false positives, PAM keyboard-interactive
brute force is invisible to the rules, and 8 of the 25 failed attempts never
reach the parser. Details below.

---

## 1. The default Ubuntu 24.04 `auth.log` is ISO-8601, and the parser rejects all of it

Real first line of the default capture:

```
2026-10-30T02:26:21.389998+00:00 detlab-victim sshd[26]: Invalid user admin from 172.21.0.3 port 40142
```

The line the project's samples and parser assume:

```
Oct 28 09:00:00 web01 sshd[2001]: Failed password for alice from 10.0.0.5 port 50001 ssh2
```

`detlab/parser.py` `_ENVELOPE` starts with `^(?P<mon>[A-Z][a-z]{2})\s+`, so an
ISO timestamp never matches: `parse_line()` returns `None` for every line and
`skipped` equals the line count. Result: 0 events, 0 alerts, and — importantly —
**0 extraction gaps**, because gaps are only counted on events that parsed.

This is not a journald-only problem. The README's Limitations say
"Journald/ISO-8601 timestamps are not parsed", but Ubuntu 24.04's stock
`rsyslog` (8.2312) writes ISO-8601 to `/var/log/auth.log` by default. The
project's premise — that its samples are the Debian/Ubuntu `auth.log` format —
does not hold for a default install of the very distribution named in the
samples.

**Class: PARSER** (timestamp envelope), with a **FORMAT-ASSUMPTION** on top
(the README frames ISO-8601 as journald, not as the rsyslog default).

## 2. rsyslog collapses repeated failures into a line no rule can see

`/etc/rsyslog.conf:32` on Ubuntu 24.04 is `$RepeatedMsgReduction on`. hydra
reuses one TCP connection for up to `MaxAuthTries` (6) password attempts, so the
same `Failed password for root from <ip> port <same port>` line repeats
byte-for-byte. Real output:

```
Oct 30 02:31:11 detlab-victim sshd[61]: Failed password for root from 172.21.0.3 port 42296 ssh2
Oct 30 02:31:26 detlab-victim sshd[61]: message repeated 5 times: [ Failed password for root from 172.21.0.3 port 42296 ssh2]
...
Oct 30 02:31:58 detlab-victim sshd[63]: Failed password for root from 172.21.0.3 port 48004 ssh2
Oct 30 02:32:07 detlab-victim sshd[63]: message repeated 3 times: [ Failed password for root from 172.21.0.3 port 48004 ssh2]
```

What the project assumes (one line per attempt):

```
Oct 28 14:02:08 web01 sshd[1205]: Failed password for root from 198.51.100.7 port 40003 ssh2
```

Measured: the capture contains **25 failed-password events** (hydra: 15 usernames
× 1 password, then 10 passwords for `root`). The parser saw **17 failure
events**; the other **8 failures exist only inside the two `message repeated`
lines** (5 + 3), which start with `message`, not `Failed`, so `_SSH_AUTH` never matches
them and the extraction-gap detector does not flag them either.

Impact on the brute-force rule: a single-user attack that reuses connections
(hydra/medusa do) produces at most one parseable `Failed password` line per
TCP connection, i.e. per 6 attempts. A 5-in-2-minutes threshold therefore needs
roughly 30 attempts instead of 5 before it fires, and a 5-attempt burst on one
connection would never fire at all. In this capture the rule still fired at
02:30:40 because the 15 *invalid-user* attempts used different usernames (so
their lines were not identical and were not reduced).

**Class: PARSER** (unhandled rsyslog summary line) and **RULE** (threshold
counts lines, not attempts). This is not mentioned anywhere in the README.

## 3. `Failed keyboard-interactive/pam` is not written by stock Ubuntu 24.04

All six login cases, and the exact `auth_method` string sshd logged under
`UsePAM yes`:

| Case | Real line (traditional capture) | Parsed as |
|---|---|---|
| alice, password, success | `Accepted password for alice from 172.21.0.3 port 37954 ssh2` | success / `password` |
| alice, publickey, success | `Accepted publickey for alice from 172.21.0.3 port 37966 ssh2: ED25519 SHA256:LzYy…` | success / `publickey` |
| root, password, success | `Accepted password for root from 172.21.0.3 port 37982 ssh2` | success / `password` |
| alice, keyboard-interactive, success | `Accepted keyboard-interactive/pam for alice from 172.21.0.3 port 37984 ssh2` | success / `keyboard-interactive/pam` |
| alice, password, failure | `Failed password for alice from 172.21.0.3 port 38000 ssh2` | failure / `password` |
| alice, keyboard-interactive, failure | **no `Failed …` line at all** (see below) | **no auth fields** |

So `Accepted keyboard-interactive/pam` **is** real, and the project's
root-password rule would match it for root. But a *failed* keyboard-interactive
login (three full PAM rounds answered, exchange completed, client got
`Permission denied`) produced only:

```
Oct 30 02:32:15 detlab-victim sshd[136]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=172.21.0.3  user=alice
Oct 30 02:32:17 detlab-victim sshd[134]: error: PAM: Authentication failure for alice from 172.21.0.3
Oct 30 02:32:17 detlab-victim sshd[137]: pam_unix(sshd:auth): authentication failure; …
Oct 30 02:32:19 detlab-victim sshd[134]: error: PAM: Authentication failure for alice from 172.21.0.3
…
Oct 30 02:32:21 detlab-victim sshd[134]: Connection closed by authenticating user alice 172.21.0.3 port 46564 [preauth]
```

The line the project's building block and samples assume:

```
Oct 28 14:02:20 web01 sshd[1215]: Failed keyboard-interactive/pam for root from 198.51.100.9 port 33001 ssh2
```

No such line appears anywhere in the 584 captured lines
(`grep -rc 'Failed keyboard-interactive' raw/` → 0 in all eight files). The
consequence is severe for rule 1: `lnx_auth_ssh_failed_password` lists
`keyboard-interactive/pam` as a method, but a PAM-backed keyboard-interactive
brute force produces **no parseable failure event at all**, so the correlation
can never fire for it. The README's false-positive note "PAM MFA prompts also
log as `keyboard-interactive/pam`, so failed second factors count" is wrong for
failures on this platform: only the *success* line uses that method string.

**Class: FORMAT-ASSUMPTION** (the wording does not exist for PAM failures) and
**RULE** (the method list gives false confidence). The gap detector does not
help: `error: PAM: Authentication failure for …` does not match
`_EXPECTED["sshd"]` either.

## 4. Sudo: two real false positives, and the documented miss is real

All 14 `COMMAND=` lines from `raw/traditional/sudo.log`, with the alert decision:

| # | Real `sudo` line (fields abridged) | Alert? |
|---|---|---|
| 1 | `alice : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash` (`sudo -i`) | yes |
| 2 | `alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash` (`sudo -s`) | yes |
| 3 | `alice : … USER=root ; COMMAND=/usr/bin/bash` (`sudo bash`) | yes |
| 4 | `alice : … USER=root ; COMMAND=/bin/sh -c id` | yes |
| 5 | `alice : … USER=root ; COMMAND=/usr/bin/env bash` | yes |
| 6 | `alice : … USER=root ; COMMAND=/usr/bin/su -` | yes |
| 7 | `alice : … USER=bob ; COMMAND=/usr/bin/bash` (`sudo -u bob bash`) | no — documented miss |
| 8 | `alice : … USER=root ; COMMAND=/usr/bin/ls -la /root` | no |
| 9 | `alice : 2 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id` | no |
| 10 | `alice : 2 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/bash` | **yes — false positive** |
| 11 | `bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/id` | no |
| 12 | `bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/bash` | **yes — false positive** |
| 13 | `alice : HOST=detlab-victim ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/ls -la /root` | no |
| 14 | `alice : HOST=detlab-victim ; TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash` | yes |

The two false positives are **failed authentications**: in line 10 alice typed
the wrong password twice and no root shell was ever started; in line 12 bob is
not in the sudoers file and sudo refused before running anything. Both carry
`USER=root` and a shell in `COMMAND=`, which is all
`lnx_auth_sudo_root_shell.yml` checks, so both alert as "Sudo Used To Spawn A
Root Shell". The parser has no field for the authentication outcome, so the rule
cannot tell a successful `sudo bash` from a rejected one. This is a real,
reproducible false positive that the rule's false-positive notes do not mention
(they only discuss legitimate successful shells).

Confirmed working as assumed:

* `COMMAND=/usr/bin/bash`, `/bin/sh -c id`, `/usr/bin/env bash`, `/usr/bin/su -`
  all match; `ls`/`id` do not.
* `sudo -u bob bash` logs `USER=bob` and does **not** alert — the documented
  blind spot is real.
* The parser's `KEY=value` handling copes with `HOST=` (line 13/14 alert/no-alert
  correctly). Real stock `sudo` 1.9.15p5 emits only
  `TTY=… ; PWD=… ; USER=… ; COMMAND=…`.
* **`TSID=` is not emitted by `Defaults use_pty`.** Ubuntu 24.04's
  `/etc/sudoers:15` already sets `Defaults use_pty`, and every captured line has
  `TTY=` but no `TSID=`. The probe shows `TSID=000001` appears only with
  `Defaults log_input` (and then `TTY=` is absent because stdin was not a tty);
  see `analysis/probe-optional-fields.txt`. The project's sample line with
  `TSID=00000A` is therefore not something stock 24.04 produces.

**Class: RULE** (false positive; no auth-outcome check) and **FORMAT-ASSUMPTION**
(minor: `TSID=` placement in the sample).

## 5. Accounts: the two group wordings are right, with three smaller differences

Real lines and alert decisions from `raw/traditional/accounts.log`:

| Command (as run by root) | Real auth.log line(s) | Alert |
|---|---|---|
| `useradd -m -s /bin/bash backdoor` | `new group: name=backdoor, GID=1003` then `new user: name=backdoor, UID=1003, GID=1003, home=/home/backdoor, shell=/bin/bash, from=none` | 1 (creation) |
| `useradd -G sudo -s /bin/bash u2` | `new group: name=u2, GID=1004`, `new user: … name=u2 …`, `add 'u2' to group 'sudo'`, `add 'u2' to shadow group 'sudo'` | 2 (creation + group) |
| `adduser --disabled-password --gecos '' u3` | `groupadd`: `group added to /etc/group: name=u3`, `group added to /etc/gshadow: name=u3`, `new group: name=u3`; `useradd`: `new user: name=u3, … shell=/bin/bash, from=none`; `chfn`: `changed user 'u3' information`; `gpasswd`: `members of group users set by root to u3` | 1 (creation, from the `useradd` line) |
| `usermod -aG sudo backdoor` | `add 'backdoor' to group 'sudo'` + `add 'backdoor' to shadow group 'sudo'` | 1 |
| `gpasswd -a bob sudo` | `user bob added by root to group sudo` | 1 |
| `gpasswd -d bob sudo` | `user bob removed by root from group sudo` | 0 |
| `adduser --system --no-create-home svc1` | `new user: name=svc1, UID=102, GID=65534, home=/nonexistent, shell=/usr/sbin/nologin, from=none` | 0 (nologin filter) |
| `usermod -aG dialout bob` | `add 'bob' to group 'dialout'` + shadow group line | 0 (not an admin group) |
| `deluser u3` | `userdel`: `delete user 'u3'`, `delete 'u3' from group 'users'`, `removed group 'u3' owned by 'u3'`, `removed shadow group 'u3' owned by 'u3'`, `delete 'u3' from shadow group 'users'` | 0 (no rule) |
| `passwd alice` | `passwd[490]: pam_unix(passwd:chauthtok): password changed for alice` | 0 (no rule) |

The two assumptions the README called unverified are **correct**:

* `usermod -aG` and `useradd -G` both write `add '<user>' to group '<group>'`
  **and** `add '<user>' to shadow group '<group>'`. The rule alerts once per
  action because only `group_kind: group` matches — the shadow-group filter
  works.
* `gpasswd -a` writes `user bob added by root to group sudo`; the removal writes
  `user bob removed by root from group sudo` and does not alert.
* `adduser bob sudo` (tested in the probe) delegates to `usermod -aG`, so the
  rule covers the command an admin actually types. `adduser <newuser>` delegates
  to `useradd`, so it alerts as a creation even though the log program is
  `useradd`, not `adduser`.

Differences from the project's samples (all minor for the current rules):

* Real `useradd -m` logs a `new group:` line **before** `new user:`. The samples
  only contain the `new user:` line. No double alert today because the rule
  matches `message|startswith: 'new user:'`, but any rule that matched all
  `useradd` lines would count two events.
* `from=none` when the command has no controlling terminal (`docker exec`),
  versus `from=/dev/pts/0` in the samples. The parser ignores the field.
* `adduser`'s automatic primary-group handling produces a **third gpasswd
  wording** the parser does not know: `members of group users set by root to
  u3` (gpasswd `-M`). It is harmless here (group `users`), but it is a wording
  the rule would miss if it ever named `sudo`/`wheel`/`admin`/`root`.

**Class: FORMAT-ASSUMPTION** (minor) and **RULE** (minor, unparsed gpasswd
wording). The core group-membership assumption is validated.

## 6. Every alert, exactly as the CLI printed it

```
traditional/ssh_bruteforce.log
  02:30:40  SSH Password Brute Force From One Source   (event_count=5, 172.21.0.3 → detlab-victim)
  02:32:08  Successful SSH Root Login With Password
traditional/ssh_logins.log
  02:32:11  Successful SSH Root Login With Password
traditional/sudo.log
  02:32:24  Sudo Used To Spawn A Root Shell   (sudo -i)
  02:32:26  Sudo Used To Spawn A Root Shell   (sudo -s)
  02:32:28  Sudo Used To Spawn A Root Shell   (sudo bash)
  02:32:30  Sudo Used To Spawn A Root Shell   (sudo /bin/sh -c id)
  02:32:32  Sudo Used To Spawn A Root Shell   (sudo env bash)
  02:32:34  Sudo Used To Spawn A Root Shell   (sudo su -)
  02:33:30  Sudo Used To Spawn A Root Shell   (2 incorrect password attempts, COMMAND=/usr/bin/bash)  FALSE POSITIVE
  02:34:20  Sudo Used To Spawn A Root Shell   (bob: user NOT in sudoers, COMMAND=/usr/bin/bash)     FALSE POSITIVE
  02:34:22  Sudo Used To Spawn A Root Shell   (log_host, sudo -i)
traditional/accounts.log
  02:34:27  Local Interactive User Account Created  (backdoor)
  02:34:27  Local Interactive User Account Created  (u2)
  02:34:27  Local Interactive User Account Created  (u3, created via adduser→useradd)
  02:34:27  User Added To A Privileged Local Group   (u2 via useradd -G sudo)
  02:34:27  User Added To A Privileged Local Group   (backdoor via usermod -aG sudo)
  02:34:27  User Added To A Privileged Local Group   (bob via gpasswd -a)
```

default format: 0 alerts from all four files.

## 7. The extraction-gap detector inherits the parser's blind spots

All eight files report `0 extraction gap(s)`. That is not evidence of health:

* the ISO-8601 files have no parsed events, so no gaps can be computed;
* `message repeated 5 times: [ Failed password … ]` looks like a brute-force
  event but is not counted as a gap, because `_EXPECTED["sshd"]` only triggers on
  lines starting with `Failed`/`Accepted`;
* `error: PAM: Authentication failure for alice from …` is the only failure
  evidence for keyboard-interactive logins and is not counted as a gap, for the
  same reason;
* `members of group users set by root to u3` is not counted as a `gpasswd` gap
  because `_EXPECTED["gpasswd"]` only looks for `added by` / `to (shadow )?group`.

The gap mechanism is a good idea, but its triggers encode the same wording
assumptions as the rules, so it cannot detect a wording the author did not
anticipate. A better trigger for `sshd` would be "any line containing `for <user>
from <ip>` or `authentication failure`", and for `gpasswd` "any line with
`group` and a username".

## 8. Discrepancy summary

| # | Class | Where | One line |
|---|---|---|---|
| 1 | PARSER + FORMAT-ASSUMPTION | `detlab/parser.py` `_ENVELOPE` | Default Ubuntu 24.04 auth.log is ISO-8601; 292/292 lines skipped, 0 alerts. |
| 2 | PARSER + RULE | `detlab/parser.py`, `rules/lnx_auth_ssh_brute_force.yml` | rsyslog `message repeated N times` hides 8 of 25 failed attempts; threshold counts lines, not attempts. |
| 3 | FORMAT-ASSUMPTION + RULE | `rules/lnx_auth_ssh_failed_password.yml` | `Failed keyboard-interactive/pam` is never written for PAM failures; kbdint brute force is invisible. |
| 4 | FALSE-POSITIVE | `rules/lnx_auth_sudo_root_shell.yml` | `2 incorrect password attempts … COMMAND=/usr/bin/bash` alerts; no shell was spawned. |
| 5 | FALSE-POSITIVE | `rules/lnx_auth_sudo_root_shell.yml` | `bob : user NOT in sudoers … COMMAND=/usr/bin/bash` alerts; sudo refused. |
| 6 | FORMAT-ASSUMPTION | `tests/samples/lnx_auth_sudo_root_shell/*` | `TSID=` needs `Defaults log_input`; `use_pty` alone logs only `TTY=`. |
| 7 | FORMAT-ASSUMPTION | `tests/samples/lnx_auth_local_user_created/*` | `useradd -m` also logs `new group:` first; `from=none` without a tty. |
| 8 | FORMAT-ASSUMPTION | `tests/samples/lnx_auth_ssh_root_password_login/*` | Session line is `… by alice(uid=0)`, not `… by (uid=0)`. |
| 9 | RULE (minor) | `rules/lnx_auth_user_added_to_admin_group.yml` | `gpasswd: members of group X set by root to Y` wording unparsed (used by adduser for the primary group). |
| 10 | EXPECTED-MISS (documented) | sudo rule | `sudo -u bob bash` not alerted (`USER=bob`) — as documented. |
| 11 | EXPECTED-MISS (documented) | user-creation rule | `adduser --system … svc1` (nologin) not alerted — as documented. |
| 12 | EXPECTED-MISS (documented) | parser | ISO-8601 not parsed — documented, but it is the 24.04 default, not a journald edge case. |

Things that were **validated as correct**: the `usermod`/`useradd` group and
shadow-group wording and the one-alert-per-action behaviour; the `gpasswd -a`
and `-d` wording; the shell regex on real `COMMAND=` paths (`/usr/bin/bash`,
`/bin/sh -c id`, `/usr/bin/env bash`, `/usr/bin/su -`); the `nologin` filter;
`sudo -u <other>` staying silent; `HOST=` parsing; the `passwd` line; and the
brute-force correlation firing on the 5th failure inside the 2-minute window.

## 9. Proposed changes (not made)

* `detlab/parser.py`
  * Add an RFC 3339 / ISO-8601 envelope branch (`YYYY-MM-DDTHH:MM:SS[.ffffff]
    (Z|±HH:MM) host prog[pid]: msg`) and keep the RFC 3164 one. Make the year
    argument optional when the line carries its own year.
  * Recognise `message repeated N times: [ … ]`: either expand it into N copies
    (preferred for counting rules) or expose `repeat_count` and make the
    correlation sum it.
  * Extract keyboard-interactive failures from `error: PAM: Authentication
    failure for <user> from <ip>` (and/or the preceding
    `pam_unix(sshd:auth): authentication failure … user=<user>`) with
    `auth_outcome=failure`, `auth_method=keyboard-interactive/pam`, `src_ip`.
  * Add a `sudo_outcome` field (`success` vs `incorrect password attempt` /
    `user NOT in sudoers`) and the `members of group X set by root to Y`
    gpasswd wording.
  * Broaden the `_EXPECTED` triggers so these lines become extraction gaps
    instead of silently disappearing.
* `rules/lnx_auth_ssh_failed_password.yml` — decide what a real kbdint failure
  looks like on this platform (the `error: PAM` line, not `Failed
  keyboard-interactive/pam`), and drop or annotate the method list.
* `rules/lnx_auth_sudo_root_shell.yml` — require a successful sudo event (no
  `incorrect password attempt`, no `user NOT in sudoers`, ideally a matching
  `pam_unix(sudo:session): session opened` line).
* `rules/lnx_auth_user_added_to_admin_group.yml` — add the `members of group`
  wording if it can name an admin group.
* `tests/samples/` — replace the assumed kbdint failure, `TSID=` and session
  lines with the captured ones; add the two sudo false-positive lines and a
  `message repeated` sample to `known_misses.log`/`benign.log` so the current
  behaviour is at least asserted.
* `README.md` — correct: the default 24.04 log format; "failed second factors
  count" (they do not, on this platform); `TSID=` only with I/O logging; the
  extra `new group:` line; that `adduser` is covered through `useradd`/
  `usermod`; and add the rsyslog repeated-message reduction to Limitations.
* `simulation/generate_logs.py` — the synthetic log is fine for exercising the
  pipeline, but its wording should be regenerated from these captures so the
  simulation stops encoding the wrong kbdint and sudo assumptions.

## 10. What this validation does not cover

* One sshd build (`9.6p1 Ubuntu-3ubuntu13.20`), one PAM stack (`pam_unix`), no
  MFA/second-factor module, no account-lockout or `pam_faillock`, no
  `fail2ban`. The exact `error: PAM` wording is PAM/sshd-version specific; the
  finding is "this is what stock 24.04 writes", not "no sshd ever writes
  `Failed keyboard-interactive/pam`".
* Containers have no systemd/journald, so journald output was not tested at all.
* A single source IP and one hydra version (9.5); connection-reuse behaviour
  (and therefore the `message repeated` effect) depends on the tool.
* Root login with a public key (the rule says it is out of scope) was not
  captured; only alice's publickey login was.
* `TSID=` was demonstrated with a separate probe container
  (`analysis/probe-optional-fields.txt`), not in the four raw scenario files.
