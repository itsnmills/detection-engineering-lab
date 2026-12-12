# detection-engineering-lab

[![CI](https://github.com/itsnmills/detection-engineering-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/itsnmills/detection-engineering-lab/actions/workflows/ci.yml)

Five Sigma detection rules for Linux `auth.log`, each mapped to a MITRE ATT&CK technique and tested with malicious, benign and known-miss samples.
A scripted attack simulation checked against a ground-truth file shows the rules firing end to end, and a pySigma pipeline converts them to Splunk SPL, which I then ran on a real (throwaway) Splunk instance.
I built it to practise the full detection-engineering loop. The test suite runs offline with Python 3 and PyYAML, no root. The rules were also checked against logs captured from real OpenSSH, sudo and shadow-utils in throwaway Docker containers, which found real bugs in my first version (see [Validation against real logs](#validation-against-real-logs)).

> **Scope, stated plainly.** The attack simulation is synthetic: a script writes the log lines. I wrote
> both the rules and that attack, so "5 of 5 attack steps detected" proves the pipeline works end to end,
> not that the rules would catch a real intruder. The real-log validation covers **one OS image**
> (Ubuntu 24.04) in a lab, not a production host. The Splunk run uses **my own field extractions** on a
> single throwaway instance loaded with those same captures, not a production Splunk with the official Linux
> add-on. See [Limitations](#limitations).

## At a glance

- **5 alerting Sigma rules** (plus 1 building-block rule that only feeds the brute-force correlation), one rule per file in `rules/`
- **5 ATT&CK techniques:** T1110.001, T1078.003, T1548.003, T1136.001, T1098.007
- **40 unit tests** for the parser and the Sigma matcher
- **14 test sample files:** 5 `malicious.log`, 5 `benign.log` and 4 `known_misses.log` (documented blind spots)
- **Simulation:** 6 alerts on an 88-line synthetic `web01` log. 5 of 5 attack steps detected, 1 false positive (an admin's `sudo -i`, predicted in the rule's false-positive notes), 0 unparseable lines, 0 extraction gaps
- **Real-log validation:** 8 captures (584 lines) from real OpenSSH 9.6p1 / sudo 1.9.15p5 on Ubuntu 24.04, in two timestamp formats; they exposed 4 real bugs, all fixed and now regression-tested
- **Splunk conversion:** all 5 rules convert with pySigma
- **Splunk run:** on Splunk 10.0.13 the converted queries return the same alerts as the matcher on all 8 captures, and my
  field extractions match the parser on all 591 lines. Two hand-written edge cases confirm that the converted brute-force
  query misses bursts the matcher catches; a hand-fixed query catches both (see [Running the queries in Splunk](#running-the-queries-in-splunk))

## Test output

Output of `SIGMA=.venv/bin/sigma PYTHONDONTWRITEBYTECODE=1 python3 tests/run_tests.py`, with sigma-cli installed from
`requirements-dev.txt`. Without sigma-cli, section 6 prints `SKIP` and the final line says so. The seven sections are
described under [Tests](#tests).

```

== 1. Engine unit tests
  PASS  40 engine tests

== 2. Rule metadata lint
  PASS  5 alerting rules in 6 files (need 3 to 5; building-block rules do not count)
  PASS  lnx_auth_local_user_created.yml / Local Interactive User Account Created
  PASS  lnx_auth_ssh_brute_force.yml / SSH Password Brute Force From One Source
  PASS  lnx_auth_ssh_failed_password.yml / SSH Failed Password Attempt
  PASS  lnx_auth_ssh_root_password_login.yml / Successful SSH Root Login With Password
  PASS  lnx_auth_sudo_root_shell.yml / Sudo Used To Spawn A Root Shell
  PASS  lnx_auth_user_added_to_admin_group.yml / User Added To A Privileged Local Group
  PASS  all correlation references resolve

== 3. Per-rule malicious / benign / known-miss samples
  PASS  lnx_auth_local_user_created: malicious.log declares '# expect-alerts: N'
  PASS  lnx_auth_local_user_created: malicious sample raises 2 alert(s) from this rule, no parse/extraction gaps
  PASS  lnx_auth_local_user_created: benign sample raises no alert from any rule, no parse/extraction gaps
  PASS  lnx_auth_local_user_created: known misses (documented blind spots) still do not alert
  PASS  lnx_auth_ssh_brute_force: malicious.log declares '# expect-alerts: N'
  PASS  lnx_auth_ssh_brute_force: malicious sample raises 3 alert(s) from this rule, no parse/extraction gaps
  PASS  lnx_auth_ssh_brute_force: benign sample raises no alert from any rule, no parse/extraction gaps
  PASS  lnx_auth_ssh_brute_force: known misses (documented blind spots) still do not alert
  PASS  lnx_auth_ssh_failed_password: building block for a correlation rule (tested through it)
  PASS  lnx_auth_ssh_root_password_login: malicious.log declares '# expect-alerts: N'
  PASS  lnx_auth_ssh_root_password_login: malicious sample raises 3 alert(s) from this rule, no parse/extraction gaps
  PASS  lnx_auth_ssh_root_password_login: benign sample raises no alert from any rule, no parse/extraction gaps
  PASS  lnx_auth_sudo_root_shell: malicious.log declares '# expect-alerts: N'
  PASS  lnx_auth_sudo_root_shell: malicious sample raises 9 alert(s) from this rule, no parse/extraction gaps
  PASS  lnx_auth_sudo_root_shell: benign sample raises no alert from any rule, no parse/extraction gaps
  PASS  lnx_auth_sudo_root_shell: known misses (documented blind spots) still do not alert
  PASS  lnx_auth_user_added_to_admin_group: malicious.log declares '# expect-alerts: N'
  PASS  lnx_auth_user_added_to_admin_group: malicious sample raises 2 alert(s) from this rule, no parse/extraction gaps
  PASS  lnx_auth_user_added_to_admin_group: benign sample raises no alert from any rule, no parse/extraction gaps
  PASS  lnx_auth_user_added_to_admin_group: known misses (documented blind spots) still do not alert

== 4. Attack simulation
  PASS  committed auth.log equals a fresh regeneration (reproducible)
  PASS  committed ground_truth.json equals a fresh regeneration
  PASS  all 88 simulation lines parsed with no extraction gaps (skipped 0, gaps 0)
  PASS  no duplicate alerts
  PASS  alerts match ground truth exactly (6 expected)
  PASS  every attack step was detected
  PASS  committed alerts.json equals a fresh run

== 5. Real captures (Ubuntu 24.04 sshd/sudo/shadow-utils, see captures/PROVENANCE.md)
  PASS  every raw capture has reviewed expectations (8 files)
  PASS  default/accounts.log: 25 events parsed, 0 unparseable, 0 extraction gaps
  PASS  default/accounts.log: alerts match the reviewed expectations
  PASS  default/ssh_bruteforce.log: 111 events parsed, 0 unparseable, 0 extraction gaps
  PASS  default/ssh_bruteforce.log: alerts match the reviewed expectations
  PASS  default/ssh_logins.log: 30 events parsed, 0 unparseable, 0 extraction gaps
  PASS  default/ssh_logins.log: alerts match the reviewed expectations
  PASS  default/sudo.log: 132 events parsed, 0 unparseable, 0 extraction gaps
  PASS  default/sudo.log: alerts match the reviewed expectations
  PASS  traditional/accounts.log: 25 events parsed, 0 unparseable, 0 extraction gaps
  PASS  traditional/accounts.log: alerts match the reviewed expectations
  PASS  traditional/ssh_bruteforce.log: 111 events parsed, 0 unparseable, 0 extraction gaps
  PASS  traditional/ssh_bruteforce.log: alerts match the reviewed expectations
  PASS  traditional/ssh_logins.log: 30 events parsed, 0 unparseable, 0 extraction gaps
  PASS  traditional/ssh_logins.log: alerts match the reviewed expectations
  PASS  traditional/sudo.log: 132 events parsed, 0 unparseable, 0 extraction gaps
  PASS  traditional/sudo.log: alerts match the reviewed expectations
  PASS  CLI: an ISO-8601 capture runs with no --year and raises its alerts
  PASS  CLI: an RFC 3164 capture without --year is an error (exit 2), not a silent misparse
  PASS  CLI: the same RFC 3164 capture with --year 2026 raises its alerts

== 6. Splunk conversion (optional)
  PASS  sigma check reports 0 errors, 0 condition errors, 0 issues
  PASS  sigma check rejects an unknown ATT&CK technique tag (T9999.999)
  PASS  sigma check rejects a bogus ATT&CK tactic tag (attack.not-a-tactic)
  PASS  sigma convert succeeds for every rule (including the correlation rule)
  PASS  one query per alerting rule, none for building blocks (5 generated)
  PASS  conversion/splunk/lnx_auth_local_user_created.spl equals a fresh conversion
  PASS  conversion/splunk/lnx_auth_ssh_brute_force.spl equals a fresh conversion
  PASS  conversion/splunk/lnx_auth_ssh_root_password_login.spl equals a fresh conversion
  PASS  conversion/splunk/lnx_auth_sudo_root_shell.spl equals a fresh conversion
  PASS  conversion/splunk/lnx_auth_user_added_to_admin_group.spl equals a fresh conversion

== 7. Splunk edge cases, matcher side (see splunk/edge_cases/expected.json)
  PASS  every edge-case log has expectations (2 files)
  PASS  bucket_boundary.log: the sliding-window matcher raises {'SSH Password Brute Force From One Source': 1}
  PASS  repeated_summary.log: the sliding-window matcher raises {'SSH Password Brute Force From One Source': 1}

ALL CHECKS PASSED
```

## Simulation result

One scripted intrusion from `203.0.113.50` (a documentation-range address) hidden in a synthetic 24-hour log. These are the alerts the rules raised (details in [Attack simulation](#attack-simulation)):

```
[MEDIUM  ] 2026-10-28 02:13:14  SSH Password Brute Force From One Source      ATT&CK: T1110.001
[HIGH    ] 2026-10-28 02:13:51  Successful SSH Root Login With Password       ATT&CK: T1078.003
[MEDIUM  ] 2026-10-28 02:15:01  Local Interactive User Account Created        ATT&CK: T1136.001
[HIGH    ] 2026-10-28 02:15:26  User Added To A Privileged Local Group        ATT&CK: T1098.007
[MEDIUM  ] 2026-10-28 02:17:41  Sudo Used To Spawn A Root Shell               ATT&CK: T1548.003
[MEDIUM  ] 2026-10-28 16:45:00  Sudo Used To Spawn A Root Shell               ATT&CK: T1548.003  (false positive)
```

## Layout

| Path | What it is |
|---|---|
| `rules/` | Sigma rules: 5 alerting rules plus 1 building-block rule, one rule per file |
| `detlab/parser.py` | Parses syslog lines into events and extracts normalized fields (`user`, `src_ip`, `sudo_command`, ...) |
| `detlab/sigma.py` | A small Sigma engine: selections, modifiers, conditions, `event_count` correlation |
| `detlab/detect.py` | CLI: run the rules over a log file |
| `tests/run_tests.py` | The one command that runs every check |
| `tests/test_engine.py` | Unit tests for the parser and engine |
| `captures/` | Real `auth.log` captures from throwaway Docker containers (`raw/`), the harness that makes them (`run_capture.sh`, `docker/`), `PROVENANCE.md`, `FINDINGS.md`, and the hand-reviewed `expected_alerts.json` |
| `tests/samples/<rule>/` | `malicious.log`, `benign.log` and (where the README lists blind spots) `known_misses.log` |
| `simulation/generate_logs.py` | Deterministic generator for the attack log and its ground truth |
| `simulation/output/` | Saved simulation: `auth.log`, `ground_truth.json`, `alerts.json`, `alerts.txt` |
| `.github/workflows/ci.yml` | CI: the test suite on Python 3.10 and 3.12, plus a job with `sigma-cli` that runs the conversion checks and fails if `conversion/` drifts |
| `pipelines/` | pySigma processing pipeline mapping the lab's field names to a Splunk schema |
| `conversion/splunk/` | The SPL that `sigma convert` generates from the rules |
| `splunk/TA-detlab-linux-auth/` | A small Splunk app with search-time field extractions that give `linux_secure` events the field names the converted queries use |
| `splunk/run_splunk_check.sh` | Runs every query on a throwaway Splunk container and compares the results (`splunk_query.py` runs inside it, `compare.py` outside) |
| `splunk/tuned/` | Hand-fixed SPL for the problems the Splunk run found |
| `splunk/edge_cases/` | Two hand-written brute-force logs and their expected results |
| `splunk/last_run.txt` | Output of the last Splunk run |

## Setup

```bash
python3 -m pip install -r requirements.txt     # only PyYAML; Python 3.10+ (developed on 3.12)
make test                                      # or: python3 tests/run_tests.py
make simulate                                  # regenerate the simulation outputs
make detect LOG=/path/to/auth.log              # run the rules on your own log (YEAR in the Makefile is only used for RFC 3164 timestamps)
bash captures/run_capture.sh                   # optional: regenerate the real captures (needs Docker; builds and removes detlab-* containers)
make splunk                                    # optional: run the queries on a throwaway Splunk (needs Docker, ~3 GB RAM, 2 GB image)

# Optional: Sigma validation and Splunk conversion (pinned versions)
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
make convert SIGMA=.venv/bin/sigma             # sigma check + sigma convert -> conversion/splunk/
SIGMA=.venv/bin/sigma make test                # also runs the conversion checks (otherwise they are SKIPPED)
```

## Rules and ATT&CK mapping

IDs and names were checked against attack.mitre.org on 2026-10-29.

| Rule file | Technique | Tactic(s) | Level |
|---|---|---|---|
| `lnx_auth_ssh_brute_force.yml` (+ building block `lnx_auth_ssh_failed_password.yml`) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | Credential Access | medium |
| `lnx_auth_ssh_root_password_login.yml` | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Valid Accounts: Local Accounts | Initial Access, Persistence, Privilege Escalation (ATT&CK also lists Stealth) | high |
| `lnx_auth_sudo_root_shell.yml` | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Sudo and Sudo Caching | Privilege Escalation | medium |
| `lnx_auth_local_user_created.yml` | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Account: Local Account | Persistence | medium |
| `lnx_auth_user_added_to_admin_group.yml` | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Account Manipulation: Additional Local or Domain Groups | Persistence, Privilege Escalation | high |

### Field names

Sigma rules normally rely on a backend's field mapping. Here, `detlab/parser.py` plays that role and
exposes: `host`, `program`, `message`, `user`, `src_ip`, `auth_outcome`, `auth_method`, `sudo_target_user`,
`sudo_target_group`, `sudo_command`, `sudo_outcome`, `new_user_shell`, `group_kind`, `group_name`, `repeat_count`. For a real SIEM, see the
[pipeline](#splunk-conversion).

### 1. SSH password brute force (T1110.001)
A Sigma correlation. The building block `lnx_auth_ssh_failed_password.yml` matches `sshd` password failures: the
`Failed password` line, and the `error: PAM: Authentication failure for <user> from <ip>` line that sshd with
`UsePAM yes` writes for a failed keyboard-interactive login. (Real sshd does **not** write
`Failed keyboard-interactive/pam`; my first version assumed it did.) rsyslog's `message repeated N times` summary
lines are expanded so they count as N failures. The correlation fires on **5 or more from one `src_ip` against one `host`
within 2 minutes**, one alert per burst. The building block is silent on its own (`generate` is false), and lives in
its own file because the correlation spec lets only the outermost correlation rule carry metadata.

**Known false positives**
- Vulnerability scanners or authorized pentests: allow-list their IPs.
- Many users behind one NAT/bastion IP, e.g. after a password expiry or rotation.
- Automation retrying a stale password (CI, backup, monitoring).
- A failed keyboard-interactive login logs one PAM failure line per prompt round (three in the capture), so one mistyped login can count as up to three failures. Failed PAM MFA prompts count too.
- Internet noise against hosts that still allow passwords: true positives, low value; raise the threshold there.

**Blind spots (asserted in `known_misses.log`):** password *spraying* (one attempt per account from many IPs,
T1110.003) and slow guessing below 5 per 2 minutes.

### 2. Successful root login with a password (T1078.003)
Fires when `sshd` logs `Accepted password` or `Accepted keyboard-interactive/pam` for `root`. Public-key root logins
deliberately do not match.

**Known false positives:** break-glass access; legacy backup/config-management jobs that log in as root with a
password; root logins through a PAM MFA prompt; freshly provisioned images with `PermitRootLogin` still on.

### 3. Sudo used to spawn a root shell (T1548.003)
Fires when `sudo` runs a shell by basename (`bash`, `sh`, `zsh`, `dash`, `ksh`, `csh`, `fish`, `tcsh`, ...), including
behind `env` or `busybox`, or `su`, as `root`. `status: experimental`. The sudo parser reads `KEY=value` pairs, so lines
with the optional `HOST`, `GROUP`, `TSID` and `ENV` fields are handled. Sudo prints the `COMMAND=` it *would* have
run even when it refuses (`2 incorrect password attempts`, `user NOT in sudoers`); those lines get
`sudo_outcome: denied` and do not alert. My first version alerted on both, found by the real captures.

**Known false positives (this one is noisy):** admins running `sudo -i` / `sudo su -` for routine work (the
simulation includes one, below); `sudo sh -c '...'` in scripts and installers.
**Blind spots (asserted in `known_misses.log`):** `sudo -u <service-account> /bin/bash`, interpreters that spawn a
shell (`python -c 'import pty...'`), editor shell escapes. Refused attempts are deliberately not alerts and are asserted
in `benign.log` (a non-sudoer trying `sudo bash` is arguably worth its own rule). Use it as a triage signal alongside a suspicious login,
not as a standalone page.

### 4. Local user created with a login shell (T1136.001)
Fires on `useradd` "new user" events unless the shell is `nologin`/`false` (package-created service accounts).

**Known false positives:** planned onboarding and provisioning tools; packages that create service accounts with a
real shell (PostgreSQL on Debian is one example).
**Blind spot (asserted):** an attacker who gives the new account a `nologin` shell is filtered out by design.

### 5. User added to a privileged group (T1098.007)
Fires when `usermod`, `gpasswd` or `useradd` adds a user to `sudo`, `wheel`, `admin` or `root`. Two wordings are parsed:
`usermod` writes `add 'bob' to group 'sudo'` (plus a duplicate `shadow group` line, ignored so one action gives
one alert); `gpasswd -a` writes `user bob added by root to group sudo`. Removals (`removed by ... from group`) do not alert.
Both wordings were first taken from the shadow-utils source and are now **confirmed by real captures** on Ubuntu 24.04,
including `useradd -G sudo` (same wording as `usermod -aG`) and `adduser bob sudo` (delegates to `usermod`). A third
wording, `gpasswd: members of group users set by root to u3` (written by `adduser`), is not parsed; it is harmless for
the groups `adduser` uses but would be missed if it ever named `sudo`.

**Known false positives:** admin onboarding; cloud-init/Ansible/installers adding the default user to `sudo` at build
time.
**Blind spots (asserted):** root-equivalent groups such as `docker`/`lxd` are not listed; RHEL-style log formats.

## Tests

```
$ python3 tests/run_tests.py          # last run: ALL CHECKS PASSED (the conversion section needs sigma-cli, see Setup)
```

`run_tests.py` runs seven groups of checks and exits non-zero on any failure:

1. **Engine and parser unit tests** (40): modifiers, case sensitivity, `null`, `and/or/not`, `1 of x*`, unsupported syntax
   failing loudly, both timestamp envelopes and their offset forms, `message repeated` expansion and its bounds, oversize
   and hostile lines, the PAM failure line, `sudo_outcome`,
   sudo/gpasswd/usermod wording variants, correlation threshold, window boundary, per-group counting,
   re-alerting, per-host grouping, and that a 5-failure burst straddling a minute boundary still alerts (sliding window).
2. **Rule lint**: one rule per file; every rule has id (UUID), status, description, author, date, level, tags, a real
   ATT&CK technique *and* tactic tag, and non-placeholder `falsepositives`; 3 to 5 alerting rules; correlation
   references resolve. (The lint checks that a technique tag has the right shape; it does not look the ID up in ATT&CK.)
3. **Per-rule samples**: `malicious.log` must raise *exactly* the number of alerts declared in its
   `# expect-alerts: N` header. `benign.log` must raise **no alert from any rule**. Optional `known_misses.log` holds the
   blind spots listed above and must also raise no alert: if you improve a rule, the test fails until you move the line
   to `malicious.log` and update this README. Every sample must parse with **zero extraction gaps** (below).
4. **Simulation**: regenerated output must equal the committed files, and alerts must equal the ground truth.
5. **Real captures**: every file in `captures/raw/` (both timestamp formats) must parse with zero unparseable lines and
   zero extraction gaps, and raise exactly the alerts in `captures/expected_alerts.json`. I reviewed each expected
   alert against its log line by hand before freezing it. The same section checks the CLI's `--year` contract: ISO-8601
   logs need none, and an RFC 3164 log without one exits 2 instead of silently misdating. If you regenerate the
   captures, review every new alert and update `expected_alerts.json`; the test is meant to fail until you do.
6. **Splunk conversion** (needs sigma-cli): `sigma check` reports no errors and `sigma convert` reproduces the committed
   SPL. If sigma-cli is not installed this section prints `SKIP` and the final line says what was skipped.
7. **Splunk edge cases, matcher side**: the two logs in `splunk/edge_cases/` must raise the alerts listed under `lab` in
   `expected.json`. The Splunk side of the same file is checked by `make splunk`, which is not part of this suite
   because it needs Docker and a 2 GB image.

**Extraction gaps.** "0 unparseable lines" only proves the syslog envelope parsed. A line like a `sudo ... COMMAND=` can
parse as syslog yet yield no rule fields if a regex misses it, and the rule then silently never fires. The parser
therefore flags *extraction gaps*: lines from monitored programs (`sshd`, `sudo`, `useradd`, `usermod`, `gpasswd`) that
look like the event a rule needs but produced no fields. The CLI reports the count, and every test sample, the
simulation and every real capture must have zero. The detector's triggers encode the same wording assumptions as the
parser, so it can only catch drift in lines that still look like the expected events; it is how the PAM failure line
is now flagged, not a guarantee against unanticipated wordings.

**Mutation checks.** I mutated the rules and parser in scratch copies to confirm the suite can fail: threshold 5 to 50,
nologin filter removed, `user: root` removed, sudo regex reverted, shadow-group filter removed, `host` dropped from the
correlation group-by, `keyboard-interactive/pam` removed, `docker` added to the admin groups, gpasswd parsing removed, the
sudo parser reverted to a fixed field order, the base rule merged back into the correlation file, a changed field
mapping in the pipeline, `sudo_outcome` filter removed, `message repeated` expansion disabled, PAM failure extraction
removed, the sudo scan cap and the repeat clamp removed, and the whole parser reverted to the first version (19 checks fail,
including all 8 default-format capture checks, because it parses 0 events there). Each was caught by at least one check. This was a one-off exercise, not an automated test.

## Validation against real logs

The first version of this project used only log lines I wrote from knowledge of OpenSSH, sudo and shadow-utils. To
check them, `bash captures/run_capture.sh` builds two throwaway Ubuntu 24.04 containers (a victim with OpenSSH 9.6p1,
sudo 1.9.15p5, rsyslog 8.2312 and shadow-utils; an attacker with hydra 9.5) on an `--internal` Docker network with no
published ports, runs four scenarios (SSH brute force, logins, sudo, account changes) and copies `/var/log/auth.log`
out unedited. It runs twice, once with Ubuntu's default rsyslog timestamp format and once with the traditional one:
8 files, 584 lines in `captures/raw/`. Versions, digests and exact configuration are in `captures/PROVENANCE.md`; the
full analysis is in `captures/FINDINGS.md`. The lab passwords exist only inside those containers. I re-ran the harness once
from a clean copy of `captures/` (new key, new containers): the logs differ in timestamps, ports and PIDs, but gave the
same event counts and the same alerts as the committed ones.

What the real logs showed about my first version:

| # | What real software does | Effect on the first version | Fix |
|---|---|---|---|
| 1 | Ubuntu 24.04's default `auth.log` uses ISO-8601 timestamps (`2026-10-30T02:26:21.389998+00:00 ...`) | **All 292 lines of the default capture were unparseable; zero alerts** | Parser accepts both RFC 3164 and ISO-8601 |
| 2 | rsyslog collapses repeated lines into `message repeated 5 times: [ Failed password ... ]` | **8 of the 25 failed attempts in the hydra capture were invisible**; brute-force thresholds counted lines, not attempts | Summary lines are expanded into N events |
| 3 | A failed keyboard-interactive login logs `error: PAM: Authentication failure for alice from ...`, never `Failed keyboard-interactive/pam` | The sample line and the building block's keyboard-interactive claim were **invented**; that brute-force style was invisible | Parse the PAM line; samples use the real wording |
| 4 | sudo prints `COMMAND=` even when it refuses (`2 incorrect password attempts`, `user NOT in sudoers`) | **2 false positives** on shells that never ran | `sudo_outcome` field; rule requires `executed` |

Smaller differences, handled or documented: `TSID=` is only logged with `Defaults log_input` (stock Ubuntu logs
`TTY=` only); `useradd -m` logs a `new group:` line before `new user:`; `from=none` without a terminal; the extraction-gap
detector initially missed items 2 and 3 because its triggers assumed the same wordings.

Confirmed correct against real output: the `usermod`/`useradd -G` group and shadow-group wording (one alert per action),
`gpasswd -a`/`-d` wording, the shell regex on real paths (`/usr/bin/bash`, `/bin/sh -c id`, `/usr/bin/env bash`,
`/usr/bin/su -`), the nologin filter, `Accepted keyboard-interactive/pam`, and `sudo -u bob bash` staying silent as documented.

After the fixes, all 8 captures parse completely (111 / 30 / 132 / 25 events per scenario, 0 gaps) and raise 16 alerts per
format that I reviewed one by one: 1 brute force (on the 5th failure), 2 root password logins, 7 genuine sudo root shells,
3 account creations and 3 privileged-group additions, with no false positives.

**What this validation does not cover:** one OS image, one sshd build, one PAM stack (no MFA, `pam_faillock` or
fail2ban); no journald (the containers have no systemd); one hydra version and one source IP (connection reuse, which
causes the repeated-message effect, depends on the tool); root public-key login was not captured.

## Attack simulation

`simulation/generate_logs.py` writes a synthetic 24-hour `auth.log` for host `web01` (2026-10-28, 88 lines, seeded
and deterministic): routine cron, key logins, `sudo apt update`, a user who fumbles a password twice, internet
background noise below threshold, a `nologin` service account, and one scripted intrusion from `203.0.113.50`
(a documentation-range address):

| Time | Attacker action | Expected rule |
|---|---|---|
| 02:13:02 - 02:13:46 | 14 SSH password guesses (invalid users, then `root`) | SSH Password Brute Force |
| 02:13:51 | `Accepted password for root` | Successful SSH Root Login With Password |
| 02:15:01 | `useradd sysupd` (shell `/bin/bash`) | Local Interactive User Account Created |
| 02:15:26 | `usermod` adds `sysupd` to `sudo` | User Added To A Privileged Local Group |
| 02:17:41 | `sysupd` runs `sudo /bin/bash` | Sudo Used To Spawn A Root Shell |
| 16:45:00 | **Benign:** `alice` runs `sudo -i` for maintenance | (fires the sudo rule: a known false positive) |

Saved output is in `simulation/output/`; alerts are in `alerts.txt` (readable) and `alerts.json`.

**Result:** 6 alerts. 5 of 5 attack steps detected; 1 false positive (`alice`'s maintenance shell, which rule 3's
false-positive notes predict); 0 unparseable lines; 0 extraction gaps. The brute-force alert fired at 02:13:14, 12 seconds
after the first guess, on the 5th failure. Precision 5/6, recall 5/5 on this one scenario.

```
[MEDIUM  ] 2026-10-28 02:13:14  SSH Password Brute Force From One Source      ATT&CK: T1110.001
[HIGH    ] 2026-10-28 02:13:51  Successful SSH Root Login With Password       ATT&CK: T1078.003
[MEDIUM  ] 2026-10-28 02:15:01  Local Interactive User Account Created        ATT&CK: T1136.001
[HIGH    ] 2026-10-28 02:15:26  User Added To A Privileged Local Group        ATT&CK: T1098.007
[MEDIUM  ] 2026-10-28 02:17:41  Sudo Used To Spawn A Root Shell               ATT&CK: T1548.003
[MEDIUM  ] 2026-10-28 16:45:00  Sudo Used To Spawn A Root Shell               ATT&CK: T1548.003  (false positive)
```

To regenerate: `make simulate && make test`.

## Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request to `main`, with read-only permissions and the two
GitHub-owned actions pinned to commit SHAs. Job `test` runs `python tests/run_tests.py` on Python 3.10 and 3.12 (the
conversion section skips there). Job `sigma` installs the pinned `requirements-dev.txt`, fails if `sigma` is missing
rather than skipping, runs the whole suite including the conversion checks, then regenerates `conversion/` and fails on
any diff. The suite includes a check that `sigma check` rejects an unknown ATT&CK technique ID and tactic: by default it
reports those as *issues* and still exits 0, so the test runs it with `-i`.

Status: the first run on GitHub (2026-12-12) passed all three jobs.

## Splunk conversion

`pipelines/lab_linux_auth_splunk.yml` is a pySigma processing pipeline. It renames lab fields that have a CIM-style
analog (`program` to `app`, `src_ip` to `src`, `auth_outcome` to `action`) and scopes the Linux auth rules to
`sourcetype="linux_secure"`. `make convert` runs `sigma check rules`, then `sigma convert -t splunk` over the rules
directory, and writes one query per alerting rule to `conversion/splunk/`. With sigma-cli 4.0.0, pySigma 2.0.1 and
pysigma-backend-splunk 3.0.0 all five rules, including the correlation rule, convert. The brute-force rule becomes:

```
sourcetype="linux_secure" app="sshd" action="failure" (auth_method IN ("password", "keyboard-interactive/pam"))

| bin _time span=2m
| stats count as event_count by _time host src

| search event_count >= 5
```

Things to know before trusting these queries:

- **They need field extractions.** Only the three renamed fields have CIM-style analogs. `auth_method`, `sudo_command`,
  `sudo_outcome`, `group_name`, `new_user_shell` and the rest keep the lab's names, so Splunk only has them if something
  extracts them. I wrote that in `splunk/TA-detlab-linux-auth` (next section). I did not check the names against
  Splunk's official Linux add-on.
- **The correlation window is not the same.** The backend's own description of its `stats` method is "static time
  window". `bin _time span=2m` makes fixed 2-minute buckets, while this repo's matcher uses a sliding window, and the
  query counts lines, not failures. Both cause missed bursts on real Splunk (next section).
- **Convert the directory, not single files.** The correlation rule references its building block by name, and
  `sigma convert` could not resolve it when I passed the two files separately.

## Running the queries in Splunk

`make splunk` (`splunk/run_splunk_check.sh`) starts `splunk/splunk:10.0.13` in Docker with no network and a random
admin password that only exists inside the container. It installs `splunk/TA-detlab-linux-auth`, loads the 8 real
captures and the 2 edge-case logs as `sourcetype=linux_secure`, runs every query in `conversion/splunk/` and
`splunk/tuned/` against each file, then deletes the container. `splunk/compare.py` checks three things. The full output
of the last run is in [`splunk/last_run.txt`](splunk/last_run.txt).

1. **Fields.** For every one of the 591 lines, the fields Splunk extracted must equal what `detlab/parser.py` extracts.
   They do. Getting there found one bug in my extractions: Splunk trims trailing spaces from extracted values, so
   `USER=root ; ` became `USER=root ;` and my first regex returned `root ;`. The sudo rule then matched nothing.
2. **Real captures.** Each converted query must return as many rows as the matcher raises alerts. All 12 counts match
   (for example 7 root shells and 3 new users in each timestamp format), and the tuned query below matches too.
3. **Edge cases.** Two short logs I wrote to test the two problems predicted above:

| Log | What is in it | Matcher | Converted query | Tuned query |
|---|---|---|---|---|
| `bucket_boundary.log` | 5 failures from 10:01:50 to 10:02:10 | 1 alert | **0** (2 + 3 split across buckets) | 1 |
| `repeated_summary.log` | 1 failure, then `message repeated 5 times: [ Failed password ...]` | 1 alert (6 failures) | **0** (counts 2 lines) | 1 |

The second one is not made up: the same two-line pattern is in `captures/raw/default/ssh_bruteforce.log` at 02:27:10 and
02:27:26. Ubuntu's rsyslog collapses repeated identical lines by default, and sshd repeats the same line for each retry
on one connection. So an attacker who stays on one connection and uses all of `MaxAuthTries` shows up as two lines.

`splunk/tuned/lnx_auth_ssh_brute_force.spl` is my fix. It counts `repeat_count` instead of lines, uses `streamstats
time_window=2m` as a sliding window, and alerts only when a source first crosses the threshold, the same re-arm logic as
the matcher. On the real brute-force capture it raises one alert (the converted query also raises one there, because that
attack had enough other failures in the same bucket):

```
sourcetype="linux_secure" app="sshd" action="failure" (auth_method IN ("password", "keyboard-interactive/pam"))
| eval failures=coalesce(repeat_count, 1)
| sort 0 _time
| streamstats time_window=2m sum(failures) as event_count by host src
| eval over=if(event_count>=5, 1, 0)
| streamstats current=f window=1 last(over) as prev_over by host src
| where over=1 AND (isnull(prev_over) OR prev_over=0)
| table _time host src event_count
```

Two Splunk details cost me time and are handled in the script: the image rebuilds `/opt/splunk/etc` from
`/opt/splunk-etc` on first start (an app copied into `etc/apps` disappears), and right after a oneshot upload, `tstats`
counted the ISO-8601 files a little before event searches returned them, so the script waits on an event search instead.

## The matcher

`detlab/sigma.py` is a purpose-built subset of Sigma, not a full implementation, and it is kept alongside pySigma on
purpose: pySigma only converts rules to queries, so it cannot run them over a local log file. The matcher supports
selections (map, list of maps, keyword list), the modifiers `contains`, `startswith`, `endswith`, `re`, `all`,
`*`/`?` wildcards, `and`/`or`/`not`/parentheses/`1 of`/`all of`, and `event_count` correlation with `gte`/`gt`. Anything
else raises an error rather than silently matching nothing. Correlation details: `generate` defaults to false, so base
rules feeding a correlation do not alert on their own; the alert fires when the count first reaches the threshold in
a sliding window (inclusive of the boundary), and it re-arms only when a later matching event finds the count back
below the threshold. Two bursts that overlap inside one window therefore give one alert. The evidence lists the events
in the window at the moment of the alert.

## Limitations

- The attack simulation is synthetic and I wrote both it and the rules, so it cannot reveal blind spots I did not think
  of. The real captures cover one OS image and scripted attacker behaviour in a lab (see the validation section); I have
  not run these rules on a production host or a long-running log.
- Counting rules treat each parsed line as one failure, so a keyboard-interactive login counts up to three times, and
  `message repeated` summaries are timestamped at the summary line, not at the original attempts.
- The Splunk run is one throwaway Splunk 10.0.13 instance, my own field extractions, and the same lab captures the
  matcher was tuned on. It shows the queries and extractions agree with the matcher, not that they hold up on a busy
  production index. The tuned query is checked against 10 files only. No other backend was tried.
- RFC 3164 lines have no year or timezone: the year comes from the command line and the time is used as written. ISO-8601
  timestamps (`Z`, `+00:00` or `+0000`) are normalized to UTC, and one with no offset is read as UTC. journald (binary)
  logs are not read.
- Log lines are untrusted input, so the parser bounds them: a `message repeated N times` summary expands to at most 10,000
  events, all summaries in one parse together add at most 100,000 extra events, and lines over 64 KB are skipped (and
  counted as unparseable). These limits came out of an AI-assisted review pass; they are tested, but I have not fuzzed
  the parser beyond that.
- No log-tampering, SSH-key persistence, or cron persistence detections yet.

## License

License: MIT (see [LICENSE](LICENSE)).
