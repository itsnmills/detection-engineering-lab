# detection-engineering-lab

Five Sigma detection rules for Linux `auth.log`, each mapped to a MITRE ATT&CK technique and tested with malicious, benign and known-miss samples.
A scripted attack simulation checked against a ground-truth file shows the rules firing end to end, and a pySigma pipeline converts them to Splunk SPL.
I built it to practise the full detection-engineering loop; everything but the optional conversion runs locally with Python 3 and PyYAML, with no network, no real attack traffic and no root.

> **Scope, stated plainly.** The logs are synthetic: a script writes lines in the Debian/Ubuntu
> `auth.log` format. I wrote both the rules and the attack, so "5 of 5 attack steps detected"
> proves the pipeline works end to end, not that the rules would catch a real intruder on a
> real host. The converted Splunk queries have **not been run on a Splunk instance**. See
> [Limitations](#limitations).

## At a glance

- **5 alerting Sigma rules** (plus 1 building-block rule that only feeds the brute-force correlation), one rule per file in `rules/`
- **5 ATT&CK techniques:** T1110.001, T1078.003, T1548.003, T1136.001, T1098.007
- **24 unit tests** for the parser and the Sigma matcher
- **14 test sample files:** 5 `malicious.log`, 5 `benign.log` and 4 `known_misses.log` (documented blind spots)
- **Simulation:** 6 alerts on an 88-line synthetic `web01` log. 5 of 5 attack steps detected, 1 false positive (an admin's `sudo -i`, predicted in the rule's false-positive notes), 0 unparseable lines, 0 extraction gaps
- **Splunk conversion:** all 5 rules convert with pySigma, but the queries have not been run on Splunk

## Test output

Output of `SIGMA=.venv/bin/sigma PYTHONDONTWRITEBYTECODE=1 python3 tests/run_tests.py`, with sigma-cli installed from `requirements-dev.txt`. Without sigma-cli, section 5 prints `SKIP` and the final line says so.

```
== 1. Engine unit tests
  PASS  24 engine tests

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
  PASS  lnx_auth_ssh_brute_force: malicious sample raises 2 alert(s) from this rule, no parse/extraction gaps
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

== 5. Splunk conversion (optional)
  PASS  sigma check reports 0 errors, 0 condition errors, 0 issues
  PASS  sigma convert succeeds for every rule (including the correlation rule)
  PASS  one query per alerting rule, none for building blocks (5 generated)
  PASS  conversion/splunk/lnx_auth_local_user_created.spl equals a fresh conversion
  PASS  conversion/splunk/lnx_auth_ssh_brute_force.spl equals a fresh conversion
  PASS  conversion/splunk/lnx_auth_ssh_root_password_login.spl equals a fresh conversion
  PASS  conversion/splunk/lnx_auth_sudo_root_shell.spl equals a fresh conversion
  PASS  conversion/splunk/lnx_auth_user_added_to_admin_group.spl equals a fresh conversion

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
| `tests/samples/<rule>/` | `malicious.log`, `benign.log` and (where the README lists blind spots) `known_misses.log` |
| `simulation/generate_logs.py` | Deterministic generator for the attack log and its ground truth |
| `simulation/output/` | Saved simulation: `auth.log`, `ground_truth.json`, `alerts.json`, `alerts.txt` |
| `pipelines/` | pySigma processing pipeline mapping the lab's field names to a Splunk schema |
| `conversion/splunk/` | The SPL that `sigma convert` generates from the rules |

## Setup

```bash
python3 -m pip install -r requirements.txt     # only PyYAML; Python 3.10+ (developed on 3.12)
make test                                      # or: python3 tests/run_tests.py
make simulate                                  # regenerate the simulation outputs
make detect LOG=/path/to/auth.log              # run the rules on your own syslog-format log (year set in Makefile)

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
`sudo_target_group`, `sudo_command`, `new_user_shell`, `group_kind`, `group_name`. For a real SIEM, see the
[pipeline](#splunk-conversion).

### 1. SSH password brute force (T1110.001)
A Sigma correlation. The building block `lnx_auth_ssh_failed_password.yml` matches `sshd` failures with method
`password` or `keyboard-interactive/pam`; the correlation fires on **5 or more from one `src_ip` against one `host`
within 2 minutes**, one alert per burst. The building block is silent on its own (`generate` is false), and lives in
its own file because the correlation spec lets only the outermost correlation rule carry metadata.

**Known false positives**
- Vulnerability scanners or authorized pentests: allow-list their IPs.
- Many users behind one NAT/bastion IP, e.g. after a password expiry or rotation.
- Automation retrying a stale password (CI, backup, monitoring).
- PAM MFA prompts also log as `keyboard-interactive/pam`, so failed second factors count.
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
with the optional `HOST`, `GROUP`, `TSID` and `ENV` fields are handled.

**Known false positives (this one is noisy):** admins running `sudo -i` / `sudo su -` for routine work (the
simulation includes one, below); `sudo sh -c '...'` in scripts and installers.
**Blind spots (asserted in `known_misses.log`):** `sudo -u <service-account> /bin/bash`, interpreters that spawn a
shell (`python -c 'import pty...'`), editor shell escapes. Use it as a triage signal alongside a suspicious login,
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
Both wordings were taken from the shadow-utils source (`usermod.c`, `gpasswd.c`), not from captured logs. `useradd` is in
the rule's program list and is parsed with the `usermod` wording, but I did not verify what `useradd -G` actually logs.

**Known false positives:** admin onboarding; cloud-init/Ansible/installers adding the default user to `sudo` at build
time.
**Blind spots (asserted):** root-equivalent groups such as `docker`/`lxd` are not listed; RHEL-style log formats.

## Tests

```
$ python3 tests/run_tests.py          # last run: ALL CHECKS PASSED (conversion section needs sigma-cli, see Setup)
```

`run_tests.py` runs five groups of checks and exits non-zero on any failure:

1. **Engine and parser unit tests** (24): modifiers, case sensitivity, `null`, `and/or/not`, `1 of x*`, unsupported syntax
   failing loudly, sudo/gpasswd/usermod wording variants, correlation threshold, window boundary, per-group counting,
   re-alerting, per-host grouping, and that a 5-failure burst straddling a minute boundary still alerts (sliding window).
2. **Rule lint**: one rule per file; every rule has id (UUID), status, description, author, date, level, tags, a real
   ATT&CK technique *and* tactic tag, and non-placeholder `falsepositives`; 3 to 5 alerting rules; correlation
   references resolve. (The lint checks that a technique tag has the right shape; it does not look the ID up in ATT&CK.)
3. **Per-rule samples**: `malicious.log` must raise *exactly* the number of alerts declared in its
   `# expect-alerts: N` header. `benign.log` must raise **no alert from any rule**. Optional `known_misses.log` holds the
   blind spots listed above and must also raise no alert: if you improve a rule, the test fails until you move the line
   to `malicious.log` and update this README. Every sample must parse with **zero extraction gaps** (below).
4. **Simulation**: regenerated output must equal the committed files, and alerts must equal the ground truth.
5. **Splunk conversion** (needs sigma-cli): `sigma check` reports no errors and `sigma convert` reproduces the committed
   SPL. If sigma-cli is not installed this section prints `SKIP` and the final line says what was skipped.

**Extraction gaps.** "0 unparseable lines" only proves the syslog envelope parsed. A line like a `sudo ... COMMAND=` can
parse as syslog yet yield no rule fields if a regex misses it, and the rule then silently never fires. The parser
therefore flags *extraction gaps*: lines from monitored programs (`sshd`, `sudo`, `useradd`, `usermod`, `gpasswd`) that
look like the event a rule needs but produced no fields. The CLI reports the count, and every test sample and the
simulation must have zero.

**Mutation checks.** I mutated the rules and parser in scratch copies to confirm the suite can fail: threshold 5 to 50,
nologin filter removed, `user: root` removed, sudo regex reverted, shadow-group filter removed, `host` dropped from the
correlation group-by, `keyboard-interactive/pam` removed, `docker` added to the admin groups, gpasswd parsing removed, the
sudo parser reverted to a fixed field order, the base rule merged back into the correlation file, and a changed field
mapping in the pipeline. Each was caught by at least one check. This was a one-off exercise, not an automated test.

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

- **Not run on Splunk.** I had no Splunk instance. The queries are the converter's output, read by me for shape; their
  syntax and behavior on real data are unverified.
- **Assumed schema.** Only the three renamed fields have CIM-style analogs. `auth_method`, `sudo_command`, `group_name`,
  `new_user_shell` and the rest keep the lab's names and would need search-time field extractions equivalent to the
  regexes in `detlab/parser.py`. I did not write those extractions, and I did not check the names against Splunk's
  Linux add-on.
- **The correlation window is not the same.** The backend's own description of its `stats` method is "static time
  window". `bin _time span=2m` makes fixed 2-minute buckets, while this repo's matcher uses a sliding window. Five failures
  at 10:01:50, 10:01:55, 10:02:00, 10:02:05 and 10:02:10 alert here (there is a unit test for it) but split 2 + 3 across
  Splunk's buckets and would be missed (I computed that split in Python; I did not run it on Splunk). Splunk also returns one
  row per bucket, not one alert per burst.
- **Convert the directory, not single files.** The correlation rule references its building block by name, and
  `sigma convert` could not resolve it when I passed the two files separately.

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

- Synthetic data only; no real host, no real sshd, no real attacker tooling. Log wordings were checked by **reading
  upstream source** (OpenSSH-style `sshd` lines from memory; shadow-utils `usermod.c`/`gpasswd.c` and sudo's
  `eventlog.c` from their repositories) but **not compared against captured logs** from a live system. The `gpasswd`
  wording was wrong in the first version of this project and was only caught by that source check.
- The same author wrote the attack and the rules, so the simulation cannot reveal blind spots the author did not think of.
- The Splunk conversion is unexecuted and uses an assumed schema (above). No other backend was tried.
- Syslog lines have no year or timezone; the year is supplied on the command line. Journald/ISO-8601 timestamps are not parsed.
- No log-tampering, SSH-key persistence, or cron persistence detections yet.

## License

License: MIT (see [LICENSE](LICENSE)).
