"""Unit tests for the matcher itself, so a passing rule test means something."""
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detlab.parser import MAX_EXPANDED_EVENTS, MAX_LINE_CHARS, MAX_REPEAT, parse_line, parse_lines  # noqa: E402
from detlab.sigma import RuleError, evaluate, load_rules, load_rule_file  # noqa: E402


def ev(msg, program="sshd", ts="Oct 28 10:00:00"):
    return parse_line(f"{ts} h1 {program}[1]: {msg}", 2026)


def rule_from(yaml_text):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "r.yml"
        p.write_text(yaml_text)
        return load_rule_file(p)[0]


BASE = """
title: t
id: 00000000-0000-4000-8000-000000000000
logsource: {product: linux, service: auth}
detection:
%s
"""


def matcher(detection_block):
    return rule_from(BASE % detection_block)


class ParserTests(unittest.TestCase):
    def test_ssh_failed_invalid_user(self):
        e = ev("Failed password for invalid user admin from 1.2.3.4 port 22 ssh2")
        self.assertEqual((e.get("user"), e.get("src_ip"), e.get("auth_outcome"), e.get("invalid_user")),
                         ("admin", "1.2.3.4", "failure", "true"))

    def test_sudo_fields(self):
        e = parse_line("Oct  8 10:00:00 h sudo:    bob : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls -l; x", 2026)
        self.assertEqual((e.get("user"), e.get("sudo_target_user"), e.get("sudo_command")),
                         ("bob", "root", "/bin/ls -l; x"))

    def test_sudo_optional_fields(self):
        e = parse_line("Oct  8 10:00:00 h sudo:   bob : HOST=db01 ; TTY=pts/0 ; PWD=/tmp ; USER=root ; "
                       "GROUP=wheel ; TSID=00000A ; ENV=A=b C=d ; COMMAND=/bin/bash -l", 2026)
        self.assertEqual((e.get("user"), e.get("sudo_target_user"), e.get("sudo_target_group"), e.get("sudo_command")),
                         ("bob", "root", "wheel", "/bin/bash -l"))
        self.assertFalse(e.extraction_gap)

    def test_sudo_failure_reason_and_exit_tail(self):
        e = parse_line("Oct  8 10:00:00 h sudo:   bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; "
                       "USER=root ; COMMAND=/bin/ls ; EXIT=1", 2026)
        self.assertEqual(e.get("sudo_command"), "/bin/ls")

    def test_gpasswd_and_usermod_group_wording(self):
        g = parse_line("Oct  8 10:00:00 h gpasswd[1]: user bob added by root to group sudo", 2026)
        self.assertEqual((g.get("group_member"), g.get("group_name"), g.get("group_kind")), ("bob", "sudo", "group"))
        rm = parse_line("Oct  8 10:00:00 h gpasswd[1]: user bob removed by root from group sudo", 2026)
        self.assertIsNone(rm.get("group_name"))
        u = parse_line("Oct  8 10:00:00 h usermod[1]: add 'bob' to shadow group 'sudo'", 2026)
        self.assertEqual(u.get("group_kind"), "shadow group")

    def test_extraction_gap_detects_silent_regex_failures(self):
        gap = parse_line("Oct  8 10:00:00 h sudo: bob; TTY=x ; COMMAND=/bin/ls", 2026)   # no "<user> : " prefix
        self.assertTrue(gap.extraction_gap)
        gap = parse_line("Oct  8 10:00:00 h gpasswd[1]: user bob added by root to group", 2026)
        self.assertTrue(gap.extraction_gap)
        ok = parse_line("Oct  8 10:00:00 h sudo: pam_unix(sudo:session): session opened for user root", 2026)
        self.assertFalse(ok.extraction_gap)                                              # not an event any rule needs
        ok = parse_line("Oct  8 10:00:00 h usermod[1]: change user 'bob' shell from '/bin/sh' to '/bin/bash'", 2026)
        self.assertFalse(ok.extraction_gap)

    def test_iso8601_envelope_needs_no_year_and_normalizes_to_utc(self):
        e = parse_line("2026-10-30T02:26:21.389998+00:00 detlab-victim sshd[26]: Failed password for root "
                       "from 172.21.0.3 port 40142 ssh2")
        self.assertEqual((e.time.isoformat(), e.get("host"), e.get("src_ip")),
                         ("2026-10-30T02:26:21.389998", "detlab-victim", "172.21.0.3"))
        east = parse_line("2026-10-30T04:26:21+02:00 h sshd[1]: Accepted password for root from 1.1.1.1 port 1 ssh2")
        zulu = parse_line("2026-10-30T02:26:21Z h sshd[1]: Accepted password for root from 1.1.1.1 port 1 ssh2")
        self.assertEqual(east.time, zulu.time)

    def test_rfc3164_without_year_is_an_error_not_a_silent_skip(self):
        with self.assertRaises(ValueError):
            parse_line("Oct  8 10:00:00 h sshd[1]: Failed password for x from 1.1.1.1 port 1 ssh2")

    def test_repeated_message_summary_is_expanded(self):
        lines = ["Oct 30 02:31:11 h sshd[61]: Failed password for root from 172.21.0.3 port 42296 ssh2",
                 "Oct 30 02:31:26 h sshd[61]: message repeated 5 times: [ Failed password for root from "
                 "172.21.0.3 port 42296 ssh2]"]
        events, skipped = parse_lines(lines, 2026)
        self.assertEqual((len(events), skipped), (6, 0))
        self.assertTrue(all(e.get("auth_outcome") == "failure" and e.get("src_ip") == "172.21.0.3" for e in events))
        self.assertFalse(any(e.extraction_gap for e in events))

    def test_pam_keyboard_interactive_failure(self):
        e = parse_line("Oct 30 02:32:17 h sshd[134]: error: PAM: Authentication failure for alice from 172.21.0.3", 2026)
        self.assertEqual((e.get("auth_outcome"), e.get("auth_method"), e.get("user"), e.get("src_ip")),
                         ("failure", "keyboard-interactive/pam", "alice", "172.21.0.3"))
        e = parse_line("Oct 30 02:32:17 h sshd[134]: error: PAM: Authentication failure for illegal user x from 1.2.3.4", 2026)
        self.assertEqual(e.get("user"), "x")
        odd = parse_line("Oct 30 02:32:17 h sshd[134]: error: PAM: Authentication failure", 2026)
        self.assertTrue(odd.extraction_gap)

    def test_sudo_outcome_separates_refused_from_executed(self):
        ran = parse_line("Oct  8 10:00:00 h sudo:   a : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash", 2026)
        bad_pw = parse_line("Oct  8 10:00:00 h sudo:   a : 2 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; "
                            "USER=root ; COMMAND=/usr/bin/bash", 2026)
        not_allowed = parse_line("Oct  8 10:00:00 h sudo:   b : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; "
                                 "USER=root ; COMMAND=/usr/bin/bash", 2026)
        self.assertEqual([e.get("sudo_outcome") for e in (ran, bad_pw, not_allowed)], ["executed", "denied", "denied"])

    def test_iso8601_offset_and_fraction_forms(self):
        base = " h sshd[1]: Failed password for root from 1.1.1.1 port 1 ssh2"
        want = parse_line("2026-10-30T02:26:21Z" + base).time
        for ts in ("2026-10-30T02:26:21+0000", "2026-10-30T02:26:21", "2026-10-30T03:26:21+01:00",
                   "2026-10-30T02:26:21.000Z", "2026-10-30T02:26:21.000000000Z"):
            self.assertEqual(parse_line(ts + base).time, want, ts)
        self.assertEqual(parse_line("2026-10-30T02:26:21.123456789Z" + base).time.microsecond, 123456)

    def test_repeat_count_is_clamped_and_one_hostile_line_cannot_abort_or_exhaust(self):
        inner = "[ Failed password for root from 1.2.3.4 port 22 ssh2]"
        def n_events(n):
            events, skipped = parse_lines([f"Oct 30 02:26:21 h sshd[1]: message repeated {n} times: {inner}"], 2026)
            self.assertEqual(skipped, 0)
            return len(events)
        self.assertEqual(n_events(0), 1)
        self.assertEqual(n_events(5), 5)
        self.assertEqual(n_events(999999999), MAX_REPEAT)
        # 11+ digits does not match the summary pattern at all; it must not raise or expand
        self.assertEqual(n_events("9" * 11), 1)
        good = "Oct 30 02:26:21 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"
        huge = f"Oct 30 02:26:21 h sshd[1]: message repeated {'1' * 5000} times: {inner}"
        events, _ = parse_lines([good, huge, good], 2026)
        self.assertEqual(len(events), 3)    # the 5000-digit count used to raise and drop the whole input

    def test_many_summaries_cannot_multiply_memory_across_a_file(self):
        # 100 small lines used to expand to 1,000,000 events (~560 MB). The per-file budget stops that, and
        # the summaries that do not fit are counted as skipped (loud), not truncated silently.
        line = ("Oct 30 02:26:21 h sshd[1]: message repeated 10000 times: "
                "[ Failed password for root from 1.2.3.4 port 22 ssh2]")
        events, skipped = parse_lines([line] * 100, 2026)
        self.assertLessEqual(len(events), MAX_EXPANDED_EVENTS + 100)
        self.assertGreater(skipped, 0)
        self.assertEqual(len(events) // MAX_REPEAT + skipped, 100)

    def test_repeat_count_field_reports_the_expanded_count(self):
        events, _ = parse_lines(["Oct 30 02:26:21 h sshd[1]: message repeated 999999999 times: [ x]"], 2026)
        self.assertEqual((len(events), events[0].get("repeat_count")), (MAX_REPEAT, str(MAX_REPEAT)))

    def test_leap_second_lines_are_kept(self):
        a = parse_line("2026-12-31T23:59:60Z h sshd[1]: x")
        b = parse_line("Dec 31 23:59:60 h sshd[1]: x", 2026)
        self.assertEqual((a.time.second, b.time.second), (59, 59))

    def test_a_long_working_directory_cannot_hide_the_sudo_target_user(self):
        line = ("Oct 30 02:26:21 h sudo: alice : HOST=h ; TTY=pts/0 ; PWD=/" + "a" * 4060 +
                " ; USER=root ; COMMAND=/bin/bash")
        e = parse_line(line, 2026)
        self.assertEqual((e.get("sudo_target_user"), e.get("sudo_outcome")), ("root", "executed"))

    def test_oversize_lines_are_skipped_not_parsed(self):
        long_line = "Oct 30 02:26:21 h sudo: alice : " + "A=" * (MAX_LINE_CHARS // 2) + "COMMAND=/bin/bash"
        events, skipped = parse_lines([long_line], 2026)
        self.assertEqual((len(events), skipped), (0, 1))

    def test_sudo_key_value_scan_is_not_quadratic(self):
        # ~60 KB, under the line cap: the KEY=value scan used to take ~10 s here
        line = "Oct 30 02:26:21 h sudo: alice : " + "A=" * 30000 + "COMMAND=/bin/bash"
        start = time.monotonic()
        events, _ = parse_lines([line], 2026)
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertEqual(events[0].get("sudo_command"), "/bin/bash")

    def test_garbage_and_comments(self):
        events, skipped = parse_lines(["# note", "", "not a syslog line", "Oct 28 10:00:00 h cron[1]: ok"], 2026)
        self.assertEqual((len(events), skipped), (1, 1))


class MatcherTests(unittest.TestCase):
    def test_exact_is_case_insensitive_and_full(self):
        r = matcher("  s: {user: root}\n  condition: s")
        self.assertTrue(r.matches(ev("Accepted password for ROOT from 1.1.1.1 port 1 ssh2")))
        self.assertFalse(r.matches(ev("Accepted password for rootkit from 1.1.1.1 port 1 ssh2")))

    def test_contains_startswith_endswith(self):
        r = matcher("  a: {message|contains: 'word for'}\n  b: {message|startswith: 'Accepted'}\n"
                    "  c: {message|endswith: 'ssh2'}\n  condition: a and b and c")
        self.assertTrue(r.matches(ev("Accepted password for x from 1.1.1.1 port 1 ssh2")))
        self.assertFalse(r.matches(ev("Failed password for x from 1.1.1.1 port 1 ssh2")))

    def test_list_is_or_and_all_modifier_is_and(self):
        any_r = matcher("  s: {message|contains: [zzz, 'Failed']}\n  condition: s")
        all_r = matcher("  s: {message|contains|all: [zzz, 'Failed']}\n  condition: s")
        e = ev("Failed password for x from 1.1.1.1 port 1 ssh2")
        self.assertTrue(any_r.matches(e))
        self.assertFalse(all_r.matches(e))

    def test_regex_is_case_sensitive(self):
        r = matcher("  s: {message|re: '^accepted'}\n  condition: s")
        self.assertFalse(r.matches(ev("Accepted password for x from 1.1.1.1 port 1 ssh2")))

    def test_missing_field_does_not_match_and_null_does(self):
        has = matcher("  s: {src_ip: '1.1.1.1'}\n  condition: s")
        none = matcher("  s: {src_ip: null}\n  condition: s")
        e = ev("something else entirely")
        self.assertFalse(has.matches(e))
        self.assertTrue(none.matches(e))

    def test_condition_logic(self):
        r = matcher("  a: {user: x}\n  b: {src_ip: '1.1.1.1'}\n  c: {user: y}\n"
                    "  condition: (a or c) and not b")
        self.assertTrue(r.matches(ev("Failed password for x from 2.2.2.2 port 1 ssh2")))
        self.assertFalse(r.matches(ev("Failed password for x from 1.1.1.1 port 1 ssh2")))

    def test_of_quantifiers(self):
        r1 = matcher("  sel_a: {user: x}\n  sel_b: {user: y}\n  condition: 1 of sel_*")
        rall = matcher("  sel_a: {user: x}\n  sel_b: {program: sshd}\n  condition: all of sel_*")
        e = ev("Failed password for x from 2.2.2.2 port 1 ssh2")
        self.assertTrue(r1.matches(e))
        self.assertTrue(rall.matches(e))
        self.assertFalse(rall.matches(ev("Failed password for q from 2.2.2.2 port 1 ssh2")))

    def test_unsupported_features_fail_loudly(self):
        for block in ("  s: {user|base64: x}\n  condition: s",
                      "  s: {user: x}\n  condition: s | count() > 3",
                      "  s: {user: x}\n  condition: missing",
                      "  s: {user: x}\n  condition: 1 of nope_*"):
            with self.assertRaises(RuleError, msg=block):
                matcher(block)


CORR = """
title: base
name: base_fail
id: 00000000-0000-4000-8000-0000000000a1
logsource: {product: linux, service: auth}
detection:
  s: {auth_outcome: failure}
  condition: s
level: low
---
title: corr
id: 00000000-0000-4000-8000-0000000000a2
correlation:
  type: event_count
  rules: [base_fail]
  group-by: [src_ip]
  timespan: 1m
  condition: {gte: 3}
level: high
"""


class CorrelationTests(unittest.TestCase):
    def alerts(self, lines):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "r.yml").write_text(CORR)
            events, _ = parse_lines(lines, 2026)
            return evaluate(load_rules(d), events)

    @staticmethod
    def fail(sec, ip="1.1.1.1"):
        return f"Oct 28 10:{sec // 60:02d}:{sec % 60:02d} h sshd[1]: Failed password for u from {ip} port 1 ssh2"

    def test_threshold_and_single_alert_per_burst(self):
        a = self.alerts([self.fail(s) for s in (0, 5, 10, 15, 20)])
        self.assertEqual([x.rule_title for x in a], ["corr"])      # base rule silenced, one alert

    def test_below_threshold_and_outside_window(self):
        self.assertEqual(self.alerts([self.fail(0), self.fail(10)]), [])
        self.assertEqual(self.alerts([self.fail(s) for s in (0, 40, 80, 120)]), [])  # never 3 within 60s

    def test_window_boundary_is_inclusive(self):
        self.assertEqual(len(self.alerts([self.fail(s) for s in (0, 30, 60)])), 1)
        self.assertEqual(self.alerts([self.fail(s) for s in (0, 30, 61)]), [])

    def test_groups_are_independent(self):
        lines = [self.fail(0, "1.1.1.1"), self.fail(1, "2.2.2.2"), self.fail(2, "1.1.1.1"), self.fail(3, "2.2.2.2")]
        self.assertEqual(self.alerts(lines), [])

    def test_realert_after_burst_clears(self):
        burst1 = [self.fail(s) for s in (0, 1, 2)]
        burst2 = [self.fail(s) for s in (300, 301, 302)]
        self.assertEqual(len(self.alerts(burst1 + burst2)), 2)


class RealRuleTests(unittest.TestCase):
    """Behaviors of the shipped rules that earlier reviews found missing."""

    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules(Path(__file__).resolve().parent.parent / "rules")

    def alerts(self, *lines):
        events, _ = parse_lines(list(lines), 2026)
        return evaluate(self.rules, events)

    def test_brute_force_is_per_host(self):
        spread = [f"Oct 28 10:00:0{i} web0{i} sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2" for i in range(5)]
        same = [f"Oct 28 10:00:0{i} web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2" for i in range(5)]
        self.assertEqual(self.alerts(*spread), [])
        self.assertEqual(len(self.alerts(*same)), 1)

    def test_keyboard_interactive_counts_as_password(self):
        a = self.alerts("Oct 28 10:00:00 h sshd[1]: Accepted keyboard-interactive/pam for root from 1.2.3.4 port 1 ssh2")
        self.assertEqual(len(a), 1)

    def test_sliding_window_catches_a_burst_straddling_a_minute_boundary(self):
        # 5 failures in 20s across the 10:02:00 boundary. A tumbling 2-minute bucket (what the Splunk
        # `bin _time span=2m` conversion does) splits them 2 + 3 and misses; this engine alerts.
        secs = ["10:01:50", "10:01:55", "10:02:00", "10:02:05", "10:02:10"]
        lines = [f"Oct 28 {t} web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2" for t in secs]
        self.assertEqual(len(self.alerts(*lines)), 1)

    def test_pam_failures_and_repeat_summaries_count_toward_brute_force(self):
        pam = [f"Oct 28 10:00:0{i} h1 sshd[1]: error: PAM: Authentication failure for root from 1.2.3.4" for i in range(5)]
        self.assertEqual(len(self.alerts(*pam)), 1)
        repeated = ["Oct 28 10:00:00 h1 sshd[1]: Failed password for root from 1.2.3.4 port 9 ssh2",
                    "Oct 28 10:00:05 h1 sshd[1]: message repeated 4 times: [ Failed password for root from 1.2.3.4 port 9 ssh2]"]
        self.assertEqual(len(self.alerts(*repeated)), 1)
        self.assertEqual(self.alerts(repeated[0], repeated[1].replace("4 times", "3 times")), [])

    def test_refused_sudo_shell_attempts_do_not_alert(self):
        for reason in ("2 incorrect password attempts", "user NOT in sudoers"):
            line = f"Oct 28 10:00:00 h sudo:   a : {reason} ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/bash"
            self.assertEqual(self.alerts(line), [], reason)

    def test_sudo_shell_with_a_very_long_working_directory_still_alerts(self):
        line = ("Oct 30 02:26:21 h sudo:   alice : TTY=pts/0 ; PWD=/" + "a" * 6000 +
                " ; USER=root ; COMMAND=/bin/bash")
        self.assertEqual(len(self.alerts(line)), 1)

    def test_publickey_root_login_does_not_alert(self):
        self.assertEqual(self.alerts("Oct 28 10:00:00 h sshd[1]: Accepted publickey for root from 1.2.3.4 port 1 ssh2"), [])


if __name__ == "__main__":
    unittest.main()
