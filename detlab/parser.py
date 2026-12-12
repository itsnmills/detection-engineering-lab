"""Parse Linux auth.log lines into normalized events.

Two envelopes are accepted, both seen in real captures (see captures/FINDINGS.md):
  * RFC 3164, "Oct 30 02:26:21 host prog[pid]: msg": no year, so callers pass one.
  * RFC 3339 / ISO-8601, "2026-10-30T02:26:21.389998+00:00 host prog[pid]: msg": the default
    in Ubuntu 24.04's rsyslog. Offsets may be "Z", "+00:00" or "+0000"; a missing offset is read
    as UTC. Normalized to naive UTC.
rsyslog's "message repeated N times: [ ... ]" summary lines are expanded into N events. Log
lines are untrusted input, so every amplification is bounded: one summary expands to at most
MAX_REPEAT events, all summaries in one parse_lines call together to at most MAX_EXPANDED_EVENTS
extra events (a summary that would exceed the budget is counted as skipped, not truncated
silently), and lines over MAX_LINE_CHARS are not parsed.

Besides the envelope (time, host, program, pid, message) the parser extracts a small set of
normalized fields per program. Rules match against those names, which play the role a Sigma
processing pipeline plays for a real SIEM backend.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

_TAIL = r"(?P<host>\S+) (?P<program>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
_ENVELOPE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<hms>\d{2}:\d{2}:\d{2}) " + _TAIL
)
_ENVELOPE_ISO = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})T(?P<hms>\d{2}:\d{2}:\d{2})(?:\.(?P<frac>\d+))?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})? " + _TAIL
)
# rsyslog $RepeatedMsgReduction (on by default in Ubuntu) collapses identical consecutive lines
_REPEATED = re.compile(r"^message repeated (?P<n>\d{1,9}) times: \[ ?(?P<inner>.*?)\]$")

# Log content is attacker-influenced, so every amplification and scan is bounded.
MAX_REPEAT = 10_000             # one summary stands for at most this many events (real counts are tiny)
MAX_EXPANDED_EVENTS = 100_000   # extra events all summaries in one parse_lines call may add together
MAX_LINE_CHARS = 65_536         # longer lines are skipped as unparseable (rsyslog's default limit is 8 KB)

_SSH_AUTH = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?:(?P<invalid>invalid user) )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
# sshd with UsePAM logs a failed keyboard-interactive login as one of these per prompt round,
# not as "Failed keyboard-interactive/pam" (captured on Ubuntu 24.04, OpenSSH 9.6p1).
_SSH_PAM_FAIL = re.compile(
    r"^error: PAM: Authentication failure for (?:illegal user )?(?P<user>\S+) from (?P<ip>\S+)$"
)
# sudo writes "<user> : [reason ;] KEY=value ; ... ; COMMAND=<cmd>". Which keys appear varies
# (HOST, TTY, CHROOT, PWD, USER, GROUP, TSID, ENV), so they are parsed as key=value pairs. A
# leading reason ("2 incorrect password attempts", "user NOT in sudoers") means sudo refused the
# command even though the COMMAND= it would have run is still printed.
_SUDO_LINE = re.compile(r"^(?P<user>\S+)\s+:\s+(?P<rest>.*)$")
_SUDO_PAIR = re.compile(r"^([A-Z]+)=(.*)$", re.S)
_SUDO_TAIL = re.compile(r" ; (?:SIGNAL|EXIT)=")

_USERADD = re.compile(
    r"^new user: name=(?P<name>[^,]+), UID=(?P<uid>\d+), GID=\d+, "
    r"home=(?P<home>[^,]*), shell=(?P<shell>[^,]*)"
)
# usermod/useradd: add 'bob' to group 'sudo'    (a second line says "shadow group")
_GROUP_ADD = re.compile(r"^add '(?P<member>[^']+)' to (?P<kind>shadow group|group) '(?P<group>[^']+)'")
# gpasswd -a: user bob added by root to group sudo
_GPASSWD_ADD = re.compile(r"^user (?P<member>\S+) added by (?P<by>\S+) to group (?P<group>\S+)")


@dataclass
class Event:
    time: datetime
    raw: str
    fields: dict = field(default_factory=dict)

    def get(self, name):
        return self.fields.get(name)

    @property
    def extraction_gap(self):
        """True if this looks like an event a rule needs but no fields were extracted from it."""
        expected = _EXPECTED.get(self.fields.get("program"))
        if not expected:
            return False
        trigger, needed = expected
        return bool(trigger.search(self.fields.get("message", ""))) and needed not in self.fields


def _extract(program, message):
    out = {}
    if program == "sshd":
        m = _SSH_AUTH.match(message)
        if m:
            out["auth_outcome"] = "failure" if m["result"] == "Failed" else "success"
            out["auth_method"] = m["method"]
            out["user"] = m["user"]
            out["src_ip"] = m["ip"]
            out["src_port"] = m["port"]
            out["invalid_user"] = "true" if m["invalid"] else "false"
        else:
            m = _SSH_PAM_FAIL.match(message)
            if m:
                out["auth_outcome"] = "failure"
                out["auth_method"] = "keyboard-interactive/pam"
                out["user"] = m["user"]
                out["src_ip"] = m["ip"]
    elif program == "sudo":
        m = _SUDO_LINE.match(message)
        if m and "COMMAND=" in m["rest"]:
            head, _, command = m["rest"].partition("COMMAND=")
            # one linear pass over " ; "-separated parts; nothing is truncated, so a long PWD cannot
            # push USER= out of view. (sudo does not escape " ; " in PWD/ENV values, so a forged
            # " ; USER=x" there can still confuse this and any other KEY=value parser.)
            parts = [part for part in head.split(" ; ") if part.strip()]
            kv = {}
            for part in parts:
                pair = _SUDO_PAIR.match(part)
                if pair:
                    kv[pair[1]] = pair[2]
            reason = parts[0] if parts and not _SUDO_PAIR.match(parts[0]) else ""
            out["user"] = m["user"]
            out["sudo_outcome"] = "denied" if reason else "executed"
            out["sudo_command"] = _SUDO_TAIL.split(command)[0]
            if "USER" in kv:
                out["sudo_target_user"] = kv["USER"]
            if "GROUP" in kv:
                out["sudo_target_group"] = kv["GROUP"]
    elif program in ("useradd", "usermod", "gpasswd"):
        m = _USERADD.match(message) if program == "useradd" else None
        if m:
            out["new_user"] = m["name"]
            out["new_user_home"] = m["home"]
            out["new_user_shell"] = m["shell"]
        m = _GROUP_ADD.match(message)
        if m:
            out["group_member"] = m["member"]
            out["group_kind"] = m["kind"]
            out["group_name"] = m["group"]
        m = _GPASSWD_ADD.match(message) if program == "gpasswd" else None
        if m:
            out["group_member"] = m["member"]
            out["group_kind"] = "group"
            out["group_name"] = m["group"]
    return out


# A line from a monitored program that *looks like* the event a rule needs, paired with the
# field that extraction must have produced. A hit with that field missing is an extraction gap:
# the line parsed as syslog but a regex above silently failed on it.
_EXPECTED = {
    "sshd": (re.compile(r"^(Failed|Accepted) \S+ for |^error: PAM: Authentication failure"), "auth_outcome"),
    "sudo": (re.compile(r"COMMAND="), "sudo_command"),
    "useradd": (re.compile(r"^new user:"), "new_user"),
    "usermod": (re.compile(r"\bto (shadow )?group\b"), "group_name"),
    "gpasswd": (re.compile(r"\badded by\b|\bto (shadow )?group\b"), "group_name"),
}


def _clamp_leap_second(hms):
    """Linux can log 23:59:60 on a leap second; datetime cannot represent it."""
    return hms[:-2] + "59" if hms.endswith(":60") else hms


def parse_line(line, year=None):
    """Return an Event, or None if the line has neither supported envelope.

    year is only needed for RFC 3164 lines; omit it for logs with ISO-8601 timestamps.
    A "message repeated N times" summary comes back as one Event whose fields carry
    repeat_count; parse_lines expands it.
    """
    text = line.rstrip("\n")
    if len(text) > MAX_LINE_CHARS:
        return None
    m = _ENVELOPE_ISO.match(text)
    if m:
        tz = m["tz"] or "+00:00"
        tz = "+00:00" if tz == "Z" else (tz if ":" in tz else f"{tz[:3]}:{tz[3:]}")
        frac = (m["frac"] or "0")[:6].ljust(6, "0")   # fromisoformat on 3.10 needs 3 or 6 digits
        try:
            ts = datetime.fromisoformat(f"{m['date']}T{_clamp_leap_second(m['hms'])}.{frac}{tz}")
        except ValueError:
            return None
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    else:
        m = _ENVELOPE.match(text)
        if not m:
            return None
        if year is None:
            raise ValueError("RFC 3164 timestamps carry no year; pass year= (CLI: --year)")
        try:
            ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {_clamp_leap_second(m['hms'])}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
    message = m["message"]
    fields = {"host": m["host"], "program": m["program"]}
    if m["pid"]:
        fields["pid"] = m["pid"]
    rep = _REPEATED.match(message)
    if rep:
        message = rep["inner"]
        fields["repeat_count"] = rep["n"]
    fields["message"] = message
    fields.update(_extract(m["program"], message))
    return Event(time=ts, raw=text, fields=fields)


def count_extraction_gaps(events):
    return sum(1 for e in events if e.extraction_gap)


def parse_lines(lines, year=None):
    """Parse an iterable of lines. Returns (events, skipped_unparseable_count).

    Blank lines and '#' comment lines are ignored and not counted as skipped. A
    "message repeated N times" line becomes N events (the suppressed repeats, at the time
    of the summary line), with N clamped to 1..MAX_REPEAT and the total extra events limited
    to MAX_EXPANDED_EVENTS. Lines over MAX_LINE_CHARS, and summaries past the budget, count as
    skipped.
    """
    events, skipped, extra_used = [], 0, 0
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ev = parse_line(line, year)
        if ev is None:
            skipped += 1
            continue
        n = min(max(int(ev.fields.get("repeat_count", 1)), 1), MAX_REPEAT)
        if extra_used + n - 1 > MAX_EXPANDED_EVENTS:
            skipped += 1          # loud (it is in the unparseable count), never a silent truncation
            continue
        extra_used += n - 1
        if "repeat_count" in ev.fields:
            ev.fields["repeat_count"] = str(n)     # the count actually expanded, not the claimed one
        events.append(ev)
        events.extend(Event(ev.time, ev.raw, dict(ev.fields)) for _ in range(n - 1))
    return events, skipped
