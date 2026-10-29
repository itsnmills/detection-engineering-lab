"""Parse Linux auth.log (RFC 3164 syslog) lines into normalized events.

Syslog lines carry no year, so callers pass one. Besides the syslog envelope
(time, host, program, pid, message) the parser extracts a small set of
normalized fields per program. Rules match against those names, which play the
role a Sigma processing pipeline plays for a real SIEM backend.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime

_ENVELOPE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<hms>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) (?P<program>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

_SSH_AUTH = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?:(?P<invalid>invalid user) )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
# sudo writes "<user> : [reason ;] KEY=value ; ... ; COMMAND=<cmd>". Which keys appear varies
# (HOST, TTY, CHROOT, PWD, USER, GROUP, TSID, ENV), so they are parsed as key=value pairs.
_SUDO_LINE = re.compile(r"^(?P<user>\S+)\s+:\s+(?P<rest>.*)$")
_SUDO_KV = re.compile(r"\b([A-Z]+)=(.*?) ; ")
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
    elif program == "sudo":
        m = _SUDO_LINE.match(message)
        if m and "COMMAND=" in m["rest"]:
            head, _, command = m["rest"].partition("COMMAND=")
            kv = dict(_SUDO_KV.findall(head))
            out["user"] = m["user"]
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
    "sshd": (re.compile(r"^(Failed|Accepted) \S+ for "), "auth_outcome"),
    "sudo": (re.compile(r"COMMAND="), "sudo_command"),
    "useradd": (re.compile(r"^new user:"), "new_user"),
    "usermod": (re.compile(r"\bto (shadow )?group\b"), "group_name"),
    "gpasswd": (re.compile(r"\badded by\b|\bto (shadow )?group\b"), "group_name"),
}


def parse_line(line, year):
    """Return an Event, or None if the line is not RFC 3164 syslog."""
    m = _ENVELOPE.match(line.rstrip("\n"))
    if not m:
        return None
    try:
        ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['hms']}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    fields = {"host": m["host"], "program": m["program"], "message": m["message"]}
    if m["pid"]:
        fields["pid"] = m["pid"]
    fields.update(_extract(m["program"], m["message"]))
    return Event(time=ts, raw=line.rstrip("\n"), fields=fields)


def count_extraction_gaps(events):
    return sum(1 for e in events if e.extraction_gap)


def parse_lines(lines, year):
    """Parse an iterable of lines. Returns (events, skipped_unparseable_count).

    Blank lines and '#' comment lines are ignored and not counted as skipped.
    """
    events, skipped = [], 0
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ev = parse_line(line, year)
        if ev is None:
            skipped += 1
        else:
            events.append(ev)
    return events, skipped
