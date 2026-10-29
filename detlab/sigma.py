"""A deliberately small Sigma engine.

Supported (and nothing else; anything outside this raises RuleError instead of
silently passing):
  * detection searches: maps (AND), lists of maps (OR), keyword lists
  * value modifiers: contains, startswith, endswith, re, all
  * wildcards (* and ?) in plain values, case-insensitive matching
  * conditions: and / or / not / parentheses / "1 of x*" / "all of x*" / "of them"
  * correlation rules of type event_count with gte / gt conditions
"""
import fnmatch
import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import yaml

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}
_TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)


class RuleError(Exception):
    pass


# --------------------------------------------------------------------------
# Field matching
# --------------------------------------------------------------------------

def _wildcard_to_regex(text):
    out, i = [], 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(re.escape(text[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return "".join(out)


def _compile_value(mode, value):
    if value is None:
        return lambda actual: actual is None
    if mode == "re":
        rx = re.compile(str(value))
        return lambda actual: actual is not None and rx.search(actual) is not None
    body = _wildcard_to_regex(str(value))
    pattern = {"exact": body, "contains": f".*{body}.*", "startswith": f"{body}.*", "endswith": f".*{body}"}[mode]
    rx = re.compile(pattern, re.I | re.S)
    return lambda actual: actual is not None and rx.fullmatch(actual) is not None


def _compile_field(key, value):
    name, *mods = key.split("|")
    unknown = [m for m in mods if m not in SUPPORTED_MODIFIERS]
    if unknown:
        raise RuleError(f"unsupported modifier(s) {unknown} in '{key}'")
    require_all = "all" in mods
    mods = [m for m in mods if m != "all"]
    if len(mods) > 1:
        raise RuleError(f"more than one match modifier in '{key}'")
    mode = mods[0] if mods else "exact"
    values = value if isinstance(value, list) else [value]
    preds = [_compile_value(mode, v) for v in values]
    combine = all if require_all else any

    def check(event):
        actual = event.get(name)
        actual = None if actual is None else str(actual)
        return combine(p(actual) for p in preds)

    return check


def _compile_search(search):
    if isinstance(search, dict):
        checks = [_compile_field(k, v) for k, v in search.items()]
        return lambda ev: all(c(ev) for c in checks)
    if isinstance(search, list):
        if all(isinstance(i, dict) for i in search):
            subs = [_compile_search(i) for i in search]
            return lambda ev: any(s(ev) for s in subs)
        if all(isinstance(i, str) for i in search):
            rxs = [re.compile(_wildcard_to_regex(i), re.I | re.S) for i in search]
            return lambda ev: any(r.search(ev.get("message") or "") for r in rxs)
    raise RuleError(f"unsupported search definition: {search!r}")


# --------------------------------------------------------------------------
# Condition expressions
# --------------------------------------------------------------------------

def _compile_condition(expr, searches):
    if "|" in expr:
        raise RuleError("aggregation conditions ('|') are not supported; use a correlation rule")
    tokens = re.findall(r"\(|\)|[^\s()]+", expr)
    pos = 0

    def peek(offset=0):
        return tokens[pos + offset] if pos + offset < len(tokens) else None

    def take():
        nonlocal pos
        tok = peek()
        pos += 1
        return tok

    def parse_or():
        left = parse_and()
        while peek() and peek().lower() == "or":
            take()
            left = (lambda a, b: lambda r: a(r) or b(r))(left, parse_and())
        return left

    def parse_and():
        left = parse_not()
        while peek() and peek().lower() == "and":
            take()
            left = (lambda a, b: lambda r: a(r) and b(r))(left, parse_not())
        return left

    def parse_not():
        if peek() and peek().lower() == "not":
            take()
            inner = parse_not()
            return lambda r: not inner(r)
        return parse_atom()

    def parse_atom():
        tok = take()
        if tok is None:
            raise RuleError(f"unexpected end of condition: {expr!r}")
        if tok == "(":
            inner = parse_or()
            if take() != ")":
                raise RuleError(f"missing ')' in condition: {expr!r}")
            return inner
        if tok.lower() in ("1", "all") and peek() and peek().lower() == "of":
            take()
            target = take()
            if target is None:
                raise RuleError(f"'of' needs a target in condition: {expr!r}")
            names = list(searches) if target.lower() == "them" else fnmatch.filter(list(searches), target)
            if not names:
                raise RuleError(f"'{tok} of {target}' matches no search in condition: {expr!r}")
            agg = all if tok.lower() == "all" else any
            return lambda r: agg(r[n] for n in names)
        if tok not in searches:
            raise RuleError(f"condition references unknown search '{tok}'")
        return lambda r: r[tok]

    fn = parse_or()
    if pos != len(tokens):
        raise RuleError(f"trailing tokens in condition {expr!r}: {tokens[pos:]}")
    return fn


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

@dataclass
class Rule:
    doc: dict
    path: Path
    kind: str = "detection"            # or "correlation"
    matcher: object = None             # detection rules: Event -> bool
    base_rules: list = field(default_factory=list)   # correlation rules

    @property
    def id(self):
        return self.doc.get("id")

    @property
    def title(self):
        return self.doc.get("title")

    @property
    def name(self):
        return self.doc.get("name")

    @property
    def level(self):
        return self.doc.get("level")

    @property
    def tags(self):
        return self.doc.get("tags") or []

    @property
    def techniques(self):
        return sorted({m.group(1).upper() for t in self.tags if (m := _TECHNIQUE_TAG.match(str(t)))})

    def matches(self, event):
        return self.matcher(event)


def _compile_detection(doc):
    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError(f"{doc.get('title')}: detection block needs a condition")
    conds = detection["condition"]
    if isinstance(conds, list):
        raise RuleError("list conditions are not supported")
    named = {k: v for k, v in detection.items() if k not in ("condition", "timeframe")}
    compiled = {k: _compile_search(v) for k, v in named.items()}
    cond = _compile_condition(str(conds), compiled)
    return lambda event: cond({k: s(event) for k, s in compiled.items()})


def parse_timespan(text):
    m = re.fullmatch(r"(\d+)([smhd])", str(text))
    if not m:
        raise RuleError(f"bad timespan {text!r} (use e.g. 30s, 2m, 1h, 1d)")
    unit = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[m.group(2)]
    return timedelta(**{unit: int(m.group(1))})


def load_rule_file(path):
    """Load every YAML document in a file as a Rule (correlation refs unresolved)."""
    path = Path(path)
    try:
        docs = [d for d in yaml.safe_load_all(path.read_text()) if d is not None]
    except yaml.YAMLError as exc:
        raise RuleError(f"{path}: invalid YAML: {exc}") from exc
    rules = []
    for doc in docs:
        if not isinstance(doc, dict):
            raise RuleError(f"{path}: each YAML document must be a mapping")
        if "correlation" in doc:
            rules.append(Rule(doc=doc, path=path, kind="correlation"))
        else:
            rules.append(Rule(doc=doc, path=path, matcher=_compile_detection(doc)))
    return rules


def resolve_correlations(rules):
    by_ref = {}
    for r in rules:
        for key in (r.id, r.name, r.title):
            if key:
                by_ref[key] = r
    for r in rules:
        if r.kind != "correlation":
            continue
        corr = r.doc["correlation"]
        if corr.get("type") != "event_count":
            raise RuleError(f"{r.title}: only correlation type 'event_count' is supported")
        cond = corr.get("condition") or {}
        if set(cond) - {"gte", "gt"} or len(cond) != 1:
            raise RuleError(f"{r.title}: correlation condition must be exactly one of gte/gt")
        parse_timespan(corr.get("timespan"))
        refs = corr.get("rules") or []
        r.base_rules = []
        for ref in refs:
            target = by_ref.get(ref)
            if target is None or target.kind != "detection":
                raise RuleError(f"{r.title}: cannot resolve referenced rule '{ref}'")
            r.base_rules.append(target)
        if not r.base_rules or not corr.get("group-by"):
            raise RuleError(f"{r.title}: correlation needs 'rules' and 'group-by'")


def load_rules(rules_dir):
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        rules.extend(load_rule_file(path))
    resolve_correlations(rules)
    return rules


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------

@dataclass
class Alert:
    rule_id: str
    rule_title: str
    level: str
    techniques: list
    time: object
    host: str
    detail: dict
    evidence: list

    def as_dict(self):
        return {
            "rule_id": self.rule_id,
            "rule_title": self.rule_title,
            "level": self.level,
            "attack_techniques": self.techniques,
            "time": self.time.isoformat(),
            "host": self.host,
            "detail": self.detail,
            "evidence": self.evidence,
        }


def silenced_rules(rules):
    """Base rules that only feed a correlation rule (generate: false, the default)."""
    silenced = set()
    for r in rules:
        if r.kind == "correlation" and not r.doc["correlation"].get("generate", False):
            silenced.update(id(b) for b in r.base_rules)
    return silenced


def evaluate(rules, events):
    """Run all rules over events (assumed chronological). Returns alerts sorted by time."""
    events = sorted(events, key=lambda e: e.time)
    silenced = silenced_rules(rules)

    alerts = []
    for r in rules:
        if r.kind == "detection" and id(r) not in silenced:
            for ev in events:
                if r.matches(ev):
                    alerts.append(Alert(r.id, r.title, r.level, r.techniques, ev.time,
                                        ev.get("host"), _event_detail(ev), [ev.raw]))
        elif r.kind == "correlation":
            alerts.extend(_run_correlation(r, events))
    alerts.sort(key=lambda a: (a.time, a.rule_title))
    return alerts


def _event_detail(ev):
    return {k: v for k, v in ev.fields.items() if k not in ("message", "host", "program", "pid")}


def _run_correlation(rule, events):
    corr = rule.doc["correlation"]
    window = parse_timespan(corr["timespan"])
    group_by = corr["group-by"]
    op, threshold = next(iter(corr["condition"].items()))
    satisfied = (lambda n: n >= threshold) if op == "gte" else (lambda n: n > threshold)

    recent, active, alerts = {}, {}, []
    for ev in events:
        if not any(b.matches(ev) for b in rule.base_rules):
            continue
        key = tuple(ev.get(g) for g in group_by)
        if any(k is None for k in key):
            continue
        q = recent.setdefault(key, [])
        while q and ev.time - q[0].time > window:
            q.pop(0)
        q.append(ev)
        if satisfied(len(q)):
            if not active.get(key):
                active[key] = True
                detail = dict(zip(group_by, key))
                detail.update(event_count=len(q), first_seen=q[0].time.isoformat(),
                              last_seen=ev.time.isoformat(), timespan=corr["timespan"])
                alerts.append(Alert(rule.id, rule.title, rule.level, rule.techniques,
                                    ev.time, ev.get("host"), detail, [e.raw for e in q]))
        else:
            active[key] = False
    return alerts
