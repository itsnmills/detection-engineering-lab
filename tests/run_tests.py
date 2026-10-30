#!/usr/bin/env python3
"""Run every check in the lab. Exit code 0 only if all pass.

  1. Engine unit tests (tests/test_engine.py)
  2. Rule metadata lint (required fields, ATT&CK tag, false positives documented)
  3. Per-rule samples: malicious.log must raise exactly the declared number of
     alerts from that rule file; benign.log must raise none from any rule
  4. Simulation: regenerate it and compare to the committed log, ground truth
     and alerts, then check detections against the ground truth
  5. Real captures: logs produced by real sshd/sudo/shadow-utils in Docker (captures/raw/, both the
     default ISO-8601 and the traditional timestamp format) must parse completely, with no extraction
     gaps, and raise exactly the hand-reviewed alerts in captures/expected_alerts.json
  6. Splunk conversion (optional): `sigma check` passes and `sigma convert` through
     pipelines/ reproduces the committed conversion/splunk/*.spl. Skipped, and
     reported as skipped, when sigma-cli is not installed.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "simulation"))

from detlab.detect import run  # noqa: E402
from detlab.sigma import RuleError, load_rule_file, load_rules, silenced_rules  # noqa: E402
import generate_logs  # noqa: E402

YEAR = 2026
RULES = ROOT / "rules"
SAMPLES = ROOT / "tests" / "samples"
SIM_OUT = ROOT / "simulation" / "output"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TACTICS = {"initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
           "credential-access", "discovery", "lateral-movement", "collection", "command-and-control",
           "exfiltration", "impact", "reconnaissance", "resource-development"}

failures = []
skipped = []


def check(ok, label, detail=""):
    print(f"  {'PASS' if ok else 'FAIL'}  {label}")
    if not ok:
        failures.append(label)
        if detail:
            print("        " + detail.replace("\n", "\n        "))


def section(name):
    print(f"\n== {name}")


def alert_titles(alerts):
    return [f"{a.rule_title} @ {a.time:%H:%M:%S}" for a in alerts]


# 1 ---------------------------------------------------------------------
def engine_tests():
    section("1. Engine unit tests")
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_engine.py")
    result = unittest.TextTestRunner(stream=open("/dev/null", "w"), verbosity=0).run(suite)
    detail = "\n".join(t.id() + "\n" + tb for t, tb in result.failures + result.errors)
    check(result.wasSuccessful(), f"{result.testsRun} engine tests", detail)


# 2 ---------------------------------------------------------------------
def lint():
    section("2. Rule metadata lint")
    files = sorted(RULES.glob("*.yml"))
    try:
        everything = load_rules(RULES)
        alerting = [r for r in everything if id(r) not in silenced_rules(everything)]
        check(3 <= len(alerting) <= 5,
              f"{len(alerting)} alerting rules in {len(files)} files (need 3 to 5; building-block rules do not count)")
    except RuleError as exc:
        check(False, "rules load for counting", str(exc))
    seen_ids = set()
    for path in files:
        try:
            rules = load_rule_file(path)
        except RuleError as exc:
            check(False, f"{path.name} loads", str(exc))
            continue
        if len(rules) > 1:
            check(False, f"{path.name}: one rule per file",
                  "the Sigma correlation spec lets only the outermost correlation rule carry metadata, "
                  "so base rules must live in their own file and be referenced by name")
        for r in rules:
            d, label = r.doc, f"{path.name} / {r.title}"
            problems = []
            for key in ("title", "id", "status", "description", "author", "date", "level", "falsepositives", "tags"):
                if not d.get(key):
                    problems.append(f"missing '{key}'")
            if d.get("id") and not UUID.match(str(d["id"])):
                problems.append("id is not a UUID")
            if d.get("id") in seen_ids:
                problems.append("duplicate id")
            seen_ids.add(d.get("id"))
            if d.get("level") not in {"informational", "low", "medium", "high", "critical"}:
                problems.append("bad level")
            tags = [str(t) for t in d.get("tags") or []]
            if not r.techniques:
                problems.append("no attack.tNNNN tag")
            if not any(t.removeprefix("attack.") in TACTICS for t in tags):
                problems.append("no ATT&CK tactic tag")
            if r.kind == "detection" and not d.get("logsource"):
                problems.append("missing logsource")
            if any(re.fullmatch(r"(unknown|none|n/a|todo)\.?", str(f).strip(), re.I) for f in d.get("falsepositives") or []):
                problems.append("falsepositives is a placeholder")
            check(not problems, label, "; ".join(problems))
    try:
        load_rules(RULES)
        check(True, "all correlation references resolve")
    except RuleError as exc:
        check(False, "all correlation references resolve", str(exc))


# 3 ---------------------------------------------------------------------
def expected_alerts(path):
    m = re.search(r"^#\s*expect-alerts:\s*(\d+)\s*$", path.read_text(), re.M)
    return int(m.group(1)) if m else None


def sample_tests():
    section("3. Per-rule malicious / benign / known-miss samples")
    everything = load_rules(RULES)
    silenced = silenced_rules(everything)
    for path in sorted(RULES.glob("*.yml")):
        own = load_rule_file(path)
        if all(any(r.id == x.id for x in everything if id(x) in silenced) for r in own):
            check(True, f"{path.stem}: building block for a correlation rule (tested through it)")
            continue
        d = SAMPLES / path.stem
        mal, ben, miss = d / "malicious.log", d / "benign.log", d / "known_misses.log"
        if not (mal.exists() and ben.exists()):
            check(False, f"{path.stem}: has malicious.log and benign.log")
            continue
        own_ids = {r.id for r in own}
        want = expected_alerts(mal)
        check(want is not None, f"{path.stem}: malicious.log declares '# expect-alerts: N'")
        res = run(RULES, [mal], YEAR)
        mine = [a for a in res.alerts if a.rule_id in own_ids]
        check(want is not None and len(mine) == want and res.skipped == 0 and res.gaps == 0,
              f"{path.stem}: malicious sample raises {want} alert(s) from this rule, no parse/extraction gaps",
              f"got {len(mine)} (skipped lines: {res.skipped}, extraction gaps: {res.gaps}):\n" + "\n".join(alert_titles(mine)))
        res = run(RULES, [ben], YEAR)
        check(not res.alerts and res.skipped == 0 and res.gaps == 0,
              f"{path.stem}: benign sample raises no alert from any rule, no parse/extraction gaps",
              "unexpected: " + "; ".join(alert_titles(res.alerts)) + f" (skipped: {res.skipped}, gaps: {res.gaps})")
        if miss.exists():
            res = run(RULES, [miss], YEAR)
            check(not [a for a in res.alerts if a.rule_id in own_ids] and res.gaps == 0,
                  f"{path.stem}: known misses (documented blind spots) still do not alert",
                  "a documented blind spot now alerts; if you improved the rule, move the line to malicious.log and update the README: "
                  + "; ".join(alert_titles(res.alerts)))


# 4 ---------------------------------------------------------------------
def simulation_tests():
    section("4. Attack simulation")
    text, truth = generate_logs.generate()
    committed_log = SIM_OUT / "auth.log"
    committed_truth = SIM_OUT / "ground_truth.json"
    committed_alerts = SIM_OUT / "alerts.json"
    for p in (committed_log, committed_truth, committed_alerts):
        if not p.exists():
            check(False, f"{p.relative_to(ROOT)} exists (run: make simulate)")
            return
    check(committed_log.read_text() == text, "committed auth.log equals a fresh regeneration (reproducible)")
    check(json.loads(committed_truth.read_text()) == truth, "committed ground_truth.json equals a fresh regeneration")

    res = run(RULES, [committed_log], YEAR)
    alerts, n_events = res.alerts, res.events
    check(res.skipped == 0 and res.gaps == 0 and n_events > 0,
          f"all {n_events} simulation lines parsed with no extraction gaps (skipped {res.skipped}, gaps {res.gaps})")
    got = {(a.rule_title, a.time.isoformat()) for a in alerts}
    want = {(t["rule_title"], t["time"]) for t in truth}
    check(len(alerts) == len(got), "no duplicate alerts")
    check(got == want, f"alerts match ground truth exactly ({len(want)} expected)",
          f"missing: {sorted(want - got)}\nunexpected: {sorted(got - want)}")
    attack_expected = {(t["rule_title"], t["time"]) for t in truth if t["label"] == "attack"}
    check(attack_expected <= got, "every attack step was detected")
    check(json.loads(committed_alerts.read_text()) == [a.as_dict() for a in alerts],
          "committed alerts.json equals a fresh run")


# 5 ---------------------------------------------------------------------
def capture_tests():
    section("5. Real captures (Ubuntu 24.04 sshd/sudo/shadow-utils, see captures/PROVENANCE.md)")
    expected_path = ROOT / "captures" / "expected_alerts.json"
    if not expected_path.exists():
        check(False, "captures/expected_alerts.json exists")
        return
    expected = json.loads(expected_path.read_text())["files"]
    on_disk = sorted(str(p.relative_to(ROOT / "captures" / "raw")) for p in (ROOT / "captures" / "raw").glob("*/*.log"))
    check(on_disk == sorted(expected), f"every raw capture has reviewed expectations ({len(on_disk)} files)",
          f"on disk: {on_disk}\nexpected: {sorted(expected)}")
    for name in sorted(expected):
        res = run(RULES, [ROOT / "captures" / "raw" / name], YEAR)
        got = {}
        for a in res.alerts:
            got[a.rule_title] = got.get(a.rule_title, 0) + 1
        want = expected[name]
        check(res.skipped == 0 and res.gaps == 0 and res.events == want["events"],
              f"{name}: {res.events} events parsed, 0 unparseable, 0 extraction gaps",
              f"events {res.events} (want {want['events']}), skipped {res.skipped}, gaps {res.gaps}")
        check(got == want["alerts"], f"{name}: alerts match the reviewed expectations",
              f"got {got}\nwant {want['alerts']}")


# 6 ---------------------------------------------------------------------
def find_sigma():
    for cand in (os.environ.get("SIGMA"), shutil.which("sigma"), str(ROOT / ".venv" / "bin" / "sigma")):
        if cand and Path(cand).exists() or (cand and shutil.which(cand)):
            return cand
    return None


def conversion_tests():
    section("6. Splunk conversion (optional)")
    sigma = find_sigma()
    if not sigma:
        skipped.append("6. Splunk conversion (install requirements-dev.txt, then set SIGMA=/path/to/sigma or use .venv)")
        print("  SKIP  sigma-cli not found; conversion NOT checked")
        return
    chk = subprocess.run([sigma, "check", str(RULES)], capture_output=True, text=True)
    check(chk.returncode == 0 and "Found 0 errors, 0 condition errors and 0 issues" in chk.stdout,
          "sigma check reports 0 errors, 0 condition errors, 0 issues", chk.stdout[-600:] + chk.stderr[-600:])
    committed = ROOT / "conversion" / "splunk"
    with tempfile.TemporaryDirectory() as tmp:
        conv = subprocess.run([sigma, "convert", "-t", "splunk", "-p", str(ROOT / "pipelines" / "lab_linux_auth_splunk.yml"),
                               "-od", tmp, "-ot", "{stem}.spl", str(RULES)], capture_output=True, text=True)
        check(conv.returncode == 0, "sigma convert succeeds for every rule (including the correlation rule)",
              conv.stdout[-600:] + conv.stderr[-600:])
        fresh = {p.name: p.read_text() for p in Path(tmp).glob("*.spl")}
    old = {p.name: p.read_text() for p in committed.glob("*.spl")}
    check(sorted(fresh) == sorted(old) and len(fresh) > 0,
          f"one query per alerting rule, none for building blocks ({len(fresh)} generated)",
          f"generated {sorted(fresh)} vs committed {sorted(old)}")
    for name in sorted(old):
        check(fresh.get(name) == old[name], f"conversion/splunk/{name} equals a fresh conversion")


def main():
    engine_tests()
    lint()
    sample_tests()
    simulation_tests()
    capture_tests()
    conversion_tests()
    print()
    if failures:
        print(f"FAILED: {len(failures)} check(s)")
        for f in failures:
            print(f"  - {f}")
        return 1
    if skipped:
        print("ALL RUN CHECKS PASSED, but these were SKIPPED and are unverified:")
        for sk in skipped:
            print(f"  - {sk}")
        return 0
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
