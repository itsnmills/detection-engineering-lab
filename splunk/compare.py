"""Compare a Splunk run (the JSON splunk_query.py prints) with this repo's own parser and with the
reviewed alert counts. Standard library only.

Three checks:
  1. Fields: for every line Splunk indexed, the fields TA-detlab-linux-auth extracted must equal
     what detlab/parser.py extracts (after the pipeline's three renames).
  2. Real captures: each query in conversion/splunk/ and splunk/tuned/ must return as many rows on
     a capture as the matcher raises alerts on it (captures/expected_alerts.json).
  3. Edge cases: each query must return the row count in splunk/edge_cases/expected.json.

usage: python3 splunk/compare.py splunk/last_run.json
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from detlab.parser import parse_line  # noqa: E402

# pipelines/lab_linux_auth_splunk.yml renames these three; every other field keeps its lab name
RENAME = {"program": "app", "src_ip": "src", "auth_outcome": "action"}
# parser fields the TA does not produce because no rule uses them
SKIP = {"host", "pid", "src_port", "invalid_user", "new_user_home"}
CAPTURE_PREFIX = "captures/raw/"
EDGE_PREFIX = "splunk/edge_cases/"

failures = 0


def report(ok, label, extra=()):
    global failures
    print(f"  {'PASS' if ok else 'FAIL'}  {label}")
    for line in extra:
        print(f"        {line}")
    failures += not ok


def lab_fields(raw):
    ev = parse_line(raw, year=2026)
    # Splunk trims leading and trailing whitespace from every extracted value; the parser does
    # not (a pam_unix message can end in "rhost=172.21.0.3 "). No rule depends on that space.
    return {RENAME.get(k, k): v.strip() for k, v in ev.fields.items() if k not in SKIP}


def splunk_fields(row):
    return {k: v for k, v in row.items() if not k.startswith("_")}


def rule_titles():
    titles = {}
    for path in (ROOT / "rules").glob("*.yml"):
        m = re.search(r"^title:\s*(.+)$", path.read_text(), re.M)
        titles[path.stem] = m.group(1).strip()
    return titles


def check_fields(run):
    print("== 1. Fields: TA-detlab-linux-auth vs detlab/parser.py")
    for rel, rows in sorted(run["events"].items()):
        bad = [(r["_raw"], lab_fields(r["_raw"]), splunk_fields(r)) for r in rows
               if lab_fields(r["_raw"]) != splunk_fields(r)]
        extra = []
        for raw, lab, spl in bad[:3]:
            diff = {k: (lab.get(k), spl.get(k)) for k in sorted(set(lab) | set(spl)) if lab.get(k) != spl.get(k)}
            extra += [raw[:110], f"(parser, splunk): {diff}"]
        ok = not bad and len(rows) == run["indexed"][rel]
        report(ok, f"{rel}: {len(rows) - len(bad)} of {run['indexed'][rel]} lines extract the same fields", extra)


def check_captures(run, titles):
    print("\n== 2. Real captures: Splunk rows vs captures/expected_alerts.json")
    expected = json.loads((ROOT / "captures" / "expected_alerts.json").read_text())["files"]
    for rel, by_query in sorted(run["alerts"].items()):
        if not rel.startswith(CAPTURE_PREFIX):
            continue
        want = expected[rel[len(CAPTURE_PREFIX):]]["alerts"]
        for name, rows in sorted(by_query.items()):
            exp = want.get(titles[name.split("/", 1)[1]], 0)
            if rows or exp:
                report(len(rows) == exp, f"{rel}: {name}: Splunk {len(rows)}, expected {exp}")
            elif len(rows) != exp:
                report(False, f"{rel}: {name}")


def check_edge_cases(run):
    print("\n== 3. Edge cases: Splunk rows vs splunk/edge_cases/expected.json")
    expected = json.loads((ROOT / "splunk" / "edge_cases" / "expected.json").read_text())["files"]
    for rel, by_query in sorted(run["alerts"].items()):
        if not rel.startswith(EDGE_PREFIX):
            continue
        want = expected[rel[len(EDGE_PREFIX):]]["splunk"]
        for name, rows in sorted(by_query.items()):
            exp = want.get(name, 0)
            if name in want or rows:
                report(len(rows) == exp, f"{rel}: {name}: Splunk {len(rows)}, expected {exp}")


def main(run_path):
    run = json.loads(Path(run_path).read_text())
    print(f"Splunk {run['splunk_version']}, {sum(run['indexed'].values())} lines indexed "
          f"from {len(run['indexed'])} files\n")
    check_fields(run)
    check_captures(run, rule_titles())
    check_edge_cases(run)
    print()
    print("ALL SPLUNK CHECKS PASSED" if not failures else f"{failures} SPLUNK CHECK(S) FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
