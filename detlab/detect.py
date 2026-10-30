"""CLI: run the rules in a directory over one or more auth.log files.

    python3 -m detlab.detect --rules rules --logs simulation/output/auth.log --year 2026
"""
import argparse
import json
import sys
from pathlib import Path
from typing import NamedTuple

from .parser import count_extraction_gaps, parse_lines
from .sigma import RuleError, evaluate, load_rules


class Result(NamedTuple):
    alerts: list
    events: int
    skipped: int        # lines that are not syslog at all
    gaps: int           # monitored-program lines that parsed as syslog but yielded no rule fields


def run(rules_dir, log_paths, year):
    rules = load_rules(rules_dir)
    events, skipped = [], 0
    for p in log_paths:
        evs, sk = parse_lines(Path(p).read_text().splitlines(), year)
        events.extend(evs)
        skipped += sk
    return Result(evaluate(rules, events), len(events), skipped, count_extraction_gaps(events))


def format_text(alerts):
    lines = []
    for a in alerts:
        lines.append(f"[{a.level.upper():<8}] {a.time:%Y-%m-%d %H:%M:%S}  {a.rule_title}")
        lines.append(f"            ATT&CK: {', '.join(a.techniques)}   host: {a.host}")
        lines.append(f"            detail: {json.dumps(a.detail, sort_keys=True)}")
        for e in a.evidence[:3]:
            lines.append(f"            > {e}")
        if len(a.evidence) > 3:
            lines.append(f"            > ... {len(a.evidence) - 3} more event(s)")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--logs", nargs="+", required=True)
    ap.add_argument("--year", type=int, default=None,
                    help="needed only for RFC 3164 lines ('Oct 30 02:26:21 ...'), which carry no year")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args(argv)
    try:
        alerts, n_events, skipped, gaps = run(args.rules, args.logs, args.year)
    except RuleError as exc:
        print(f"rule error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps([a.as_dict() for a in alerts], indent=2, sort_keys=True))
    else:
        print(format_text(alerts) or "no alerts")
    print(f"# parsed {n_events} events, {skipped} unparseable line(s), "
          f"{gaps} extraction gap(s), {len(alerts)} alert(s)", file=sys.stderr)
    if gaps:
        print("# WARNING: extraction gaps mean rules may be silently missing events; "
              "see Event.extraction_gap in detlab/parser.py", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
