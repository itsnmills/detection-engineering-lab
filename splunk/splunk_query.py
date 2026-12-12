"""Runs inside the throwaway Splunk container (see run_splunk_check.sh). Standard library only:
the container ships python3 3.13.

1. Creates index detlab and loads the real captures (captures/raw) and the edge cases
   (splunk/edge_cases) as sourcetype linux_secure.
2. Waits until every line is searchable.
3. Dumps the extracted fields of every event, and runs every query in conversion/splunk and
   splunk/tuned against each file separately.

Prints one JSON document on stdout. The admin password comes from SPLUNK_PASSWORD, which the
container already has; it is never printed or passed on a command line.
"""
import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "https://localhost:8089"
INDEX = "detlab"
LAB = Path("/lab")                      # the repository, mounted read-only
RAW = LAB / "captures" / "raw"          # real Ubuntu 24.04 captures
EDGE = LAB / "splunk" / "edge_cases"    # hand-written brute-force edge cases
CONVERTED = LAB / "conversion" / "splunk"   # sigma convert output, unedited
TUNED = LAB / "splunk" / "tuned"        # hand-fixed queries
FIELDS = ["app", "message", "repeat_count", "action", "auth_method", "src", "user", "sudo_outcome",
          "sudo_command", "sudo_target_user", "sudo_target_group", "new_user", "new_user_shell",
          "group_member", "group_kind", "group_name"]

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE        # the container's self-signed cert, on localhost only
_AUTH = "Basic " + base64.b64encode(f"admin:{os.environ['SPLUNK_PASSWORD']}".encode()).decode()


def call(path, data=None, get=False):
    """POST data to a REST endpoint, or GET it (with data as the query string)."""
    query = urllib.parse.urlencode({**(data or {}), "output_mode": "json"})
    if get or data is None:
        req = urllib.request.Request(f"{BASE}{path}?{query}", headers={"Authorization": _AUTH})
    else:
        req = urllib.request.Request(BASE + path, data=query.encode(), headers={"Authorization": _AUTH})
    with urllib.request.urlopen(req, context=_CTX, timeout=300) as resp:
        return json.load(resp)


def search(spl):
    """Run one search over all time, wait for it, and return every result row.

    """
    sid = call("/services/search/jobs", {"search": spl, "earliest_time": "0", "latest_time": "now"})["sid"]
    while True:
        state = call(f"/services/search/jobs/{sid}")["entry"][0]["content"]
        if state["dispatchState"] == "FAILED":
            raise RuntimeError(f"search failed: {spl}\n{state.get('messages')}")
        if state["isDone"]:
            break
        time.sleep(0.5)
    return call(f"/services/search/jobs/{sid}/results", {"count": "0"}, get=True).get("results", [])


def log_host(path):
    """The host name in a file's first line, so Splunk's host field matches the log's own."""
    first = next(line for line in path.open() if line.strip())
    m = re.match(r"^(?:\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ", first)
    return m.group(1)


def main():
    files = sorted(RAW.rglob("*.log")) + sorted(EDGE.glob("*.log"))
    queries = {f"converted/{p.stem}": p for p in sorted(CONVERTED.glob("*.spl"))}
    queries.update({f"tuned/{p.stem}": p for p in sorted(TUNED.glob("*.spl"))})
    try:
        call("/services/data/indexes", {"name": INDEX})
    except urllib.error.HTTPError as e:
        if e.code != 409:      # 409: already exists
            raise
    for f in files:
        call("/services/data/inputs/oneshot", {
            "name": str(f), "index": INDEX, "sourcetype": "linux_secure", "host": log_host(f),
        })

    want = {str(f): sum(1 for line in f.open() if line.strip()) for f in files}
    deadline = time.time() + 180
    while True:
        # tstats alone is not enough: on 10.0.13 it counted the ISO-8601 files a little before
        # event searches could return them, so wait on a search that reads every raw event.
        rows = search(f"search index={INDEX} | eval n=len(_raw) | stats count by source")
        got = {r["source"]: int(r["count"]) for r in rows}
        if got == want:
            break
        if time.time() > deadline:
            print(json.dumps({"error": "indexing timed out", "want": want, "got": got}), file=sys.stderr)
            sys.exit(1)
        time.sleep(2)

    result = {"splunk_version": call("/services/server/info")["entry"][0]["content"]["version"],
              "indexed": {str(f.relative_to(LAB)): n for f, n in zip(files, want.values())},
              "events": {}, "alerts": {}}
    for f in files:
        rel = str(f.relative_to(LAB))
        rows = search(f'search index={INDEX} source="{f}" | table _raw ' + " ".join(FIELDS))
        result["events"][rel] = rows
        result["alerts"][rel] = {}
        for name, spl_file in queries.items():
            spl = spl_file.read_text().strip()
            # Each query starts with its own search terms, so the file scope goes in front.
            result["alerts"][rel][name] = search(f'search index={INDEX} source="{f}" {spl}')
    json.dump(result, sys.stdout, indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
