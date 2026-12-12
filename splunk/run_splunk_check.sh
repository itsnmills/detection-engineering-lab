#!/usr/bin/env bash
# Run the converted queries in conversion/splunk/ on a real, throwaway Splunk instance.
#
# Starts splunk/splunk in Docker with no network, loads the captures in captures/raw/ with the
# field extractions in splunk/TA-detlab-linux-auth, runs every query against every capture, then
# compares the results with detlab/parser.py and captures/expected_alerts.json (splunk/compare.py).
# The container and its data are removed on exit. Needs Docker and about 3 GB of RAM.
#
# Running this accepts the Splunk General Terms for a local trial instance.
#
# usage: splunk/run_splunk_check.sh        (writes splunk/last_run.json and splunk/last_run.txt)
#        KEEP=1 splunk/run_splunk_check.sh   (leave the container running afterwards)
set -euo pipefail

IMAGE="${SPLUNK_IMAGE:-splunk/splunk:10.0.13}"
NAME=detlab-splunk
cd "$(dirname "$0")/.."

if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
  echo "A container named $NAME already exists. Remove it first: docker rm -f $NAME" >&2
  exit 1
fi

# The admin password is random, lives only in this temp file and the container's environment,
# and dies with the container.
envfile="$(mktemp)"
cleanup() { rm -f "$envfile"; docker rm -f "$NAME" >/dev/null 2>&1 || true; }
# KEEP=1 leaves the container running for debugging (docker exec -it detlab-splunk bash).
if [ -n "${KEEP:-}" ]; then trap 'rm -f "$envfile"' EXIT; else trap cleanup EXIT; fi
chmod 600 "$envfile"
{
  printf 'SPLUNK_PASSWORD=%s\n' "$(openssl rand -hex 16)"
  echo 'SPLUNK_START_ARGS=--accept-license'
  echo 'SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com'
} > "$envfile"

echo "Starting $IMAGE (no network)..."
docker create --name "$NAME" --network none --env-file "$envfile" -v "$PWD:/lab:ro" "$IMAGE" >/dev/null
# Copy the app in before the first start rather than bind-mounting it: the image's startup
# playbook chowns /opt/splunk/etc and stalls on a read-only mount there. On first start the
# image fills /opt/splunk/etc from /opt/splunk-etc, so that is where the app has to go.
docker cp splunk/TA-detlab-linux-auth "$NAME:/opt/splunk-etc/apps/" >/dev/null
docker start "$NAME" >/dev/null

for _ in $(seq 1 60); do
  status="$(docker inspect -f '{{.State.Health.Status}}' "$NAME")"
  [ "$status" = healthy ] && break
  sleep 5
done
if [ "$status" != healthy ]; then
  echo "Splunk did not become healthy (status: $status). Last log lines:" >&2
  docker logs --tail 30 "$NAME" >&2
  exit 1
fi

echo "Loading captures and running queries..."
docker exec -u splunk "$NAME" python3 /lab/splunk/splunk_query.py > splunk/last_run.json
python3 splunk/compare.py splunk/last_run.json | tee splunk/last_run.txt
exit "${PIPESTATUS[0]}"
