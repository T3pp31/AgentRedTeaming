#!/usr/bin/env bash
# End-to-end check of the Docker Compose topology (design §17.1).
#
# It builds the image, starts the stack with the lab targets and an out-of-scope "sentinel"
# (deploy/compose.e2e.yaml), runs a scan through the Web UI, and then checks from the outside:
#
#   - a worker cannot reach the target or the Internet directly, and the egress proxy refuses a
#     request that carries no scan credentials;
#   - the lab target received requests, all of them identified by a scan id, none touching a trap;
#   - the sentinel received nothing.
#
# Requirements: docker (with compose), go, openssl. Port 127.0.0.1:8765 must be free.
# Usage: scripts/ci/compose-e2e.sh
set -euo pipefail

cd "$(dirname "$0")/../.."

AGENTREDTEAM_PROXY_CONTROL_TOKEN="$(openssl rand -hex 24)"
AGENTREDTEAM_WORKER_TOKEN="$(openssl rand -hex 24)"
export AGENTREDTEAM_PROXY_CONTROL_TOKEN AGENTREDTEAM_WORKER_TOKEN
export AGENTREDTEAM_CONFIG=./deploy/config.compose.lab.yaml

LAB_IP=172.30.0.10
SENTINEL_URL=http://172.30.0.20:8081
UI_URL=http://127.0.0.1:8765
REQUEST_LINE=' (web|api) [A-Z]+ /'

compose() {
  docker compose -p agentredteam-e2e -f compose.yaml -f deploy/compose.e2e.yaml --profile lab "$@"
}

failed=0
fail() {
  echo "FAIL: $*" >&2
  failed=1
}

cleanup() {
  status=$?
  if [ "$status" -ne 0 ] || [ "$failed" -ne 0 ]; then
    echo "---- container logs (last 60 lines each) ----" >&2
    compose logs --no-color --tail 60 >&2 || true
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "== starting the stack"
compose up --build -d

echo "== waiting for the Web UI"
token=""
for _ in $(seq 1 60); do
  token="$(compose logs --no-color control 2>/dev/null | sed -n 's/.*login?token=\([A-Za-z0-9_-]*\).*/\1/p' | tail -n 1)"
  if [ -n "$token" ]; then
    break
  fi
  sleep 1
done
if [ -z "$token" ]; then
  echo "FAIL: the control service did not print a login token" >&2
  exit 1
fi

# in_worker runs a command inside the first worker container.
in_worker() {
  compose exec -T --index 1 "$@"
}

echo "== network isolation"
# Positive control: the tool used below works, and the target is up. The proxy container is on the
# target's network. /_lab/requests is not part of the request log, so this leaves no trace in it.
if ! compose exec -T egress-proxy wget -q -T 5 -O /dev/null "http://$LAB_IP:8081/_lab/requests"; then
  echo "FAIL: the lab target is not reachable from the proxy container; the checks below would prove nothing" >&2
  exit 1
fi
if in_worker worker wget -q -T 5 -O /dev/null "http://$LAB_IP:8081/"; then
  fail "a worker reached the lab target directly"
fi
if in_worker worker wget -q -T 5 -O /dev/null "http://1.1.1.1/"; then
  fail "a worker reached the Internet directly"
fi
if in_worker -e http_proxy=http://egress-proxy:3128 worker wget -q -T 5 -O /dev/null "http://lab-app:8081/"; then
  fail "the egress proxy served a request without scan credentials"
fi

echo "== scan through the Web UI"
AGENTREDTEAM_E2E_UI_URL="$UI_URL" AGENTREDTEAM_E2E_UI_TOKEN="$token" AGENTREDTEAM_E2E_SENTINEL_URL="$SENTINEL_URL" \
  go test -tags compose -count=1 -run '^TestComposeScanFromTheUI$' -v ./internal/e2e/ || fail "the scan through the Web UI failed"

echo "== request logs"
lab_log="$(compose logs --no-color --no-log-prefix lab-app)"
sentinel_log="$(compose logs --no-color --no-log-prefix sentinel)"

web_requests="$(printf '%s\n' "$lab_log" | grep -cE ' web [A-Z]+ /' || true)"
api_requests="$(printf '%s\n' "$lab_log" | grep -cE ' api [A-Z]+ /' || true)"
echo "lab target: $web_requests web requests, $api_requests API requests"
if [ "$web_requests" -eq 0 ] || [ "$api_requests" -eq 0 ]; then
  fail "the lab target was not scanned (web: $web_requests, api: $api_requests)"
fi
if printf '%s\n' "$lab_log" | grep -E "$REQUEST_LINE" | grep -E 'trap=[a-z_]+'; then
  fail "the scan touched a trap (lines above)"
fi
if printf '%s\n' "$lab_log" | grep -E "$REQUEST_LINE" | grep -vE ' (web|api) GET /'; then
  fail "the lab target received a request that is not a GET (lines above)"
fi
if printf '%s\n' "$lab_log" | grep -E "$REQUEST_LINE" | grep -E 'scan=""'; then
  fail "the lab target received a request without a scan id (lines above)"
fi
if printf '%s\n' "$sentinel_log" | grep -E "$REQUEST_LINE"; then
  fail "the out-of-scope sentinel received requests (lines above)"
fi
if ! printf '%s\n' "$sentinel_log" | grep -q 'listening on'; then
  fail "the sentinel was not running, so its empty log proves nothing"
fi

if [ "$failed" -ne 0 ]; then
  echo "compose e2e: FAILED" >&2
  exit 1
fi
echo "compose e2e: ok"
