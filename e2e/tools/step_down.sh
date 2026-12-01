#!/usr/bin/env bash
# Force the leader to step down.
# Usage: step_down.sh [port]

PORT="${1:-8500}"
SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CERTS="$SCRIPT_DIR/.certs"

if [ ! -f "$CERTS/operator.crt" ]; then
  echo "ERROR: no e2e operator certificate at $CERTS/operator.crt: run setup.sh"
  exit 1
fi

# As the e2e operator: its certificate on the node's direct listener
# (port + 3), under warden-root.
HTTP_CODE=$(curl -sk -o /dev/null -w "%{http_code}" \
  -X PUT "https://127.0.0.1:$((PORT + 3))/v1/sys/step-down" \
  --cert "$CERTS/operator.crt" --key "$CERTS/operator.key" -H "X-Warden-Role: warden-root")
echo "Step-down on port $PORT: HTTP $HTTP_CODE"

# Step-down needs a sudo grant. A refusal means the caller is not authorized,
# which no test expects (the operator's group may have expired: run
# teardown.sh, then setup.sh); any other code (204 accepted, 503 or 307 mid-election) is left to
# the caller to judge.
if [ "$HTTP_CODE" = "401" ] || [ "$HTTP_CODE" = "403" ]; then
  echo "ERROR: step-down refused (HTTP $HTTP_CODE)"
  exit 1
fi
