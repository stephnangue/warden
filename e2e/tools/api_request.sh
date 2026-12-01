#!/usr/bin/env bash
# Make an API request to a Warden node as the e2e operator: its client
# certificate on the node's direct listener (port + 3), under warden-root.
# Usage: api_request.sh <method> <path> [port] [body]
#
# Examples:
#   api_request.sh GET sys/health 8500
#   api_request.sh GET sys/leader 8510
#   api_request.sh PUT sys/step-down 8500
#   api_request.sh POST sys/providers/test-vault 8500 '{"type":"vault"}'

METHOD="${1:?Usage: api_request.sh <method> <path> [port] [body]}"
PATH_="${2:?Usage: api_request.sh <method> <path> [port] [body]}"
PORT="${3:-8500}"
BODY="${4:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CERTS="$SCRIPT_DIR/.certs"

ARGS=(-sk -X "$METHOD" "https://127.0.0.1:$((PORT + 3))/v1/${PATH_}" -w "\nHTTP_STATUS:%{http_code}\n"
  --cert "$CERTS/operator.crt" --key "$CERTS/operator.key" -H "X-Warden-Role: warden-root")
if [ -n "$BODY" ]; then
  ARGS+=(-H "Content-Type: application/json" -d "$BODY")
fi

curl "${ARGS[@]}" 2>/dev/null
