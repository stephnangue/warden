#!/usr/bin/env bash
# Helm chart smoke test. Boots a real three-pod warden against a real
# kind cluster with a bootstrap block, and no root token at any point:
# the pods start together and one initializes; sys/init is refused; a
# client certificate the block trusts reads the block's status and the
# chart-provisioned audit device; a helm upgrade adding a group applies
# it. Then one pod on pebbledb, in the namespace <namespace>-pebbledb,
# keeps its data when it is replaced. Last, three pods in
# <namespace>-custodian sign in to their database and unseal through the
# vault server in <namespace>-vault, with no stored key, before and after
# the database password changes; it also makes the keys of their OIDC issuer,
# which never leave it. Same script the CI helm-smoke job runs.
#
# Prerequisites on the host:
#   - docker (with buildx), kind, kubectl, helm, openssl, curl, jq
#   - A running kind cluster (this script does NOT create or delete it;
#     see make targets or CI for cluster lifecycle)
#
# Usage (from repo root):
#   bash deploy/helm/warden/ci/smoke.sh [release-name] [namespace] [kind-cluster]
#
# The smoke test uses kubectl port-forward + host curl to talk to the
# warden HTTPS API. This deliberately avoids the warden CLI inside the
# distroless container — distroless has no `env` binary so passing
# WARDEN_ADDR etc. via `kubectl exec` is awkward, and the smoke job's
# scope is validating the chart + server, not exercising the CLI
# (which has its own unit + e2e coverage).
#
# Image build uses `docker buildx build --load` with the multi-stage
# Dockerfile.smoke (golang:1.27 -> distroless). Comfortable inside
# CI's 16 GB ubuntu-latest runners; Docker Desktop with the default
# 8 GB cap may OOM on the AWS SDK compile — bump to 12 GB+ locally.
#
# Defaults: release=warden, namespace=warden, kind-cluster=kind
set -euo pipefail

RELEASE="${1:-warden}"
NS="${2:-warden}"
KIND_CLUSTER="${3:-kind}"
IMAGE_TAG="warden:smoke"

REPO_ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
CI_DIR="$REPO_ROOT/deploy/helm/warden/ci"
CHART_DIR="$REPO_ROOT/deploy/helm/warden"
SMOKE_DOCKERFILE="$REPO_ROOT/deploy/Dockerfile.smoke"

PF_PID=""
# The smoke client certificate and the responses checked below.
WORK="$(mktemp -d)"

stop_port_forward() {
  if [ -n "$PF_PID" ] && kill -0 "$PF_PID" 2>/dev/null; then
    kill "$PF_PID" 2>/dev/null || true
    wait "$PF_PID" 2>/dev/null || true
  fi
  PF_PID=""
}

cleanup() {
  stop_port_forward
  rm -rf "$WORK"
}
trap cleanup EXIT

log() { printf '\033[1;36m[smoke]\033[0m %s\n' "$*" >&2; }
# fail's diagnostics go to stderr: a fail inside $(wait_applied …) would
# otherwise put them in the captured hash, and print nothing.
fail() { printf '\033[1;31m[smoke]\033[0m %s\n' "$*" >&2; dump_state >&2; exit 1; }

dump_state() {
  echo "---- failure diagnostics ----" >&2
  kubectl -n "$NS" get all 2>&1 || true
  echo "---- events ----" >&2
  kubectl -n "$NS" get events --sort-by=.lastTimestamp 2>&1 || true
  for i in 0 1 2; do
    echo "---- pod describe (${RELEASE}-$i) ----" >&2
    kubectl -n "$NS" describe pod "${RELEASE}-$i" 2>&1 || true
    echo "---- pod logs (${RELEASE}-$i, tail=200) ----" >&2
    kubectl -n "$NS" logs "${RELEASE}-$i" --tail=200 2>&1 || true
  done
}

# --- 1. Build the smoke image (multi-stage, via buildx). ----------
log "building smoke image $IMAGE_TAG (buildx, multi-stage)"
docker buildx build --load \
  -f "$SMOKE_DOCKERFILE" \
  -t "$IMAGE_TAG" \
  "$REPO_ROOT" >/dev/null

# --- 2. Load it into the kind cluster. -----------------------------
log "loading $IMAGE_TAG into kind cluster '$KIND_CLUSTER'"
kind load docker-image "$IMAGE_TAG" --name "$KIND_CLUSTER"

# --- 3. Namespace + secrets. ---------------------------------------
log "creating namespace $NS"
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -

log "creating seal-key secret"
bash "$CI_DIR/seal-key.sh" "$NS"

log "creating TLS secret, the smoke client certificate and its CA secret"
bash "$CI_DIR/tls-cert.sh" "$NS" "$RELEASE" "$WORK"

# --- 4. Postgres. --------------------------------------------------
log "applying postgres manifest"
kubectl apply -n "$NS" -f "$CI_DIR/postgres.yaml"
log "waiting for postgres to be ready"
kubectl -n "$NS" wait --for=condition=Available deployment/warden-postgres --timeout=120s

# --- 5. Helm install. ----------------------------------------------
log "helm install $RELEASE"
helm upgrade --install "$RELEASE" "$CHART_DIR" \
  -n "$NS" \
  -f "$CI_DIR/smoke-values.yaml" \
  --set-file bootstrap.hcl="$CI_DIR/smoke-bootstrap.hcl"

# --- 6. Wait for every pod to be Ready, with no sys/init. ----------
# Readiness needs an unsealed node. With a bootstrap block nobody runs
# sys/init: the pods, started together, initialize the storage once and
# the others unseal from it.
log "waiting for the three pods to be Ready, with no sys/init"
kubectl -n "$NS" rollout status "statefulset/${RELEASE}" --timeout=300s \
  || fail "the pods did not all turn Ready within 300s"

# Output is written to a file before grep reads it: under pipefail,
# `kubectl ... | grep -q` fails when grep finds a match, since grep exits
# at once and kubectl dies writing to the closed pipe.
pod_logs() {
  kubectl -n "$NS" logs "${RELEASE}-$1" > "$WORK/logs-$1" 2>/dev/null || true
}

log "asserting exactly one pod initialized the storage"
inits=0
for i in 0 1 2; do
  pod_logs "$i"
  if grep -q 'initialized from the bootstrap block' "$WORK/logs-$i"; then
    inits=$((inits + 1))
  fi
done
[ "$inits" -eq 1 ] \
  || fail "expected exactly one pod to log 'initialized from the bootstrap block'; got $inits"

# --- 7. Port-forward to the Service. -------------------------------
# A port-forward is a TCP tunnel: the client certificate's handshake
# reaches the pod itself, with no proxy in between.
start_port_forward() {
  stop_port_forward
  kubectl -n "$NS" port-forward "svc/${RELEASE}" 8400:8400 >"$WORK/pf.log" 2>&1 &
  PF_PID=$!
  local code="000"
  for i in $(seq 1 30); do
    code=$(curl -sk -o /dev/null -w '%{http_code}' \
      "https://127.0.0.1:8400/v1/sys/health?standbyok=true" 2>/dev/null || echo "000")
    if [ "$code" = "200" ]; then
      return 0
    fi
    sleep 2
  done
  fail "the port-forward to svc/${RELEASE} did not answer within 60s (last code: ${code})"
}
log "starting kubectl port-forward 8400 -> svc/${RELEASE}:8400"
start_port_forward

# --- 8. sys/init is refused. ---------------------------------------
log "asserting sys/init is refused"
code=$(curl -sk -o "$WORK/init.json" -w '%{http_code}' -X PUT \
  -H "Content-Type: application/json" \
  -d '{"secret_shares":1,"secret_threshold":1}' \
  "https://127.0.0.1:8400/v1/sys/init" 2>/dev/null || echo "000")
if [ "$code" != "400" ] || ! grep -q 'initializes itself from its bootstrap block' "$WORK/init.json"; then
  fail "sys/init: expected 400 'initializes itself from its bootstrap block'; got ${code}: $(cat "$WORK/init.json")"
fi

# --- 9. The block applied, read with the client certificate. ------
# The block's group grants warden-viewer to the certificate (CN=smoke),
# through the cert mount root's auto_auth_path names: no login.
wcurl() {
  curl -sSk --cert "$WORK/smoke.crt" --key "$WORK/smoke.key" \
    -H "X-Warden-Role: warden-viewer" "https://127.0.0.1:8400/v1/$1"
}

# wait_applied waits until sys/bootstrap shows want objects applied under
# a hash other than not_hash, and prints that hash. Until the block's run
# has written the mount and the group, the certificate is refused.
wait_applied() {
  local want="$1" not_hash="${2:-}" body="" applied hash
  for i in $(seq 1 60); do
    body=$(wcurl sys/bootstrap 2>"$WORK/curl.err" || true)
    applied=$(printf '%s' "$body" | jq '[.data.objects[]? | select(.status == "applied")] | length' 2>/dev/null || echo 0)
    hash=$(printf '%s' "$body" | jq -r '.data.applied_hash // empty' 2>/dev/null || true)
    if [ "${applied:-0}" -eq "$want" ] && [ -n "$hash" ] && [ "$hash" != "$not_hash" ]; then
      printf '%s' "$hash"
      return 0
    fi
    sleep 2
  done
  fail "sys/bootstrap did not show ${want} objects applied within 120s; last response: ${body} $(cat "$WORK/curl.err" 2>/dev/null)"
}

log "asserting the block applied: the cert mount, auto_auth_path and the group"
HASH=$(wait_applied 3)

log "asserting the declarative audit device is registered"
AUDIT_JSON=$(wcurl "sys/audit?warden-list=true") \
  || fail "GET /v1/sys/audit failed"

# The list endpoint returns a map keyed by audit path; each value has
# a `declarative` bool added by the audit-hcl PR. Use jq for a real
# parse rather than a string grep.
DECLARATIVE_COUNT=$(printf '%s' "$AUDIT_JSON" | jq '[..|.declarative? // empty | select(.==true)] | length')
[ "${DECLARATIVE_COUNT:-0}" -ge 1 ] \
  || fail "expected >=1 declarative audit device; got ${DECLARATIVE_COUNT:-0}. Full response: $AUDIT_JSON"

# --- 10. No root token anywhere. -----------------------------------
log "asserting no Secret and no pod log holds a root token"
# A Secret's values are base64: they are decoded, so a token value is seen
# under any key name. A service token value is wds. (cws. before) and 64
# base64url characters.
TOKEN_RE='root_token|(wds|cws)\.[A-Za-z0-9_-]{64}'
kubectl -n "$NS" get secrets -o json > "$WORK/secrets.json" \
  || fail "could not list the namespace's Secrets"
jq -r '.items[] | .metadata.name as $s | (.data // {}) | to_entries[] | "\($s)/\(.key)=\(.value | @base64d)"' \
  "$WORK/secrets.json" > "$WORK/secrets.txt" \
  || fail "could not decode the namespace's Secrets"
if grep -qE "$TOKEN_RE" "$WORK/secrets.txt"; then
  fail "a Secret holds a root token or root_token"
fi
for i in 0 1 2; do
  pod_logs "$i"
  if grep -qE "$TOKEN_RE" "$WORK/logs-$i"; then
    fail "${RELEASE}-$i logged a root token or root_token"
  fi
done

# --- 11. A helm upgrade applies a changed block. -------------------
log "rolling out the block with a second group"
cp "$CI_DIR/smoke-bootstrap.hcl" "$WORK/rollout.hcl"
cat >> "$WORK/rollout.hcl" <<'EOF'

group "smoke-viewers-2" {
  roles = ["warden-viewer"]
  rules = [{ mount = ["auth/smoke/"], cn = ["smoke-2"] }]
}
EOF
# The pods restart one at a time, so the tunnel to one of them would drop.
stop_port_forward
helm upgrade "$RELEASE" "$CHART_DIR" \
  -n "$NS" \
  -f "$CI_DIR/smoke-values.yaml" \
  --set-file bootstrap.hcl="$WORK/rollout.hcl"
kubectl -n "$NS" rollout status "statefulset/${RELEASE}" --timeout=300s \
  || fail "the rollout did not finish within 300s"
start_port_forward

log "asserting the new block applied: four objects, under a new hash"
NEW_HASH=$(wait_applied 4 "$HASH")

# --- 12. One pod on pebbledb keeps its data when it is replaced. ---
# The functions above read NS, so they now act on this install.
stop_port_forward
BASE_NS="$NS"
NS="${BASE_NS}-pebbledb"
log "installing one pod on pebbledb in namespace $NS, with no postgres"
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
bash "$CI_DIR/seal-key.sh" "$NS"
bash "$CI_DIR/tls-cert.sh" "$NS" "$RELEASE" "$WORK"
helm upgrade --install "$RELEASE" "$CHART_DIR" \
  -n "$NS" \
  -f "$CI_DIR/smoke-values.yaml" \
  -f "$CI_DIR/smoke-pebbledb-values.yaml" \
  --set-file bootstrap.hcl="$CI_DIR/smoke-bootstrap.hcl"
kubectl -n "$NS" rollout status "statefulset/${RELEASE}" --timeout=300s \
  || fail "the pebbledb pod did not turn Ready within 300s"
start_port_forward
wait_applied 3 >/dev/null

# The cert mount's accessor is random: a pod that lost its data would
# initialize again, and give the mount another one.
mount_accessor() {
  wcurl "sys/auth?warden-list=true" | jq -r '[.. | objects | .["smoke/"]? // empty | .accessor] | first // empty'
}
ACCESSOR=$(mount_accessor)
[ -n "$ACCESSOR" ] || fail "sys/auth shows no accessor for the smoke mount: $(wcurl "sys/auth?warden-list=true")"

# replace_pod deletes the pod it is given, and waits for its successor.
replace_pod() {
  kubectl -n "$NS" delete pod "$1" --timeout=120s
  for i in $(seq 1 30); do
    # An error until the StatefulSet has created the new pod.
    if kubectl -n "$NS" wait --for=condition=Ready "pod/$1" --timeout=10s >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  fail "the new pod $1 did not turn Ready"
}

log "replacing the pod"
stop_port_forward
replace_pod "${RELEASE}-0"
start_port_forward

log "asserting the new pod has the data"
NEW_ACCESSOR=$(mount_accessor)
[ "$NEW_ACCESSOR" = "$ACCESSOR" ] \
  || fail "the smoke mount's accessor was $ACCESSOR, and is '$NEW_ACCESSOR' once the pod is replaced"

log "asserting the chart refuses to change the release's storage type"
if helm upgrade "$RELEASE" "$CHART_DIR" -n "$NS" -f "$CI_DIR/smoke-values.yaml" \
  --set-file bootstrap.hcl="$CI_DIR/smoke-bootstrap.hcl" >"$WORK/switch.log" 2>&1; then
  fail "a helm upgrade changed the release from pebbledb to postgres"
fi
grep -q "can't change to postgres" "$WORK/switch.log" \
  || fail "the change to postgres was refused for another reason: $(cat "$WORK/switch.log")"

# --- 13. Three pods sign in through a custodian, with no stored key. ---
# The vault server has a namespace of its own, as one outside the cluster
# would be apart. The database's user has no password until it sets one.
stop_port_forward
NS="${BASE_NS}-custodian"
VAULT_NS="${BASE_NS}-vault"
VAULT_ADDRESS="https://vault.${VAULT_NS}.svc:8210"
log "starting a vault server in namespace $VAULT_NS"
kubectl create namespace "$VAULT_NS" --dry-run=client -o yaml | kubectl apply -f -
FULLNAME=vault bash "$REPO_ROOT/deploy/helm/dev-certs.sh" "$VAULT_NS" vault "$WORK/vault" unused 1
kubectl create clusterrolebinding "${VAULT_NS}-token-review" \
  --clusterrole=system:auth-delegator --serviceaccount="${VAULT_NS}:vault" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -n "$VAULT_NS" -f "$CI_DIR/vault.yaml"

log "starting postgres in namespace $NS, with a user that has no password"
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
bash "$CI_DIR/tls-cert.sh" "$NS" "$RELEASE" "$WORK"
kubectl -n "$NS" create configmap vault-ca --from-file=ca.crt="$WORK/vault/ca.crt" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -n "$NS" -f "$CI_DIR/postgres.yaml"
kubectl -n "$NS" wait --for=condition=Available deployment/warden-postgres --timeout=120s
psql_warden() {
  kubectl -n "$NS" exec deploy/warden-postgres -- \
    psql -U warden -d warden -v ON_ERROR_STOP=1 -tAc "$1"
}
psql_warden 'CREATE ROLE warden_storage LOGIN' >/dev/null
psql_warden 'GRANT CREATE ON SCHEMA public TO warden_storage' >/dev/null

kubectl -n "$VAULT_NS" wait --for=condition=Available deployment/vault --timeout=120s \
  || fail "the vault server did not turn Ready: $(kubectl -n "$VAULT_NS" logs deploy/vault --tail=50 2>&1)"
kubectl -n "$VAULT_NS" exec -i deploy/vault -- sh -s -- "$NS" "$RELEASE" "$VAULT_ADDRESS" \
  < "$CI_DIR/vault-setup.sh" >"$WORK/vault-setup.log" 2>&1 \
  || fail "the vault server's setup failed: $(cat "$WORK/vault-setup.log")"

# The issuer is enabled through the API, which takes an admin.
cp "$CI_DIR/smoke-bootstrap.hcl" "$WORK/custodian.hcl"
cat >> "$WORK/custodian.hcl" <<'EOF'

group "smoke-admins" {
  roles = ["warden-admin"]
  rules = [{ mount = ["auth/smoke/"], cn = ["smoke"] }]
}
EOF

log "helm install $RELEASE with a custodian, in namespace $NS"
helm upgrade --install "$RELEASE" "$CHART_DIR" \
  -n "$NS" \
  -f "$CI_DIR/smoke-values.yaml" \
  -f "$CI_DIR/smoke-custodian-values.yaml" \
  --set custodians.vault.address="$VAULT_ADDRESS" \
  --set-file bootstrap.hcl="$WORK/custodian.hcl"
kubectl -n "$NS" rollout status "statefulset/${RELEASE}" --timeout=300s \
  || fail "the pods with a custodian did not all turn Ready within 300s"
start_port_forward
wait_applied 4 >/dev/null

log "asserting the release has no Secret, and the pods mount only the certificates'"
helm get manifest "$RELEASE" -n "$NS" > "$WORK/manifest.yaml"
if grep -q '^kind: Secret$' "$WORK/manifest.yaml"; then
  fail "the release with badges has a Secret"
fi
MOUNTED=$(kubectl -n "$NS" get "statefulset/${RELEASE}" -o json \
  | jq -r '[.spec.template.spec.volumes[] | .secret.secretName // empty, (.projected.sources[]?.secret.name // empty)] | sort | join(" ")')
[ "$MOUNTED" = "warden-smoke-client-ca warden-tls" ] \
  || fail "the pods mount the Secrets '$MOUNTED'; expected only the listener's certificate and the client CA"
for i in 0 1 2; do
  pod_logs "$i"
  if grep -q 'signs in with the static' "$WORK/logs-$i"; then
    fail "${RELEASE}-$i warns that it signs in with a static secret"
  fi
done

vault_server() {
  kubectl -n "$VAULT_NS" exec deploy/vault -- \
    env BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=root bao "$@"
}

log "enabling the OIDC issuer: the vault server makes its keys"
ISSUER=$(curl -sSk --cert "$WORK/smoke.crt" --key "$WORK/smoke.key" \
  -H "X-Warden-Role: warden-admin" -H "Content-Type: application/json" -X POST \
  -d '{"enabled":true,"issuer_url":"https://warden.example.com"}' \
  "https://127.0.0.1:8400/v1/sys/oidc-issuer/config") \
  || fail "POST /v1/sys/oidc-issuer/config failed"
[ "$(printf '%s' "$ISSUER" | jq -r '.data.ready')" = "true" ] \
  || fail "the issuer is not ready: $ISSUER"
SIGNER=$(wcurl sys/oidc-issuer/config | jq -r '.data.signer | "\(.mode) \(.backend)"')
[ "$SIGNER" = "external_kms transit" ] \
  || fail "the issuer's keys are held by '$SIGNER'; expected an external KMS, transit"
EXPORTABLE=$(vault_server read -field=exportable transit/keys/warden-oidc-rs256 2>&1) \
  || fail "the vault server has no key warden-oidc-rs256: $EXPORTABLE"
[ "$EXPORTABLE" = "false" ] || fail "the issuer's key is exportable: $EXPORTABLE"

# The pods hold the old password when it changes, and no connection opened
# with it is left: each must read the new one to go on. A new pod also
# unseals, and signs in from nothing.
log "rotating the database password, and ending every connection made with the old one"
vault_server write -f database/rotate-role/warden-storage >"$WORK/rotate.log" 2>&1 \
  || fail "the password's rotation failed: $(cat "$WORK/rotate.log")"
ENDED=$(psql_warden "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'warden_storage'")
[ "$ENDED" -ge 1 ] || fail "no connection of warden_storage was open: the pods sign in as someone else"
# Whatever is open from here on was opened with the new password.
PODS_BACK=0
for _ in $(seq 1 60); do
  PODS_BACK=$(psql_warden "SELECT count(DISTINCT client_addr) FROM pg_stat_activity WHERE usename = 'warden_storage'")
  [ "$PODS_BACK" -lt 3 ] || break
  sleep 1
done
[ "$PODS_BACK" -eq 3 ] || fail "$PODS_BACK of the 3 pods connected with the new password within 60s"
wait_applied 4 >/dev/null

log "replacing a pod, now that the password has changed"
stop_port_forward
replace_pod "${RELEASE}-1"
kubectl -n "$NS" rollout status "statefulset/${RELEASE}" --timeout=120s \
  || fail "not every pod is Ready once the password has changed"
start_port_forward
wait_applied 4 >/dev/null

log "smoke test PASSED — no root token; block $HASH applied, then $NEW_HASH rolled out; $DECLARATIVE_COUNT declarative audit device(s); a pebbledb pod kept its data; three pods with a custodian signed with the vault server's keys, and outlived a password rotation"
