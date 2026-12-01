#!/usr/bin/env bash
# Generate a self-signed ECDSA TLS cert + matching CA bundle for the
# warden API listener and kubectl-create the Secret the chart's
# tls.existingSecret path expects. Mirrors e2e/setup.sh:34-52.
#
# SANs cover the in-cluster service DNS names the StatefulSet uses,
# plus 127.0.0.1 for the `kubectl exec` health-check poll. Self-signed,
# 1-day duration — only ever used in CI.
#
# Given a client directory, it also issues the smoke client certificate
# (CN=smoke) from the same CA into it, as smoke.crt and smoke.key, and
# creates the Secret warden-smoke-client-ca holding the CA, which the
# bootstrap block's cert mount trusts.
#
# Usage: bash tls-cert.sh <namespace> <release-name> [client-dir]
set -euo pipefail

NS="${1:?namespace required}"
RELEASE="${2:?release name required (e.g. warden)}"
CLIENT_DIR="${3:-}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

SAN="subjectAltName=DNS:${RELEASE},DNS:${RELEASE}.${NS}.svc,DNS:${RELEASE}.${NS}.svc.cluster.local,DNS:${RELEASE}-headless,DNS:${RELEASE}-headless.${NS}.svc,DNS:${RELEASE}-headless.${NS}.svc.cluster.local,DNS:*.${RELEASE}-headless.${NS}.svc.cluster.local,DNS:localhost,IP:127.0.0.1"

# CA — self-signed. It is the listener's tls_client_ca_file, which asks a
# client for a certificate without requiring one
# (tls.requireClientCert=false), and it signs the smoke client certificate.
openssl ecparam -genkey -name prime256v1 -noout -out "$TMPDIR/ca.key" 2>/dev/null
# -sha256 everywhere: LibreSSL (macOS) signs with SHA-1 by default, which Go
# refuses when it verifies a client certificate.
openssl req -x509 -new -key "$TMPDIR/ca.key" -out "$TMPDIR/ca.crt" -sha256 \
  -days 1 -subj "/CN=warden-smoke-ca/O=Warden Smoke" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

# Server cert signed by the CA.
openssl ecparam -genkey -name prime256v1 -noout -out "$TMPDIR/tls.key" 2>/dev/null
openssl req -new -key "$TMPDIR/tls.key" -out "$TMPDIR/tls.csr" \
  -subj "/CN=${RELEASE}/O=Warden Smoke" 2>/dev/null
openssl x509 -req -in "$TMPDIR/tls.csr" \
  -CA "$TMPDIR/ca.crt" -CAkey "$TMPDIR/ca.key" -CAcreateserial -sha256 \
  -out "$TMPDIR/tls.crt" -days 1 \
  -extfile <(printf '%s' "$SAN") 2>/dev/null

kubectl -n "$NS" create secret generic warden-tls \
  --from-file=tls.crt="$TMPDIR/tls.crt" \
  --from-file=tls.key="$TMPDIR/tls.key" \
  --from-file=ca.crt="$TMPDIR/ca.crt" \
  --dry-run=client -o yaml | kubectl apply -f -

if [ -n "$CLIENT_DIR" ]; then
  # Client cert, CN=smoke, signed by the same CA: the listener verifies it in
  # the handshake, and the bootstrap block's cert mount admits it.
  openssl ecparam -genkey -name prime256v1 -noout -out "$TMPDIR/smoke.key" 2>/dev/null
  openssl req -new -key "$TMPDIR/smoke.key" -out "$TMPDIR/smoke.csr" \
    -subj "/CN=smoke/O=Warden Smoke" 2>/dev/null
  openssl x509 -req -in "$TMPDIR/smoke.csr" \
    -CA "$TMPDIR/ca.crt" -CAkey "$TMPDIR/ca.key" -CAcreateserial -sha256 \
    -out "$TMPDIR/smoke.crt" -days 1 \
    -extfile <(printf 'extendedKeyUsage=clientAuth') 2>/dev/null
  cp "$TMPDIR/smoke.crt" "$TMPDIR/smoke.key" "$CLIENT_DIR/"

  kubectl -n "$NS" create secret generic warden-smoke-client-ca \
    --from-file=ca.crt="$TMPDIR/ca.crt" \
    --dry-run=client -o yaml | kubectl apply -f -
fi
