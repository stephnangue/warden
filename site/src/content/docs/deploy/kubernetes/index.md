---
title: "Deploying Warden on Kubernetes"
description: "End-to-end Kubernetes deployment: PostgreSQL, TLS, Vault Transit auto-unseal, who may operate Warden, and day-2 operations."
sidebar:
  label: Overview
updated: v0.23
---

This guide walks through installing Warden on a Kubernetes cluster using the
first-party Helm chart at [`deploy/helm/warden/`](https://github.com/stephnangue/warden/tree/main/deploy/helm/warden/).

The chart deploys a 3-replica HA cluster by default: one active leader and
two hot standbys, backed by an external PostgreSQL database, with TLS on
the API listener and auto-unseal via HashiCorp Vault Transit. Your values say who may
operate Warden, so the cluster initializes itself and mints no root token. A dev profile
(`values-dev.yaml`) shrinks the install to a single replica using a static
seal key for quick local testing on kind or minikube.

The chart itself — how to install it, every value it exposes, and what
`upgrade`, `rollback`, and `uninstall` do — is documented separately on
[The Warden Helm Chart](/deploy/kubernetes/helm/).

- [Architecture overview](#architecture-overview)
- [Prerequisites](#prerequisites)
- [Dev quickstart on kind](#dev-quickstart-on-kind)
- [Production install](#production-install)
- [PostgreSQL options](#postgresql-options)
- [Streamlined TLS with cert-manager](#streamlined-tls-with-cert-manager)
- [First start](#first-start)
- [Upgrades](#upgrades)
- [Operations](#operations)
- [Cleanup](#cleanup)
- [Troubleshooting](#troubleshooting)

---

## Architecture overview

The chart renders these objects per release:

| Object | Purpose |
|---|---|
| `StatefulSet/<release>` | Warden pods with stable per-pod DNS names. `podManagementPolicy: Parallel` — leader election is lock-based and doesn't require ordered startup. |
| `Service/<release>` (ClusterIP) | Client-facing API on port 8400. Readiness probe gates sealed/uninit pods out automatically. |
| `Service/<release>-headless` (clusterIP None, `publishNotReadyAddresses: true`) | Per-pod DNS for inter-node mTLS forwarding on 8401, and for operator access while pods are NotReady. |
| `ConfigMap/<release>-config` | HCL config files mounted at `/config`. It holds no secret: the database URL and the seal's token are `file://` references to the Secrets, which are mounted read-only. |
| `Secret/<release>-credentials` | _Only when literal credentials were passed via values_ — the chart-managed Secret used for the dev quickstart path. |
| `ServiceAccount/<release>` | `automountServiceAccountToken: false`. Warden does not call the Kubernetes API. |
| `PodDisruptionBudget/<release>` | `maxUnavailable: 1`. Bounds voluntary disruption during node drains and rolling upgrades. |

Three pods become one active leader (via a lock row in Postgres) and two
standbys. Standbys forward requests to the leader over mTLS on port 8401.
On leader failure, a standby acquires the lock within ~10s. See the
[Architecture doc](/architecture/) for the high-availability model.

---

## Prerequisites

- **Kubernetes 1.27+** — the chart depends on GA semantics of
  `publishNotReadyAddresses` on headless Services.
- **PostgreSQL** — bring your own. The chart never bundles a database.
  See [PostgreSQL options](#postgresql-options) for examples. A single pod can do
  without one: see [PebbleDB](/deploy/kubernetes/helm/#one-pod-with-no-database).
- **TLS certificate** — Warden requires TLS on the API listener. Either
  provide a Secret that holds `tls.crt`, `tls.key` and `ca.crt`, or set
  `tls.certManager.enabled=true` to have cert-manager issue and rotate it. See
  [Streamlined TLS with cert-manager](#streamlined-tls-with-cert-manager).
- **A way in for your operators** — an identity provider, such as Keycloak, Okta or
  Microsoft Entra ID: [register Warden there](/deploy/#with-your-identity-provider) first.
  Without one, they can use [a certificate](/deploy/#with-a-certificate).
- **Seal infrastructure** — for production, a Vault server with a Transit
  key configured for auto-unseal. For dev, a static seal key carried in a Secret.
- **`helm` 3.16+** and **`kubectl`** locally. See
  [Installing the chart](/deploy/kubernetes/helm/#installing-the-chart) for the OCI,
  air-gapped, and from-source paths.
- **cert-manager (optional)** — required only when `tls.certManager.enabled=true`.
  Any v1.x install works; the chart references whatever `Issuer` or
  `ClusterIssuer` you point it at.

The commands below install from the OCI registry. Substitute the local-path
form (`./deploy/helm/warden`) if you are working from a clone, and add
`--version` to pin the chart — see
[Chart version vs Warden version](/deploy/kubernetes/helm/#chart-version-vs-warden-version).

---

## Dev quickstart on kind

One Warden pod on a local kind cluster, with no database and no identity provider to set up:
it keeps its data on a volume, and a client certificate is the way in.

### 1. Create a cluster and namespace

```bash
kind create cluster --name warden
kubectl create namespace warden
```

### 2. Get the chart, and create the certificates

The dev profile is a values file inside the chart. The script creates the Secret
`warden-tls`, and in `./dev-certs` a client certificate that the profile grants
`warden-admin`:

```bash
helm pull oci://ghcr.io/stephnangue/charts/warden --version 0.4.0 --untar

curl -fsSLO https://raw.githubusercontent.com/stephnangue/warden/v0.23.0/deploy/helm/dev-certs.sh
bash dev-certs.sh warden warden ./dev-certs
```

### 3. Create the seal key

```bash
openssl rand -out seal.key 32
kubectl -n warden create secret generic warden-seal --from-file=current_key=seal.key
```

### 4. Install the chart

```bash
helm install warden ./warden -n warden \
  -f ./warden/values-dev.yaml \
  --set tls.existingSecret=warden-tls \
  --set storage.type=pebbledb \
  --set seal.static.existingSecret=warden-seal \
  --set seal.static.keyId=1

kubectl -n warden rollout status statefulset/warden
```

### 5. Use it

```bash
kubectl -n warden port-forward svc/warden 8400:8400 &

export WARDEN_ADDR=https://127.0.0.1:8400 WARDEN_CACERT=./dev-certs/ca.crt
export WARDEN_CLIENT_CERT=./dev-certs/dev-admin.crt
export WARDEN_CLIENT_KEY=./dev-certs/dev-admin.key
export WARDEN_ROLE=warden-admin

warden read sys/bootstrap
```

The certificates last 30 days. Whoever holds `dev-admin.key` administers this cluster, so
keep the dev profile for tests.

---

## Production install

### 1. Decide on auto-unseal

Use HashiCorp Vault Transit, so that the key that unseals the pods stays outside the
cluster. A static seal unseals by itself too, but it keeps its key in a Secret beside the
data it protects. Choose now: the seal of a running cluster can't be changed.

Set up a Transit key on your Vault server:

```bash
vault secrets enable transit
vault write -f transit/keys/warden-unseal

# Policy that only allows encrypt/decrypt on the unseal key:
vault policy write warden-unseal - <<'EOF'
path "transit/encrypt/warden-unseal" { capabilities = ["update"] }
path "transit/decrypt/warden-unseal" { capabilities = ["update"] }
EOF

# Long-lived periodic token (auto-renewed by Warden):
vault token create -policy=warden-unseal -period=720h -orphan \
  -display-name=warden-unseal -format=json | jq -r .auth.client_token
# Save the token — you will store it in the warden-seal-token Secret below.
```

### 2. Provision secrets

Operator-managed Secrets are referenced from values rather than baked into
the chart-rendered ConfigMap. For each, create a Secret in the warden
namespace:

```bash
kubectl -n warden create secret generic warden-db \
  --from-literal=connection_url='postgres://warden:STRONG_PASSWORD@db.internal:5432/warden?sslmode=require'

kubectl -n warden create secret generic warden-seal-token \
  --from-literal=token='hvs.SOME_VAULT_TOKEN'

kubectl -n warden create secret generic warden-tls \
  --from-file=tls.crt=./warden-tls.crt \
  --from-file=tls.key=./warden-tls.key \
  --from-file=ca.crt=./ca.crt
```

All three TLS files are needed. `ca.crt` is also the CA that the listener checks client
certificates against, and a pod doesn't start without it.

If you use [External Secrets Operator](https://external-secrets.io) or
[secrets-store-csi-driver](https://secrets-store-csi-driver.sigs.k8s.io/),
reference your synced Secret names in the values instead.

### 3. Write the values

Keep them in a file, `values.yaml`. `bootstrap.hcl` says who may operate Warden: here, the
people that your identity provider puts in the group `platform`. Put your own issuer, client
ID and group in it:

```yaml
replicaCount: 3

tls:
  existingSecret: warden-tls

storage:
  existingSecret: warden-db

seal:
  type: transit
  transit:
    address: https://vault.internal:8200
    keyName: warden-unseal
    existingSecret: warden-seal-token

bootstrap:
  hcl: |
    auth "oidc" "operators" {
      config = {
        oidc_discovery_url    = "https://login.example.com"
        client_id             = "warden"
        client_auth           = "none"
        allowed_redirect_uris = ["http://localhost/oidc/callback"]
        facts                 = { groups = "idp_groups" }
      }
    }

    group "platform-admins" {
      description = "The platform team administers Warden"
      roles       = ["warden-admin"]
      rules       = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
    }
```

This is the body of the [`bootstrap` block](/configuration/bootstrap/), without
`bootstrap { }` around it. [Set up your first server](/deploy/#3-for-a-team) has groups for
other teams, and [a mount for your pipelines](/deploy/#4-for-a-team-from-a-pipeline).

**If the block reads a file**, such as the CA of your identity provider or a client secret,
name its Secret or ConfigMap in `bootstrap.files`:

```yaml
bootstrap:
  files:
    - name: idp-ca
      configMap: idp-ca
  hcl: |
    auth "oidc" "operators" {
      config = {
        oidc_discovery_ca_pem = "file:///bootstrap/idp-ca/ca.pem"
        # … the settings above …
      }
    }
    # … the group above …
```

### 4. Install the chart

```bash
helm install warden oci://ghcr.io/stephnangue/charts/warden \
  --version 0.4.0 -n warden --create-namespace -f values.yaml
```

Then go through the [first start](#first-start).

### 5. Tune the values

The install above takes the chart's defaults for everything except storage,
seal, and TLS. The values most deployments also change — `replicaCount`,
`image.tag`, `resources`, `topologySpreadConstraints`, `tls.requireClientCert`,
and the audit destination — are documented in
[Values reference](/deploy/kubernetes/helm/#values-reference).

---

## PostgreSQL options

The chart never bundles PostgreSQL. Recommended approaches:

### Bitnami postgresql Helm chart

```bash
helm repo add bitnami https://charts.bitnami.com/bitnami
helm install warden-db bitnami/postgresql -n warden \
  --set auth.username=warden \
  --set auth.database=warden \
  --set primary.persistence.size=10Gi

# Wait for it, then capture the credentials Helm generated:
DB_PW=$(kubectl -n warden get secret warden-db-postgresql \
  -o jsonpath='{.data.password}' | base64 -d)

kubectl -n warden create secret generic warden-db \
  --from-literal=connection_url="postgres://warden:${DB_PW}@warden-db-postgresql:5432/warden?sslmode=require"
```

### CloudNativePG

```yaml
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: warden-db
  namespace: warden
spec:
  instances: 3
  storage:
    size: 20Gi
  bootstrap:
    initdb:
      database: warden
      owner: warden
```

CloudNativePG creates a Secret called `warden-db-app` containing both
`username` / `password` and a `uri` field with the full connection
string. Set `storage.existingSecret=warden-db-app` and
`storage.connectionUrlKey=uri`.

### Managed Postgres (RDS, Cloud SQL, Aiven, etc.)

Create a Secret out-of-band with the full connection URL and reference it
via `--set storage.existingSecret=<name>`. Use `sslmode=require` (or
stricter) on production databases.

---

## Streamlined TLS with cert-manager

If [cert-manager](https://cert-manager.io) is installed in the cluster,
setting `tls.certManager.enabled=true` replaces the
"openssl + `kubectl create secret`" dance with a single chart-rendered
`Certificate` resource. cert-manager issues the cert against an `Issuer`
or `ClusterIssuer` you already trust, writes the `kubernetes.io/tls`
Secret the StatefulSet mounts, and renews automatically before expiry.

`tls.existingSecret` and `tls.certManager.enabled` are mutually
exclusive — preflight rejects both.

The only required input is `tls.certManager.issuerRef.name` — the chart does
**not** create the Issuer, since that is environment policy and typically lives
in a different namespace. The rendered `Certificate`'s DNS names, duration,
renewal window, and key algorithm are covered in
[TLS values](/deploy/kubernetes/helm/#tls-tls).

In the `values.yaml` of the [production install](#3-write-the-values), replace `tls` with:

```yaml
tls:
  certManager:
    enabled: true
    issuerRef:
      name: warden-pki
      kind: ClusterIssuer
```

Use an issuer that writes `ca.crt` into the Secret, such as Vault PKI or an internal CA.

### Rotation

cert-manager rotates the Secret in place before the cert expires. Warden
does **not** hot-reload TLS, so the new cert is not picked up until the
pod restarts. Trigger a rolling restart manually after each renewal:

```bash
kubectl rollout restart statefulset/warden -n warden
```

A future Warden release may add `SIGHUP`/fsnotify-based reload; until
then this step is unavoidable.

### Pod-startup race

When `tls.certManager.enabled=true`, the Certificate and StatefulSet are
created together. cert-manager typically writes the Secret within a few
seconds for in-cluster issuers (self-signed, CA, Vault PKI), low minutes
for ACME-HTTP01. The chart's startup probe gives 150s
(`failureThreshold: 30 × periodSeconds: 5`) before declaring the pod
failed, which absorbs the race for every issuer type we've tested. If
your issuer needs longer, bump `probes.startup.failureThreshold`.

---

## First start

The pods start together. One of them initializes the cluster from `bootstrap.hcl`, and the
others join it. There is no command to run, and no root token or unseal key to store:

```bash
kubectl -n warden rollout status statefulset/warden
```

Reach the API, through your ingress or with a port-forward, and sign in:

```bash
kubectl -n warden port-forward svc/warden 8400:8400 &

export WARDEN_ADDR=https://127.0.0.1:8400 WARDEN_CACERT=./ca.crt
export WARDEN_TLS_SERVER_NAME=warden

warden login -path=operators
warden read sys/bootstrap -o json
warden status
```

Every object of `sys/bootstrap` should be `applied`. If one isn't, see
[Check it](/deploy/#check-it). `WARDEN_TLS_SERVER_NAME` is the name in the certificate, which
doesn't hold `127.0.0.1`. `warden status` names the active pod in `leader_address`.

**To change who may operate Warden**, change `bootstrap.hcl` and run `helm upgrade`. The pods
restart one at a time, and the change is complete when the last one has. If the server refuses
the new block, the first pod that restarts doesn't turn Ready, and the rollout stops there,
with the other pods still serving.

:::note[Without `bootstrap.hcl`]
The pods stay NotReady and wait for someone to call `sys/init`, which returns a root token.
This is deprecated, and v0.24.0 removes it. On a cluster that was started this way, see
[Leave the root token behind](/operate/operator-access/#leave-the-root-token-behind).
:::

---

## Upgrades

### Chart upgrades

```bash
helm upgrade warden oci://ghcr.io/stephnangue/charts/warden \
  --version <chart version> -n warden -f values.yaml
```

See [Upgrading the release](/deploy/kubernetes/helm/#upgrading-the-release) for pinning.

The StatefulSet has `checksum/config` and (when present) `checksum/credentials`
pod annotations. Any change that affects the rendered ConfigMap or
chart-managed credentials Secret triggers a rolling restart bounded by
the PDB's `maxUnavailable: 1`: one pod at a time, the leader steps down
when its pod is replaced, and a standby is promoted within ~10s. There
is no client-visible downtime as long as `replicaCount >= 2`.

### Warden binary upgrades

A new chart brings the Warden version it was released with, so the command above upgrades
both. To choose the version yourself, set `image.tag` in your values file, with its leading
`v`.

Read the release's upgrade guide first, such as
[Upgrading from v0.22.0](/upgrade/from-v0-22/): some releases change policies or the
configuration.

### Rotating the seal token (Transit auto-unseal)

Generate a new Vault token, update the operator-managed Secret, then roll
the pods so they pick up the new token:

```bash
kubectl -n warden patch secret warden-seal-token \
  -p '{"stringData":{"token":"hvs.NEW_TOKEN"}}'

kubectl -n warden rollout restart statefulset/warden
```

---

## Operations

### Forcing a leader step-down

Signed in as for the [first start](#first-start):

```bash
warden -role=warden-admin write sys/step-down
warden status        # leader_address names another pod
```

Any pod will do: a standby forwards the call to the active one. It takes `warden-admin`, or a
role whose policy grants `sudo` with `update` on `sys/step-down`. The call is audited, and it
is refused in a namespace. A standby is promoted within ~10s.

To test a failure instead, delete the active pod.

### Increasing replica count

Set `replicaCount: 5` in your values file, then:

```bash
helm upgrade warden oci://ghcr.io/stephnangue/charts/warden \
  --version 0.4.0 -n warden -f values.yaml
```

New pods join the cluster as standbys after auto-unseal. No data
migration needed — everything is in Postgres.

### When nobody can sign in

[Operator access](/operate/operator-access/) has the way back in. The change goes into
`bootstrap.hcl`.

---

## Cleanup

Tearing down a Warden install in the right order matters: the release
owns only the resources the chart rendered, while databases, TLS
Secrets, seal-token Secrets, and operator-created namespaces are
deliberately outside that scope so they survive `helm uninstall`. Deleting
them on purpose is straightforward; deleting them by accident is not
recoverable — especially the Postgres data and the seal token.

### Uninstalling the release

`helm uninstall` removes only the chart-rendered objects. The namespace,
operator-managed Secrets, and PostgreSQL are intentionally left alone — see
[Uninstalling](/deploy/kubernetes/helm/#uninstalling) for the exact inventory.

```bash
helm uninstall warden -n warden
```

Run `helm list -n warden` to confirm the release is gone. The
`warden-tls`, `warden-db`, and
`warden-seal-token` / `warden-seal` Secrets remain in the namespace.
That is intentional — reinstalling the chart against the same Postgres
and seal picks the cluster back up.

### Dev cleanup (kind quickstart)

If you followed [Dev quickstart on kind](#dev-quickstart-on-kind), the
fastest reset is to delete the entire namespace and then the kind
cluster. There is no data worth keeping.

```bash
# Drops the release-owned resources, the Secrets and the data volume.
kubectl delete namespace warden

# Delete the kind cluster itself.
kind delete cluster --name warden

# Local files generated during the walkthrough.
rm -r ./warden ./dev-certs dev-certs.sh seal.key
```

Verify nothing is left:

```bash
kind get clusters       # should not list "warden"
kubectl config current-context  # may say "current-context is not set" — expected
```

### Production cleanup

For a production deployment the safe order is: uninstall the release,
**then** decide explicitly what stays:

```bash
helm uninstall warden -n warden
```

| Resource | Delete when… | How |
|---|---|---|
| `Secret/warden-tls` | retiring the listener cert | `kubectl -n warden delete secret warden-tls` |
| `Secret/warden-db` | retiring the Postgres database | `kubectl -n warden delete secret warden-db` |
| `Secret/warden-seal-token` | tearing down the install for good. The pods can't unseal without it. A new token for the same Transit key works in its place. | `kubectl -n warden delete secret warden-seal-token` |
| PostgreSQL database / instance | tearing down the install for good | Per your Postgres provider — `helm uninstall warden-db -n warden` for Bitnami, `kubectl delete cluster.postgresql.cnpg.io warden-db -n warden` for CloudNativePG, or your managed-database console. |
| Vault Transit unseal key | tearing down the install for good. **Without this key, the data in Postgres can never be read again.** | `vault delete transit/keys/warden-unseal` |
| `Namespace/warden` | nothing else lives in this namespace | `kubectl delete namespace warden` |

If you want to redeploy later against the same data, stop after
`helm uninstall` and keep the Secrets and Postgres in place.

### Rolling back without uninstalling

To undo a chart upgrade without losing any state, use `helm rollback` — see
[Rolling back](/deploy/kubernetes/helm/#rolling-back).

---

## Troubleshooting

### Pods stuck in `Running` but never `Ready`

Check the pod logs:

```bash
kubectl -n warden logs warden-0 --tail=50
```

Common causes:
- **The configuration is refused** — the log names the line. Check `bootstrap.hcl` against
  [its reference](/configuration/bootstrap/).
- **`failed to read tls_client_ca_file`** — the TLS Secret has no `ca.crt`.
- **Postgres unreachable** — verify the connection URL secret, network
  policies, and that the database is up.
- **Sealed forever, no auto-unseal** — for Transit, check that
  `seal.transit.address` is reachable from the pod and the token Secret
  is correct. For static seal, ensure the `current_key` Secret value is
  consistent across all pods.
- **Not initialized** — the values have no `bootstrap.hcl`. Add it and run `helm upgrade`:
  see [First start](#first-start).

### Certificate errors from the CLI

Over a port-forward, the CLI connects to `127.0.0.1`, which the certificate doesn't name. Set
`WARDEN_TLS_SERVER_NAME` to a name it holds, and `WARDEN_CACERT` to the CA that signed it.

### Standby pods not forwarding writes

The distroless Warden image has no shell or DNS tools, so verify the
headless Service is resolving from an ephemeral debug pod instead:

```bash
kubectl -n warden run dns-debug --rm -it --restart=Never \
  --image=busybox:1.36 -- \
  nslookup warden-0.warden-headless.warden.svc.cluster.local
```

If DNS fails, the `publishNotReadyAddresses` and per-pod-hostname behavior
of StatefulSets may be misconfigured by a cluster-wide DNS policy.

### Debugging inside the Warden container itself

When you need to inspect state *inside* a Warden pod — config files
mounted into `/config`, the working directory, the binary's view of
the filesystem — the production `nonroot` image is intentionally too
spare to help. Every release also publishes a sibling debug variant
at the same repository with a `-debug` suffix (and a moving `debug`
tag), built from the same binary on a base that bundles a BusyBox
shell. UID, GID, entrypoint, and the `/config` mount contract are
identical, so swapping in the debug tag is a pure image change with
no other values to adjust:

```bash
helm upgrade warden oci://ghcr.io/stephnangue/charts/warden \
  --version 0.4.0 -n warden -f values.yaml \
  --set image.tag=v0.23.0-debug

kubectl -n warden exec warden-0 -- sh -c 'ls /config && id'
```

Run the same command without `image.tag` once the investigation is done. The debug variant is meant for short-lived diagnostic
windows, not steady-state operation: it carries a larger attack surface than
the production image by design.

### Chart and `helm` command failures

Preflight value errors and `helm test` failures are covered in
[Troubleshooting the chart](/deploy/kubernetes/helm/#troubleshooting-the-chart).
