---
title: "Upgrading from v0.22.0"
description: "What to check and change when moving off v0.22.0 — policies where a deny is final, warden_role with its namespace, oidc tickets bound to a key, auto_auth_path in a new place, the Postgres lock table, and leaving the root token behind."
added: v0.23
---

Three changes since **v0.22.0** are breaking: how policies combine, what `warden_role`
says, and `oidc` tickets that are bound to a key. The first deserves the most care. Some
policies refuse more after the upgrade, **two shapes allow more than before**, and one
answers every request with `500`. A script below finds the policies to review.

v0.23.0 also deprecates the root token and the Shamir seal, which
[v0.24.0 removes](#5-leave-the-root-token-and-the-shamir-seal-behind).

The order that works:

1. [Prepare](#before-you-upgrade-on-v0220), while the cluster runs v0.22.0.
2. [Upgrade the nodes](#upgrade-the-nodes), the active one last.
3. Sign in again, then change the [policies](#1-policies-a-deny-is-final-and-a-condition-gates-its-own-stanza) and the rest.

## Before you upgrade (on v0.22.0)

The commands use `jq`. Run them with the root token, or signed in under `warden-admin`.

**1. Upgrade the CLI first.** The v0.23.0 CLI works with a v0.22.0 server, sign-in included.
The older one can't sign in to a v0.23.0 server. See [Install](/install/).

**2. Check two settings of the Postgres storage.** Skip this if your configuration sets
neither:

```bash
grep -nE 'ha_table|ha_enabled' /etc/warden/*.hcl
```

- **`ha_table`** was ignored: every cluster locked in `warden_ha_locks`. v0.23.0 reads it.
  If it names another table, remove it before you upgrade. Otherwise old and new nodes lock
  in different tables, and **two nodes are active at once on one database**. To use your own
  table name, stop every node before you start any on v0.23.0.
- **`ha_enabled`** takes any boolean. A value such as `"1"` or `"True"` used to leave HA off,
  and now turns it on. A value that isn't a boolean stops the start.

**3. Find the policies to review.** This saves each policy that denies or has a condition,
in every namespace, and asks a throwaway v0.23.0 server whether it accepts it. Start that
server and sign in to it, beside your own session:

```bash
docker run --rm -d --name warden-check -p 127.0.0.1:8410:8410 \
  ghcr.io/stephnangue/warden:v0.23.0 -dev -dev-listen-address=0.0.0.0:8410

env -u WARDEN_TOKEN -u WARDEN_ROLE WARDEN_ADDR=http://127.0.0.1:8410 \
  WARDEN_SESSION_DIR="$PWD/check-session" warden login
```

Save this as `find-policies.sh`, and run `bash find-policies.sh` in the same directory:

```bash
#!/usr/bin/env bash
mkdir -p v022-policies
check() {
  env -u WARDEN_TOKEN -u WARDEN_ROLE WARDEN_ADDR=http://127.0.0.1:8410 \
    WARDEN_SESSION_DIR="$PWD/check-session" warden "$@"
}

{ echo root; warden namespace list -recursive -o json | jq -r '.[].path'; } | while read -r ns; do
  path=${ns%/}; [ "$path" = root ] && path=""
  for type in cbp mcp; do
    warden -n "$path" policy list -type "$type" -o json </dev/null | jq -r '.[]' | while read -r name; do
      file="v022-policies/$(echo "${ns%/}" | tr / _)-$type-$name.hcl"
      warden -n "$path" policy read -type "$type" "$name" -o json </dev/null | jq -r .policy > "$file"
      if ! grep -Eq '"deny"|denied|condition' "$file"; then rm "$file"; continue; fi
      if error=$(check policy write -type "$type" "check-$type" "$file" </dev/null 2>&1); then
        echo "review  $file"
      else
        echo "BROKEN  $file"; echo "$error" | sed 's/^/        /'
      fi
    done
  done
done
```

```
BROKEN  v022-policies/root-cbp-payments.hcl
        …condition does not compile: ERROR: <input>:1:1: undeclared reference to 'agnt' (did you mean 'agent'?)
review  v022-policies/root-cbp-hr.hcl
review  v022-policies/team-a-mcp-github-tools.hcl
```

- **Fix each `BROKEN` one now.** v0.22.0 stored a deny whose condition doesn't compile, and
  said nothing. On v0.23.0, every request under a role that names this policy answers `500`.
  On v0.22.0 the condition has no effect, so correcting it changes nothing yet.
- **Read each `review` one** with [§1](#1-policies-a-deny-is-final-and-a-condition-gates-its-own-stanza)
  beside you, and prepare the new text. **Write the new text after the upgrade, not before**:
  v0.22.0 drops a deny's condition, so a deny that carries its exception refuses everything
  there.
- **A deny with a condition that must keep refusing every time**: delete the condition now.
  v0.22.0 never used it, and on v0.23.0 it would let some requests through.

Then stop the throwaway server: `docker stop warden-check`, and `rm -r check-session`.

**4. List what reads `warden_role` upstream.** AWS trust policies and bucket or key policies,
GCP attribute conditions and `principalSet` bindings, Vault `jwt` roles, and Kubernetes
mappings. The value changes from `<role>` to `<namespace ID>/<role>` (§2). Have each rule
accept **both** values before the upgrade.

**5. Find what presents a ticket without the CLI**: an MCP client with a `wdt.` value in a
header, or a script that uses `warden print token`. Each needs a mount of its own (§3).

**6. List the namespaces that set `auto_auth_path`.** The setting moves by itself (§4). Keep
the list, to check the result and to go back if you have to:

```bash
warden namespace list -recursive -o json | jq -r \
  '.[] | select(.custom_metadata.auto_auth_path) | "\(.path) \(.custom_metadata.auto_auth_path)"' \
  | tee v022-auto-auth-paths.txt
```

**7. Take a storage snapshot.** On PostgreSQL:

```bash
pg_dump "$WARDEN_PG_CONNECTION_URL" --table=warden_kv_store \
  --format=custom --file=warden-v0.22.0.dump
```

A restore needs the same seal.

## Upgrade the nodes

**Upgrade every standby first, and the active node last.** `warden status` says which is
which, in `is_leader`. When the active node stops, an upgraded standby takes over, in about a
second if it stops cleanly. [Run a cluster](/operate/cluster/#restart-or-upgrade-the-nodes)
has the steps. Finish the rollout before you use any new setting: a v0.22.0 node
drops `mfa_options` and `key_proof_only` when it writes the mount or the role.

**On Kubernetes**, the chart is 0.4.0, and it replaces the pods one at a time. It needs a
v0.23.0 image. Pass your values file:

```bash
helm upgrade warden oci://ghcr.io/stephnangue/charts/warden \
  --version 0.4.0 -n warden -f your-values.yaml
```

:::caution[`--reuse-values` fails from an older chart]
It keeps the old chart's defaults, which lack the new settings, so Helm stops on
`nil pointer evaluating interface {}.hcl` and changes nothing. Use `-f`, or
`--reset-then-reuse-values` with Helm 3.14 or later.
:::

**Then sign in again**, every operator once:

```bash
warden login -force
```

`-force` matters. A ticket from before the upgrade stays valid until it expires, so plain
`warden login` keeps it, but it is bound to no key, and `warden-admin`,
`warden-provider-admin` and `warden-security-admin` refuse it.

## 1. Policies: a deny is final, and a condition gates its own stanza

Three rules changed:

- **A deny applies on every path it matches.** A more specific grant no longer beats it.
- **A condition gates only the stanza it is in**, in a deny too, where it used to be dropped.
- **What an MCP `denied` list names is denied**, whatever other contracts on the request
  allow.

What that does to the policies people write:

| You wrote | v0.22.0 | v0.23.0 |
|---|---|---|
| `deny` on a tree, and a grant on one path in it | the path is allowed | **refused**: write the exception as a condition, below |
| a team's grant on `team-a/*`, and a guardrail that denies `+/prod/*` | `team-a/prod` is allowed | **refused**, as the guardrail says |
| that guardrail, and a break-glass role with an exact grant | the role is allowed | **refused**: write the exception as a condition, below |
| `deny` with a condition, such as `request.data.amount > 1000` | refused every time | ⚠️ **allowed when the condition doesn't hold**: 500 goes through. 5000 is refused, and so is a request whose amount is missing or isn't a number |
| a conditional `delete` beside an unconditional `read` on one path | the condition is ignored | **enforced** |
| `sudo` under a condition, beside an unconditional stanza | the condition is ignored | **enforced** |
| an MCP contract that denies `create_*`, and another on the same role that allows it | `create_*` is allowed | **refused**, and hidden from `tools/list` |
| an open MCP contract, and an organization-wide `denied` list | the list is not enforced | **enforced** |
| an open MCP contract, and a narrower stanza with only `denied` lists | every call on the narrower path is refused | ⚠️ **only what the list names is refused** |
| an MCP stanza with only `denied` lists, and no other contract | `initialize` is allowed, calls are refused | **everything is refused** |

The script finds all of these but one: two policies on the same role, one with a condition
and one without, on the same path. It saves the one with the condition, so check which roles
carry it and what else they carry.

**A deny with an exception.** On v0.22.0, a second stanza granted the exception back. Now the
deny carries it, and a grant still has to allow it:

```hcl
path "files/role/+/gateway/hr/*" {
  capabilities = ["deny"]
  condition    = "!request.path.endsWith('/gateway/hr/handbook')"
}

path "files/role/+/gateway/hr/handbook" {
  capabilities = ["read"]
}
```

Between the upgrade and this write, `handbook` is refused.

**A guardrail with a break-glass group:**

```hcl
path "files/role/+/gateway/prod/*" {
  capabilities = ["deny"]
  condition    = "!('break-glass' in agent.groups)"
}
```

Check the paths of your denies while you are there. A deny on a path that no request matches
protects nothing, and a gateway URL has two spellings: with the role in it, and without. See
[Gateway paths](/identity/policies/#gateway-paths).

**A read-only MCP contract beside a writer's.** An `allowed` list already refuses what it
doesn't name, so drop the `denied` list that now blocks the writer:

```diff
 path "github-mcp/role/+/gateway*" {
   tools {
     allowed = ["get_*", "list_*"]
-    denied  = ["create_*", "delete_*"]
   }
 }
```

Write the texts you prepared:

```bash
warden policy write hr hr.hcl
warden policy write -type mcp github-tools github-tools.hcl
```

**Find what a deny stops now.** The audit log names the policy that refused:

```bash
jq -r 'select(.auth.policy_results.denying_policy)
       | "\(.auth.policy_results.denying_policy)  \(.request.operation)  \(.request.path)"' \
  /var/log/warden/audit.log | sort | uniq -c | sort -rn
```

For MCP calls it is `auth.policy_results.mcp_decision.policy_name`. See
[Policies](/identity/policies/) and [CEL conditions](/identity/cel-conditions/).

## 2. `warden_role` names its namespace

In the assertions Warden signs, and in the AWS session tag, `warden_role` is now
`<namespace ID>/<role>`. Two namespaces can each have a role `deploy`, and an upstream can
tell them apart. The root namespace's ID is `root`, and the others' are in the list:

```bash
warden namespace list -recursive -o json | jq -r '.[] | "\(.id)  \(.path)"'
```

So a role `deploy` in root becomes `root/deploy`. In an AWS trust policy:

```diff
 "StringEquals": {
-  "aws:RequestTag/warden_role": ["deploy", "root/deploy"]
+  "aws:RequestTag/warden_role": "root/deploy"
 }
```

The first line is what step 4 asked for: both values, so that nothing stops during the
rollout. Remove the old value once every node runs v0.23.0. The same goes for
`aws:PrincipalTag/warden_role`, for `attribute.warden_role` in GCP, for `bound_claims` in
Vault, and for Kubernetes mappings. See [Assertion claims](/federation/assertion-claims/).

## 3. `oidc` mounts bind their tickets to a key

`warden login` now makes a key for each sign-in and signs every request with it, so a copied
ticket is refused without its key. Every `oidc` mount does this, the ones you already have
included, and a sign-in that offers no key is refused. People need the v0.23.0 CLI, and
nothing else.

A client that presents a ticket **itself** can't sign. Give such clients a mount of their own,
and keep the binding on the one that operators use:

```bash
warden auth enable oidc -path=oidc-clients

warden write auth/oidc-clients/config '{
  "oidc_discovery_url": "https://login.example.com",
  "client_id": "warden",
  "client_auth": "none",
  "allowed_redirect_uris": ["http://localhost/oidc/callback"],
  "facts": { "groups": "idp_groups" },
  "dpop_enabled": false
}'
```

Then name `auth/oidc-clients/` in the rules of the groups these people need. A ticket from it
is refused `warden-admin`, `warden-provider-admin` and `warden-security-admin`.
`warden-viewer` takes it.

## 4. A namespace's `auto_auth_path` is in `sys/identity/config`

It used to be a key of the namespace's `custom_metadata`. The first upgraded node that becomes
active moves it, for each namespace whose value names a valid auth mount. Run the command of
step 6 again: what it still prints was **not** moved. `warden namespace read <path>` says why.

Set it from inside the namespace from now on:

```bash
warden -n team-a identity config write -auto-auth-path=auth/ci/
```

A namespace write that puts it in `custom_metadata` is refused with `400`, so change the
scripts that do. The setting now follows the mount, not its path: set it again after you
disable and enable a mount.

## 5. Leave the root token and the Shamir seal behind

Both still work in v0.23.0, and warn. v0.24.0 removes them.

- **Manual initialization and the root token it mints.** Declare a
  [`bootstrap` block](/configuration/bootstrap/), sign in through it, then revoke the token:
  [Operator access](/operate/operator-access/#leave-the-root-token-behind) has the steps. Give
  the block's mount a name that isn't taken. It never takes over a mount made through the API.
- **The Shamir seal**, which a server uses when its configuration has no `seal` stanza. Warden
  has no unseal call, so such a server stays sealed after its first restart. The seal of a
  running cluster can't be changed: set up a new cluster with a
  [seal that unseals by itself](/configuration/seal/).

## Going back to v0.22.0

It works on the same database, with every node stopped first:

1. Stop every node.
2. Start them on v0.22.0 **with your old configuration file**. v0.22.0 doesn't know the
   `bootstrap` block, nor `env://` and `file://` in `connection_url`.
3. Write `auto_auth_path` back into the `custom_metadata` of each namespace of
   `v022-auto-auth-paths.txt`. Until then, callers that present their own token or certificate
   are refused there.
4. Put the old text of your policies back. v0.22.0 drops a deny's condition, and may not load
   a condition written for v0.23.0.
5. Put the old `warden_role` values back upstream.

```bash
warden namespace update team-a -json '{
  "custom_metadata": { "auto_auth_path": "auth/ci/" }
}'
```

An update replaces `custom_metadata` whole, so name its other keys too. A root token you
revoked stays revoked: make sure that an operator can sign in another way.

On Kubernetes, steps 1 and 2 are:

```bash
kubectl -n warden scale statefulset/warden --replicas=0
kubectl -n warden wait --for=delete pod -l app.kubernetes.io/name=warden --timeout=2m
helm rollback warden <revision> -n warden
```

## Behavior changes that need no migration

- **Reserved names.** `auth`, `sys`, `role` and `gateway` can't be used in new namespace
  paths, nor `role` and `gateway` as names of new roles. Existing ones still load, but replace
  a namespace or role named exactly `gateway`: its gateway paths never routed correctly.
- **Namespaces.** Creating one takes the `create` capability and updating one takes `update`;
  a policy that grants one no longer does both. Creating one that exists answers `409`, and
  updating one that doesn't answers `404`.
- **Warnings in responses.** A response that carries warnings is `{"data", "warnings"}`, never
  an empty `204`, and the CLI prints them on stderr. Check the scripts that read raw responses.
- **Request bodies are read one way.** A JSON body that repeats a key, an empty or malformed
  `Content-Type` with a body, and a forwarded request with one field in both its URL and its
  body answer `400`.
- **Method override headers are stripped** by every provider. A client that relies on one has
  to send the method itself.
- **Seal credentials are read more strictly.** A relative `file://` path, an empty variable or
  an empty file stops the start, and the message names it. Run
  `warden server --config=warden.hcl -validate-config` with the new binary before you restart.
- **`warden whoami` is refused in the namespaces you already have**, until you add this to
  their `default-cbp`:

  ```hcl
  path "sys/introspect/self" {
    capabilities = ["read"]
  }
  ```

- **`grant=id_jag` sources.** A source with `client_auth=none` can't mint any more: set a
  client authentication. An `agent_identity` subject goes out as an ID token, so the identity
  provider must accept it as one.
- **GitLab.** A spec that gives its `access_level` as a word, such as `maintainer`, gets that
  level from its next mint on, where it always got `developer`. A rotated source token now
  always expires. `/api/graphql` takes only a JSON `POST` with a string `query`, and a `POST`
  body needs a `Content-Type`. See [GitLab](/provider-backends/gitlab/).
- **Numbers keep their digits.** A `project_id` of `1000000` was stored as `1e+06`. It stays
  so until you write its source, spec or namespace again.
- **An audit file can pass `rotate_size`** by one batch of entries.
- **`auth_time` is recorded only when the ID token carries it.**
- **New auth mounts have accessors `auth_<type>_<hex>`.** Existing accessors are kept.
- **Seeded skills are not refreshed.** Take the v0.23.0 text from a throwaway server, as in
  step 3, and update yours. The body is what `-raw` prints:

  ```bash
  ref() {
    env -u WARDEN_TOKEN -u WARDEN_ROLE WARDEN_ADDR=http://127.0.0.1:8410 \
      WARDEN_SESSION_DIR="$PWD/check-session" warden "$@"
  }
  ref provider enable gitlab
  ref skill read troubleshooting -raw > troubleshooting.md
  ref skill read gitlab -raw > gitlab.md

  warden skill update troubleshooting -body-file troubleshooting.md
  warden skill update gitlab -body-file gitlab.md
  ```

- **The Go client** is a module of its own, `github.com/stephnangue/warden/api`.
  `Sys().ClaimAlias` takes `force`, and an empty `UpdateNamespaceInput.CustomMetadata` clears
  the metadata.
