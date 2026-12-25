---
title: "Vault"
description: "Proxy HashiCorp Vault or OpenBao through Warden: federate the caller's identity into a short-lived Vault token, so no AppRole secret lives in Warden."
---

The Vault provider enables proxied access to HashiCorp Vault (or OpenBao) through Warden. It intercepts client requests, injects a short-lived Vault token minted from a credential spec, and forwards the request to the target Vault instance. This allows Warden to broker Vault access without distributing long-lived credentials to clients.

## How a request flows

The credential reaching Vault is always a **short-lived Vault token**. The question is what
Warden authenticates with to get one.

The recommended setup stores nothing: Warden logs in to Vault with a signed assertion
describing the caller.

<p align="center"><img alt="An agent presents the user's ID token and its own identity to Warden, which builds an assertion carrying user and agent claims, has an external KMS sign it, logs in at the OpenBao or Vault token endpoint to obtain a short-lived vault token, and injects that token to the OpenBao or Vault API" src="/images/warden-prov-vault-fed.png" width="860"></p>

1. The user authenticates and the agent holds their ID token.
2. The agent calls Warden presenting both credentials and asserting a role.
3. Warden builds the assertion the spec calls for and sends it to an **external KMS**
   unsigned.
4. The KMS returns it signed. No signing key lives in Warden.
5. Warden logs in at Vault's **JWT auth** endpoint with that assertion…
6. …receiving a short-lived Vault token whose policies come from the JWT role.
7. Warden injects it as `X-Vault-Token` and forwards.

The KMS leg is optional, and **recommended in production**: with a
[`signer` stanza](/configuration/signer/) configured Warden holds no key material at all;
omit it and the issuer signs with a locally held key instead. The login at Vault is
identical either way.

Because the assertion carries the caller's claims, a **templated Vault policy** can scope
what the token may do per user or per team — one role serving everyone without a per-user
role explosion. When a spec discloses the user, the assertion is an RFC 8693 delegation
token: `sub` is the user, qualified by `warden_namespace`, and the agent is in `act` — see
[Assertion claims](/federation/assertion-claims/#an-agent-acting-for-a-user). That is the same mechanism the
[credential-chaining](/federation/credential-chaining/) flows rely on, here applied to the
proxied API itself.

:::note[Steps 3–6 run only on a cache miss]
Warden caches the minted token, so most requests skip from step 2 to step 7. The entry is
keyed by namespace, the agent's token id and the spec name — plus the user's token id when
the mount carries a user — and lives for the shorter of the token's own TTL and the session.
:::

### When you must store an AppRole

<p align="center"><img alt="Warden reads the AppRole credentials from its encrypted storage, logs in at the OpenBao or Vault token endpoint for a short-lived vault token, and injects that token to the OpenBao or Vault API" src="/images/warden-prov-vault-static-sts.png" width="860"></p>

Steps 3 and 4 become a storage read of the AppRole `role_id` and `secret_id`, and step 5 is
an AppRole login rather than a JWT one. The token Warden injects is short-lived either way
— what differs is whether a long-lived `secret_id` sits in Warden's storage.

## Credential modes

| Mode | Supported | How |
|---|---|---|
| **Keyless federation** ✅ *recommended* | Yes | `auth_method=oidc_federation` with `jwt_role`; nothing stored, and the assertion can scope a templated policy |
| **Stored root → short-lived mint** | Yes | `auth_method=approle`; `role_id` and `secret_id` in Warden storage |
| **Static inline** | No | The Vault token is always minted |
| **Delegated user token** | No | The token is minted for the JWT role, not forwarded from the user |

See the [Vault credential driver](/credential-drivers/vault/) for every source and spec key
— including `transit_signer`, which serves a signing capability rather than a secret.

## Prerequisites

- HashiCorp Vault running and unsealed
- Vault CLI (to set up the JWT auth role, or the AppRole on the stored path)
- OpenSSL (for generating certificates)

:::note[New to Warden?]
Follow [Local dev setup](/provider-backends/local-dev-setup/) to start a local dev environment (Ory Hydra + a Warden dev server) before Step 1.
:::

## Step 1: Create an AppRole in Vault

This step is for the stored path only ([Option B](#option-b-approle-stored-in-warden)). On
the keyless path Warden needs no AppRole — skip to Step 2 and set up the JWT role in
[Option A](#option-a-keyless-federation-recommended). The policy below still shows what the
JWT role's token needs.

Create a dedicated AppRole for Warden with policies that grant access to the secrets engines it needs.

### Create a Vault Policy

```bash
vault policy write warden-source - <<EOF
# KV v2 read access
path "secret/data/*" {
  capabilities = ["read"]
}

# Database credential generation
path "database/creds/*" {
  capabilities = ["read"]
}

# AWS credential generation
path "aws/creds/*" {
  capabilities = ["read", "create", "update"]
}

# Token creation via roles
path "auth/token/create/*" {
  capabilities = ["create", "update"]
}

# Lease revocation
path "sys/leases/revoke" {
  capabilities = ["update"]
}

# Token revocation via accessor
path "auth/token/revoke-accessor" {
  capabilities = ["update"]
}

path "auth/warden_approle/role/warden-source" {
  capabilities = ["read"]
}

# Self-manage secret_id for rotation
path "auth/warden_approle/role/warden-source/secret-id" {
  capabilities = ["create", "update"]
}
path "auth/warden_approle/role/warden-source/secret-id-accessor/destroy" {
  capabilities = ["update"]
}
EOF
```

### Enable AppRole and Create the Role

```bash
# Enable AppRole auth at a custom mount
vault auth enable -path=warden_approle approle

# Create the role
vault write auth/warden_approle/role/warden-source \
  token_policies="warden-source" \
  token_ttl=1h \
  token_max_ttl=4h \
  secret_id_num_uses=0 \
  secret_id_ttl=0
```

### Create Token Roles

Warden mints child Vault tokens via [token roles](https://developer.hashicorp.com/vault/docs/auth/token#token-roles). Create the roles referenced by the credential specs in Step 5:

```bash
# Read-only token role (used by the vault-reader cred spec)
vault write auth/token/roles/reader \
  allowed_policies="warden-source" \
  orphan=true \
  token_period=1h \
  renewable=true

# Elevated token role (used by the vault-admin cred spec)
vault write auth/token/roles/admin \
  allowed_policies="warden-source" \
  orphan=true \
  token_period=4h \
  renewable=true
```

### Generate Credentials

```bash
# Get the role_id (static, does not change)
vault read auth/warden_approle/role/warden-source/role-id

# Generate a secret_id (Warden will rotate this automatically)
vault write -f auth/warden_approle/role/warden-source/secret-id
```

Save the `role_id`, `secret_id`, and `secret_id_accessor` from the output.

## Step 2: Configure Cert Auth

Set up a TLS certificate auth method. This uses the same CA that signed the client certificate generated in the Prerequisites.

> **Set this up before configuring the provider.** The provider resolves
> `auto_auth_path` per request — writing the config only checks that it is
> non-empty, not that the mount exists — so a gateway call fails with `no auth
> mount registered ... for implicit auth` if the referenced auth mount isn't
> there yet.

```bash
# Enable cert auth
warden auth enable cert

# Configure with the CA that signs client certificates
warden write auth/cert/config trusted_ca_pem=@$CERT_DIR/ca.pem
```

## Step 3: Mount and Configure the Provider

Enable the Vault provider at a path of your choice:

```bash
warden provider enable vault
```

To mount at a custom path:

```bash
warden provider enable -path=vault-prod vault
```

Verify the provider is enabled:

```bash
warden provider list
```

Configure the provider with the Vault server address and the cert auth mount from Step 2. `auto_auth_path` must be in the same write as the settings it goes with: a write that leaves the mount without one is refused, and a refused write changes nothing.

```bash
warden write vault/config <<EOF
{
  "vault_address": "http://127.0.0.1:8200",
  "auto_auth_path": "auth/cert/",
  "timeout": "30s",
  "max_body_size": 10485760
}
EOF
```

See [Provider configuration](/provider-backends/configuration/) for the full list of common config fields (`proxy_domains`, `timeout`, `tls_skip_verify`, `ca_data`, and more).

Verify:

```bash
warden read vault/config
```

## Step 4: Create a Role and Grant It

A [role](/identity/roles/) binds the credential spec and policy, and `provider_path` names the provider mount it is used with. Create it after the provider has its `auto_auth_path`; until then, agents cannot find the role through discovery. The spec and policy come in the next steps, so the write warns that they do not exist yet:

```bash
warden role create vault-user -json '{
  "policies": ["vault-access"],
  "cred_spec_name": "vault-reader",
  "provider_path": "vault/"
}'
```

Nobody holds the role yet. A virtual [group](/identity/groups/) grants it to the certificates the mount admits whose common name matches:

```bash
warden identity group create vault-user-agents -json '{
  "type": "virtual",
  "roles": ["vault-user"],
  "rules": [
    { "mount": ["auth/cert/"], "cn": ["agent-*"] }
  ]
}'
```

:::caution[In production, register the agent]
The group above grants the role to every certificate its `cn` pattern matches: fine for trying the provider, not for production. In production, register each agent: create an [entity](/identity/entities/) for it, have its team [sponsor](/identity/sponsors/) it, and grant the role through a [static group](/identity/groups/) that lists the entity. Mark the role `governed_only` so no virtual group can grant it. Claim the agent's native identity last ([Rolling out](/identity/entities/#rolling-out)); [Governing an agent](/tutorials/identity/govern-an-agent/) walks through it.
:::

The `cn` selector supports glob patterns. The client certificate generated in the Prerequisites has CN `agent-quickstart`, which matches `agent-*`. You can also match on other certificate fields; see [Grant the role with a group](/auth-methods/cert/#step-4-grant-the-role-with-a-group) for the full set of fields.

## Step 5: Create a Credential Source and Specs

### Option A: Keyless federation (recommended)

The flow in the first diagram. Warden holds no Vault credential: it logs in at Vault's JWT
auth mount with a signed assertion describing the caller, so there is no `secret_id` to
store or rotate. A federated source takes **no `rotation_period`** — there is nothing to
rotate.

On the Vault side, enable JWT auth, point it at Warden's issuer, and create a role whose
policy may be templated on the assertion's claims. See
[Keyless credentials](/federation/keyless-credentials/).

```bash
vault auth enable jwt
vault write auth/jwt/config \
  jwks_url="https://warden.example.com/oidc/jwks" \
  bound_issuer="https://warden.example.com"

vault write auth/jwt/role/warden-agents - <<'EOF'
{
  "role_type": "jwt",
  "user_claim": "sub",
  "bound_audiences": ["https://vault.example.com"],
  "bound_claims_type": "glob",
  "bound_claims": {
    "sub": "wid:<namespaceID>:*"
  },
  "token_policies": ["warden-source"]
}
EOF
```

The `sub` glob admits every agent of one Warden namespace, whose subject is
`wid:<namespaceID>:<mountAccessor>:<principalID>`. A spec that sets
`assertion_user_claims` mints a delegation token instead, whose `sub` is the user's own id:
give it a JWT role of its own with `user_claim` `sub` and
`bound_claims` `{"warden_namespace": "root"}` (or the namespace path), since its `sub` no
longer matches the agents' pattern. `warden cred source keyless-plan` prints these
commands, filled in, for an existing AppRole source.

```bash
warden cred source create vault-prod -json '{
  "type": "hvault",
  "config": {
    "vault_address": "https://vault.example.com:8200",
    "auth_method": "oidc_federation",
    "jwt_role": "warden-agents",
    "jwt_mount": "jwt",
    "audience": "https://vault.example.com"
  }
}'

warden cred spec create vault-reader -json '{
  "source": "vault-prod",
  "min_ttl": 3600,
  "max_ttl": 14400,
  "config": {
    "mint_method": "vault_token",
    "subject_token_source": "warden_identity",
    "ttl": "1h"
  }
}'
```

`jwt_role` names the Vault JWT-auth role the assertion logs in as, and `jwt_mount` defaults
to `jwt`. A spec on a federated source **must** set `subject_token_source`.

Note there is **no `token_role`** here. On the AppRole path Warden logs in as itself and
then creates a *child* token through a token role; on the federation path the token the JWT
login returns **is** the credential, so naming a role is rejected: *"'token_role' is not
used when 'subject_token_source' is set"*. What the token may do comes from the Vault JWT
role named by `jwt_role` instead — which is where a templated policy would live.

### Option B: AppRole stored in Warden

The credential source tells Warden how to authenticate to Vault using the AppRole created in Step 1.

```bash
warden cred source create vault-prod \
  -type hvault \
  -rotation-period 24h \
  -config vault_address=http://127.0.0.1:8200 \
  -config auth_method=approle \
  -config role_id=<role-id> \
  -config secret_id=<secret-id> \
  -config secret_id_accessor=<accessor> \
  -config approle_mount=warden_approle \
  -config role_name=warden-source
```

For Vault Enterprise/HCP Vault with namespaces or OpenBao, add `vault_namespace` to scope all Warden API calls (AppRole auth, credential minting) to that namespace:

```bash
warden cred source create vault-prod \
  -type hvault \
  -rotation-period 24h \
  -config vault_address=https://vault.example.com:8200 \
  -config auth_method=approle \
  -config role_id=<role-id> \
  -config secret_id=<secret-id> \
  -config secret_id_accessor=<accessor> \
  -config approle_mount=warden_approle \
  -config role_name=warden-source \
  -config vault_namespace=admin/team-a
```

The `-rotation-period` controls how often Warden rotates the AppRole `secret_id`. During rotation, Warden generates a new `secret_id`, verifies it works, persists the new config, then destroys the old one. Both credentials remain valid during the transition — there is no downtime.

Set to `0` to disable rotation (not recommended for production).

Verify:

```bash
warden cred source read vault-prod
```

The Vault provider gateway requires a credential spec of type `vault_token`. Warden mints child Vault tokens via token roles and injects them into proxied requests.

```bash
# Read-only Vault token
warden cred spec create vault-reader \
  -source vault-prod \
  -config mint_method=vault_token \
  -config token_role=reader \
  -min-ttl 600s \
  -max-ttl 2h

# Admin Vault token with custom TTL
warden cred spec create vault-admin \
  -source vault-prod \
  -config mint_method=vault_token \
  -config token_role=admin \
  -config ttl=4h \
  -min-ttl 1h \
  -max-ttl 8h
```

## Step 6: Create a Policy

Create a policy that grants access to the Vault provider gateway. Note that this policy is intentionally coarse-grained for simplicity, but it can be made much more fine-grained to restrict access to specific paths or capabilities as needed:

The clients in this guide name the role in the URL (`/v1/vault/role/<role>/gateway`), so the policy grants that path:

```bash
warden policy write vault-access - <<EOF
path "vault/role/+/gateway*" {
  capabilities = ["read", "create", "update", "delete", "patch"]
}
EOF
```

A client that leaves the role out of the URL (`/v1/vault/gateway`, with the role in `X-Warden-Role` or the provider's `default_role`) reaches `vault/gateway*` instead; grant that path too if you use that form:

```bash
warden policy write vault-access - <<EOF
path "vault/role/+/gateway*" {
  capabilities = ["read", "create", "update", "delete", "patch"]
}
path "vault/gateway*" {
  capabilities = ["read", "create", "update", "delete", "patch"]
}
EOF
```

For tighter control, add runtime conditions to protect sensitive Vault paths. For example, restrict secret deletion to trusted networks during business hours while leaving read access unconditional:

```bash
warden policy write vault-prod-restricted - <<EOF
path "vault/role/+/gateway/secret/data/*" {
  capabilities = ["delete"]
  condition = <<-CEL
    cidrContains("10.0.0.0/8", request.client_ip) &&
    now.getHours("UTC") >= 8 && now.getHours("UTC") < 18 &&
    now.getDayOfWeek("UTC") in [1, 2, 3, 4, 5]
  CEL
}

# The same path again, for what needs no condition there.
path "vault/role/+/gateway/secret/data/*" {
  capabilities = ["read", "create", "update", "patch"]
}

path "vault/role/+/gateway*" {
  capabilities = ["read", "create", "update", "patch"]
}
EOF
```

The second stanza is needed because [the most specific path decides](/identity/policies/#path-matching): without it, the role could only delete there. A condition gates only its own stanza.

The `condition` is a [CEL](https://cel.dev) expression (see [CEL conditions](/identity/cel-conditions/)): `cidrContains` restricts by network and `now.getHours`/`now.getDayOfWeek` by time of day and weekday. It must evaluate to `true` for the rule to apply, and fails closed.

Verify:

```bash
warden policy read vault-access
```

## Step 7: Make Requests with Client Certificates

No login step is required. The client certificate is presented during the TLS handshake and Warden performs implicit authentication on every call — no session token to manage.

The URL pattern includes the role name: `/v1/vault/role/{role}/gateway/{vault-api-path}`

### Using curl

```bash
VAULT_ENDPOINT="https://127.0.0.1:8400/v1/vault/role/vault-user/gateway"

# Read a secret
curl --cert $CERT_DIR/client.pem --key $CERT_DIR/client.key --cacert $CERT_DIR/ca.pem \
    "${VAULT_ENDPOINT}/secret/data/myapp"

# List secrets
curl --cert $CERT_DIR/client.pem --key $CERT_DIR/client.key --cacert $CERT_DIR/ca.pem \
    "${VAULT_ENDPOINT}/secret/metadata/?list=true"
```

### Using the Vault CLI

Set the gateway as the Vault address and configure the client certificate:

```bash
export VAULT_ADDR=https://127.0.0.1:8400/v1/vault/role/vault-user/gateway
export VAULT_CACERT=$PWD/$CERT_DIR/ca.pem
export VAULT_CLIENT_CERT=$PWD/$CERT_DIR/client.pem
export VAULT_CLIENT_KEY=$PWD/$CERT_DIR/client.key

# Read a KV secret
vault kv get secret/myapp

# List secrets
vault kv list secret/

# Issue a PKI certificate
vault write pki/issue/my-role common_name=example.com

# Read database credentials
vault read database/creds/my-role
```

Auth with certificates is the simplest and most secure approach — there is no bearer token to leak. It is ideal for workloads that already have X.509 identities: Kubernetes pods with cert-manager, VMs with machine certificates, or SPIFFE X.509-SVIDs from a service mesh.

---

Warden injects the real Vault token (minted from the credential spec) into each proxied request. The client never sees or handles the Vault token directly.

### Vault Namespaces

The gateway preserves `X-Vault-Namespace` headers from client requests. This allows clients to target specific Vault namespaces through the proxy:

```bash
# Read a secret in the admin/team-a namespace
vault kv get -namespace=admin/team-a secret/myapp

# Or set it as an environment variable
export VAULT_NAMESPACE=admin/team-a
vault kv get secret/myapp
```

Note that the `vault_namespace` on the **credential source** (Step 5) and the `X-Vault-Namespace` on **client requests** serve different purposes:
- **Source `vault_namespace`**: Scopes Warden's own Vault API calls (AppRole auth, credential minting)
- **Client `X-Vault-Namespace`**: Scopes the proxied request to a namespace in the target Vault instance

These can differ — for example, Warden may authenticate in the `admin` namespace while clients target `admin/team-a`.

### Path Rewriting

The gateway automatically prepends `/v1` to API paths when not already present:

```
/vault/gateway/secret/data/my-secret    → /v1/secret/data/my-secret
/vault/gateway/v1/secret/data/my-secret → /v1/secret/data/my-secret
/vault/gateway/sys/health               → /v1/sys/health
```

A policy sees the path before this, as the caller wrote it. A [`deny`](/identity/policies/capability/#deny) on a Vault path therefore needs two stanzas, one for each spelling:

```hcl
path "vault/role/+/gateway/secret/data/hr/*" {
  capabilities = ["deny"]
}

path "vault/role/+/gateway/v1/secret/data/hr/*" {
  capabilities = ["deny"]
}
```

## Cleanup

To stop Warden:

```bash
# Stop Warden (Ctrl+C in the terminal where it's running)

# Remove generated certificates
rm -rf $CERT_DIR/
```

Since Warden dev mode uses in-memory storage, all configuration is lost when the server stops.

## Mint Methods

| Mint Method | Credential Type | Description |
|-------------|-----------------|-------------|
| `static_aws` | `aws_access_keys` | Fetch static AWS credentials from Vault KV v2 |
| `static_apikey` | `api_key` | Fetch static API keys from Vault KV v2 |
| `dynamic_aws` | `aws_access_keys` | Generate temporary AWS credentials via Vault AWS engine |
| `dynamic_gcp` | `gcp_access_token` | Generate GCP access tokens via Vault GCP engine |
| `dynamic_ibm` | `ibmcloud_keys` | Generate IBM Cloud credentials via Vault IBM engine |
| `kv2_read` | `key_value` | Read a KV v2 secret and serve its payload verbatim — the usual [chaining](/federation/credential-chaining/) producer |
| `vault_token` | `vault_token` | Create a child Vault token via token roles |
| `oauth2` | `oauth_bearer_token` | Fetch OAuth2 tokens via Vault OAuth2 plugin (openbao-plugin-secrets-oauthapp) |
| `transit_signer` | `key_value` | A scoped **signing capability** rather than a secret — see [the driver page](/credential-drivers/vault/#transit_signer--signing-without-the-key) |

## JWT Authentication

The steps above use TLS certificate authentication. Alternatively, you can authenticate with a JWT. This is useful for workloads that obtain tokens from an identity provider (OIDC/OAuth2) — CI/CD pipelines, cloud functions, or services with federated identity.

> **Prerequisite:** JWT authentication requires an identity provider that issues JWTs. The quickstart uses [Ory Hydra](https://www.ory.sh/hydra/) via Docker Compose:
> ```bash
> curl -fsSL -o docker-compose.quickstart.yml \
>   https://raw.githubusercontent.com/stephnangue/warden/main/deploy/docker-compose.quickstart.yml
> docker compose -f docker-compose.quickstart.yml up -d
> ```

The role, credential spec and policy are identical. Replace the cert mount (Step 2), its group (Step 4) and the requests (Step 7) with the following.

### Enable JWT Auth

Enable the JWT auth method and point it at your identity provider's JWKS endpoint. Enabling the mount and configuring the key source is covered once in [JWT auth](/auth-methods/jwt/#step-1-configure-the-key-source) — for the local dev setup:

```bash
warden auth enable jwt
warden write auth/jwt/config '{
  "jwks_url": "http://localhost:4444/.well-known/jwks.json",
  "bound_issuer": "http://localhost:4444",
  "bound_audiences": ["warden"]
}'
```

### Grant the Role to JWTs

A virtual group grants `vault-user` to the callers the JWT mount admits:

```bash
warden identity group create vault-user-agents -json '{
  "type": "virtual",
  "roles": ["vault-user"],
  "rules": [
    { "mount": ["auth/jwt/"] }
  ]
}'
```

This rule matches every token the mount accepts. Add selectors on the token's facts, such as `sub`, to grant the role to fewer callers.

### JWT auth method

Configure the provider to use JWT auth:

```bash
warden write vault/config <<EOF
{
  "vault_address": "http://127.0.0.1:8200",
  "auto_auth_path": "auth/jwt/",
  "timeout": "30s"
}
EOF
```

Get a JWT from your identity provider — see [Obtaining a JWT](/auth-methods/jwt/#obtaining-a-jwt) (the local dev setup issues one from Hydra). Export it as `$JWT`.

```bash
VAULT_ENDPOINT="${WARDEN_ADDR}/v1/vault/role/vault-user/gateway"

# Read a secret
curl "${VAULT_ENDPOINT}/secret/data/myapp" \
  -H "Authorization: Bearer ${JWT}"

# List secrets
curl "${VAULT_ENDPOINT}/secret/metadata/?list=true" \
  -H "Authorization: Bearer ${JWT}"
```

Or set environment variables for the Vault CLI:

```bash
export VAULT_ADDR=${WARDEN_ADDR}/v1/vault/role/vault-user/gateway
export VAULT_TOKEN=$JWT

vault kv get secret/myapp
vault kv list secret/
```

### Cleanup (JWT)

To stop the identity provider containers:

```bash
docker compose -f docker-compose.quickstart.yml down -v
```

## Troubleshooting

### "Vault provider not configured" error

The `vault_address` has not been set. Configure the provider:

```bash
warden write vault/config vault_address=https://vault.example.com:8200
```

### "Unauthorized" on gateway requests

1. Verify the role names the credential spec in `cred_spec_name`.
2. Check that the Vault AppRole policy grants access to the paths being requested.
3. Ensure the client certificate CN matches the `cn` selector of the group that grants the role.
4. Verify the client certificate is signed by the CA configured in `trusted_ca_pem`.

### Request returns 403

1. Verify `auto_auth_path` is set in the provider config.
2. Ensure the role exists, names a `vault_token` credential spec, and a group grants it through `auth/cert/`.
3. Check the Warden policy grants access to `vault/role/+/gateway*`.

### TLS certificate errors

Verify the client certificate, server certificate, and CA are consistent:

```bash
# Verify server cert is signed by the CA
openssl verify -CAfile $CERT_DIR/ca.pem $CERT_DIR/server.pem

# Verify client cert is signed by the CA
openssl verify -CAfile $CERT_DIR/ca.pem $CERT_DIR/client.pem

# Test the TLS connection
openssl s_client -connect 127.0.0.1:8400 -CAfile $CERT_DIR/ca.pem \
    -cert $CERT_DIR/client.pem -key $CERT_DIR/client.key
```

For development with self-signed Vault certificates:

```bash
warden write vault/config vault_address=https://vault.local:8200 tls_skip_verify=true
```

Do not use `tls_skip_verify` in production. Instead, ensure the Vault TLS certificate is signed by a trusted CA.

### Debug Logging

Enable trace-level logging to see request proxying details:

```hcl
log_level = "trace"
```
