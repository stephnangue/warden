---
title: "GCP"
---

> Source `type`: `gcp`

:::tip[Prefer keyless]
This driver supports a **keyless mode** — use it instead of storing a secret inline. A stored secret is attack surface; keyless holds nothing. See [Keyless (OIDC federation)](#keyless-oidc-federation).
:::

The GCP driver brokers **Google Cloud** access. It obtains short-lived **OAuth2 access
tokens** — keylessly, by exchanging a Warden identity assertion through Workload Identity
Federation, or by exchanging a **service-account JSON key** held in the **source** config —
either for that principal itself or, by **impersonation**, for another service account it
is authorized to act as. It can also read a **Secret Manager** secret. The minted token is
what Warden injects into the workload's Google Cloud API request.

With a stored key, the SA key lives only in the source config and is masked on read.
Each **spec** selects a `mint_method` and the scopes, target account, and lifetime of the
token to issue. An operator reaches for this driver to hand workloads scoped, expiring
Google Cloud tokens without ever exposing a long-lived key.

## Keyless (OIDC federation)

Set `auth_method = "oidc_federation"` on the source to hold **no service-account key**:
Warden exchanges an [identity assertion](/federation/oidc-issuer/) through **Workload
Identity Federation** at `sts.googleapis.com` for a Google access token. Set the full
`workload_identity_provider` resource name on the source; the spec's `mint_method` is
`access_token`, `impersonated_access_token` (which impersonates a
`target_service_account`), `delegated_access_token` (which
[acts as a Workspace user](#acting-as-a-workspace-user)) or `secret_read`, and it sets
`subject_token_source` (`warden_identity`, `warden_entity` or `agent_identity`). See
[Keyless credential sources](/federation/keyless-credentials/).

A GCP attribute condition can read any claim of the assertion. When a spec
[discloses a user](/federation/assertion-claims/#when-a-user-is-disclosed), `sub` is the
user's raw id: map `attribute.warden_namespace=assertion.warden_namespace` and bind it
beside `sub` in the condition, and read the agent from `assertion.act.sub`.

## Credential issued

`access_token` and `impersonated_access_token` issue a credential of type
`gcp_access_token`. `delegated_access_token` issues a `gcp_delegated_token`, which acts as a
person, so only the [Google Workspace provider](/provider-backends/gws/) takes it: the `gcp`
and `mcp` providers refuse it. `secret_read` issues a `key_value`, described below. A token
is **dynamic** — it
carries the token's natural expiry as its TTL — but it is **not revocable**: a GCP access
token cannot be invalidated early and simply expires. See
[the lifetime model](/concepts/credentials/#lifetime-and-revocation).

## Capabilities

- **Source rotation** — **slow**: stages a freshly created service-account key (minted
  via the IAM API against the source SA) and waits ~2 minutes (default, tunable via the
  source's `activation_delay`) for GCP IAM propagation before destroying the old key.
  Rotation requires the SA to hold `iam.serviceAccountKeys.create` and
  `iam.serviceAccountKeys.delete` on itself.

No spec verification.

## Examples

### Keyless (recommended)

The source stores no service-account key; Warden exchanges an identity assertion through Workload Identity Federation.

```bash
warden cred source create gcp-keyless \
  -type=gcp \
  -config=auth_method=oidc_federation \
  -config=workload_identity_provider=//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/warden/providers/warden

warden cred spec create viewer-token \
  -source=gcp-keyless \
  -config=mint_method=access_token \
  -config=subject_token_source=warden_identity
```

### Acting as a Workspace user

`mint_method=delegated_access_token` issues a token that acts as the verified user of the
request, through Google Workspace **domain-wide delegation**. Google signs the delegation
with the key it holds for the service account, so there is no key to store:

```bash
warden cred spec create workspace-user -json '{
  "source": "gcp-workspace",
  "max_ttl": 3600,
  "config": {
    "mint_method": "delegated_access_token",
    "subject_token_source": "warden_identity",
    "assertion_user_claims": "email",
    "delegated_user_claim": "email",
    "delegated_user_domains": "example.com",
    "target_service_account": "workspace-dwd@my-project.iam.gserviceaccount.com",
    "scopes": "https://www.googleapis.com/auth/gmail.readonly"
  }
}'
```

The rules, checked when the spec is written and again when its source changes:

- **The source is keyless** (`auth_method=oidc_federation`).
- **The user comes only from their verified token.** `delegated_user_claim` names the claim,
  which is also listed in `assertion_user_claims`. It must hold a plain address in one of
  `delegated_user_domains`; any other user is refused with `403`.
- **`subject_token_source` is `warden_identity` or `warden_entity`**, with no actor token,
  no `assertion_resource` and the `default` assertion profile.
- **`lifetime` is refused.** Google issues the token for one hour. `max_ttl` makes Warden
  drop it sooner.

Warden marks the assertion with `warden_resource` set to `gcp-dwd:<target_service_account>`.
Bind the right to sign to that value in Google Cloud. No spec can write the `gcp-dwd:`
prefix itself. The whole setup, Google's side included, is in the
[Google Workspace guide](/provider-backends/gws/#prerequisites).

### Inline secret (discouraged)

One source holds the service-account JSON key; each spec below picks a `mint_method`.

```bash
warden cred source create prod-gcp \
  -type=gcp \
  -config=service_account_key=@sa-key.json \
  -rotation-period=720h
```

**Access token** — an OAuth2 token for the source service account itself:

```bash
warden cred spec create platform-token \
  -source=prod-gcp \
  -config=mint_method=access_token \
  -config=scopes=https://www.googleapis.com/auth/cloud-platform
```

**Impersonated access token** — a token for another service account via IAM:

```bash
warden cred spec create bigquery-reader \
  -source=prod-gcp \
  -config=mint_method=impersonated_access_token \
  -config=target_service_account=bq-reader@my-project.iam.gserviceaccount.com \
  -config=scopes=https://www.googleapis.com/auth/bigquery.readonly \
  -config=lifetime=1800s
```

## Source config

Keys for `warden cred source create <name> -type=gcp -config=key=value ...`:

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `auth_method` | No | `static` | How the source authenticates: `static` (stored SA key) or `oidc_federation` ([keyless](/federation/keyless-credentials/) — Workload Identity Federation). |
| `service_account_key` | For `static` | — | GCP service-account key in JSON format; must contain `client_email` and `private_key` (masked). Omit for keyless. |
| `workload_identity_provider` | For keyless | — | Full WIF provider resource name; must start with `//iam.googleapis.com/` (e.g. `//iam.googleapis.com/projects/…/locations/global/workloadIdentityPools/…/providers/…`). |
| `sts_endpoint` | No | `https://sts.googleapis.com` | Override the STS endpoint. **Keyless only** — rejected on a `static` source, which exchanges the service-account key's own `token_uri` and never calls STS. |
| `iamcredentials_endpoint` | No | `https://iamcredentials.googleapis.com` | Override the IAM Credentials endpoint, which impersonates and signs. |
| `secretmanager_endpoint` | No | `https://secretmanager.googleapis.com` | Override the Secret Manager endpoint. |
| `oauth_token_endpoint` | No | `https://oauth2.googleapis.com/token` | Override where a delegation is traded for a token. **Keyless only.** |
| `activation_delay` | No | `2m` | How long to wait before using a rotated key, while IAM catches up. |
| `ca_data` | No | — | Base64-encoded PEM CA certificate for custom/self-signed CAs. |
| `tls_skip_verify` | No | `false` | Skip TLS certificate verification (development only) |

## Specs and mint methods

| `mint_method` | Issues | Notable spec config |
|---------------|--------|---------------------|
| `access_token` (default) | OAuth2 access token for the source SA | `scopes` |
| `impersonated_access_token` | OAuth2 access token for a target SA via IAM | `target_service_account`, `scopes`, `lifetime` |
| `delegated_access_token` | OAuth2 access token acting as the verified Workspace user | `target_service_account`, `scopes`, `delegated_user_claim`, `delegated_user_domains` |
| `secret_read` | Secret Manager payload as `key_value` | `secret_name` (required), `secret_version`, `project`, optional `target_service_account` |

`secret_read` makes GCP a chaining **producer**: the Secret Manager payload is vended
under its own key names, with no primary field to select — the shape a chained
consumer reads by name. It is federation-first, so the producer itself can be keyless,
and it can impersonate a target service account to reach the secret. See
[credential chaining](/federation/credential-chaining/#producers).

`secret_name` may be a bare secret id — in which case `project` is required — or an
already-qualified `projects/<project>/secrets/<name>`. It accepts `{{user.<claim>}}` /
`{{agent.<claim>}}` templating, and a template that cannot be resolved fails closed
rather than being sent literally.

Spec-config keys set with `warden cred spec create ... -config=key=value`:

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `mint_method` | No | `access_token` | Which token to mint (see table above) |
| `subject_token_source` | For keyless | — | On an `oidc_federation` source: the federated subject — `warden_identity`, `warden_entity` or `agent_identity`. |
| `scopes` | For delegation | `https://www.googleapis.com/auth/cloud-platform` | Comma-separated OAuth2 scopes. No default with `delegated_access_token`. |
| `target_service_account` | For impersonation and delegation | — | Email of the service account to impersonate, or the one Workspace delegates to. |
| `lifetime` | No | `3600s` | Requested token lifetime (impersonation only) |
| `delegated_user_claim` | For delegation | — | The user's claim that holds their Workspace address. |
| `delegated_user_domains` | For delegation | — | Comma-separated Workspace domains, lowercase, matched exactly. |

A spec for which Warden signs the assertion (`warden_identity` or `warden_entity`) also accepts the assertion-shaping keys
(`assertion_profile`, `assertion_audience`, `assertion_resource`,
`assertion_metadata_claims`, `assertion_user_claims`, `assertion_algorithm`,
`assertion_ttl`) — see
[Assertion claims](/federation/assertion-claims/).

## See Also

- [Credentials](/concepts/credentials/) — the source, spec, and credential model.
- [GCP provider](/provider-backends/gcp/) — full operator setup guide.
- [Google Workspace provider](/provider-backends/gws/) — Gmail, Drive and Calendar as the user.
- [Credential drivers](/credential-drivers/) — every driver.
