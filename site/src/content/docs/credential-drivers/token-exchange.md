---
title: "Token Exchange"
description: "Broker a downstream bearer token by exchanging the caller's identity — RFC 8693, RFC 7523, ID-JAG."
---

> Source `type`: `token_exchange`

:::tip[Prefer keyless]
This driver supports a **keyless mode** — use it instead of storing a secret inline. A stored secret is attack surface; keyless holds nothing. See [Keyless (by chaining the client secret)](#sourcing-the-client-secret-keylessly).
:::

The **token-exchange driver** brokers a downstream bearer token by **exchanging a
caller's identity** at an identity provider's token endpoint — RFC 8693 token-exchange,
RFC 7523 `jwt-bearer` (Microsoft Entra OBO), or the ID-JAG cross-app-access flow. The
workload presents only its own identity to Warden; Warden exchanges that identity for a
scoped token for the upstream and injects it, so a downstream token never passes through
the agent.

It is **exchange-only**: it never mints from static source config. Every spec declares
where the subject comes from, and the driver mints solely from that caller-derived
subject (and an optional actor). The token endpoint, client identity, and grant live on
the **source**; the target audience, scope, and token-exchange wiring live on the
**spec**.

## Sourcing the client secret keylessly

Most token endpoints require client authentication (`client_secret_*` or a
`private_key_jwt` client assertion) — one that accepts a
[public client](#public-clients--client_authnone) needs none at all. Rather than storing
that secret inline, a source can
**chain it**: set `secret_spec` (and optional `secret_field`) to fetch the `client_secret`
— or the `private_key` for `client_auth=private_key_jwt` — from another cred spec at mint
time. The referenced payload carries the `client_id` beside the secret, so both are
omitted from the source — setting either alongside `secret_spec` is refused — and the
exchange becomes **keyless at Warden**. The same keys cover `client_secret_basic`/`_post`
and `private_key_jwt`, and with `id_jag` the one payload carries
[both clients](#two-servers-two-clients). Set `secret_spec` on the
**source** (client authentication is a source concern) — not on the spec. See
[credential chaining](/federation/credential-chaining/).

### Signing the client assertion without holding the key

`client_auth=kms_private_key_jwt` goes one step further. It puts the **same RFC 7523
client assertion** on the wire as `private_key_jwt` — an authorization server cannot tell
them apart — but the signing key lives in a KMS and this process never sees it. Warden
chains a *signing capability* rather than a key, and asks the KMS to sign each assertion.

It is a separate method rather than a modifier on `private_key_jwt` because the two are
configured from opposite ends: one takes a key, the other a reference to a capability,
and nothing an operator sets for one is meaningful for the other. There is **no inline
form** — the capability arrives only through `secret_spec`.

The capability comes from the [`hvault`](/credential-drivers/vault/) driver's
`transit_signer` mint method:

```bash
# the producer: a capability to sign with one transit key, and nothing else
warden cred spec create signer-cap \
  -source vault-keyless \
  -config mint_method=transit_signer \
  -config jwt_role=warden-signer \
  -config transit_key=oauth-client-key \
  -config subject_token_source=warden_identity

# the consumer: a token-exchange source that holds no key and no secret
warden cred source create exchange-src \
  -type token_exchange \
  -config token_url=https://idp.example.com/oauth2/token \
  -config client_auth=kms_private_key_jwt \
  -config secret_spec=signer-cap
```

Note there is no `client_id` on the source. When `secret_spec` is set the referenced spec
supplies the **whole** client credential, and setting `client_id` alongside it is rejected
at write. The client id travels with the capability instead, as the producer's
`payload.client_id` above.

#### A signing key per caller

`transit_key` on the producer accepts `{{user.<claim>}}` and `{{agent.<claim>}}`
templating, so **one spec can select a different signing key per caller** — the
assertion is then signed by a key belonging to that principal rather than a shared
broker key, and the KMS audit log attributes each signature to them.

```bash
warden cred spec create signer-cap \
  -source vault-keyless \
  -config mint_method=transit_signer \
  -config jwt_role=warden-signer \
  -config transit_key='client-{{user.department}}' \
  -config subject_token_source=warden_identity \
  -config assertion_user_claims=department
```

The claims come from the assertion minted for **this request**, so what a template can
reach depends on what the spec projects:

| Template | Available when |
|---|---|
| `{{agent.sub}}` | Always — the agent's principal is projected unconditionally, given `subject_token_source` is `agent_identity` or `warden_identity`. |
| `{{agent.entity_id}}` | An [entity](/identity/entities/) claims the agent's native identity. It is the only `agent` value with `subject_token_source=warden_entity`. |
| `{{agent.<other>}}` | The claim is listed in `assertion_metadata_claims` **and** the agent's credential actually carries it. |
| `{{user.<claim>}}` | The claim is listed in `assertion_user_claims`, which requires `subject_token_source` to be `warden_identity` or `warden_entity`. |

Resolution happens **at mint time**, not at spec create — a spec whose template can never
resolve is still accepted at write, and fails on first use. It is **fail-closed**, and the
errors are directed rather than generic: a claim that was never projected names the key
you need to add, and pairing `{{user.…}}` with `subject_token_source=user_identity` is
called out specifically, since that combination cannot populate user claims at all.

Substituted values are constrained — a claim value must match an allow-list, cannot be
empty, and cannot span a path segment; any `.` or `..` segment it composes is rejected
after substitution. A caller therefore cannot steer the template at a key it was not
meant to reach.

### The client assertion's audience

A client assertion, from `private_key_jwt` or `kms_private_key_jwt`, names by default the
endpoint it is sent to as its `aud`. An authorization server that enforces
draft-ietf-oauth-rfc7523bis wants its **issuer identifier** instead, as the sole audience.
Set `client_assertion_aud=issuer` and name the issuer:

- `issuer` is the issuer of the server behind `token_url`. A single-step exchange and step 1
  of `id_jag` name it.
- `resource_issuer` is the issuer of the resource authorization server behind
  `resource_token_url`, for step 2 of `id_jag`. A source with its own
  [resource client](#two-servers-two-clients) asks for it with
  `resource_client_assertion_aud=issuer`; one without follows `client_assertion_aud`.

Both must be `https://` (`http://` only with `tls_skip_verify`), with no query or
fragment. Each is refused where nothing would read it: `client_assertion_aud` on a method
that sends no assertion, `issuer` and `resource_issuer` outside issuer mode, and
`resource_issuer` on a grant other than `id_jag`.

```bash
warden cred source create exchange-src -json '{
  "type": "token_exchange",
  "config": {
    "token_url": "https://idp.example.com/oauth2/token",
    "client_auth": "kms_private_key_jwt",
    "secret_spec": "signer-cap",
    "client_assertion_aud": "issuer",
    "issuer": "https://idp.example.com"
  }
}'
```

### A fresh assertion on every attempt

An authorization server refuses a client assertion it has already seen. When a token
request is retried, after a `429`, a `5xx` or a dropped connection, Warden signs a new
assertion for the retry rather than resending the first one. With `kms_private_key_jwt`
that is one remote signature per attempt.

With `id_jag`, the ID-JAG that step 2 presents can be used once too, so a retry of step 2
first asks the identity provider for a new one.

## Public clients — `client_auth=none`

Some token endpoints accept a **public client** (RFC 6749 §2.1): the caller is identified
by the subject token alone, and no client credential is presented. Set `client_auth=none`
and the source holds nothing — keyless without chaining. Warden sends `client_id` only
when one is set.

```bash
warden cred source create idp-public -json '{
  "type": "token_exchange",
  "config": {
    "token_url": "https://idp.example.com/oauth2/v1/token",
    "client_auth": "none",
    "client_id": "warden-gateway"
  }
}'
```

With `none`, `client_secret`, `private_key`, `client_assertion_alg`,
`client_assertion_kid`, `secret_spec`, `secret_field` and `secret_cache_ttl` are refused:
a public client presents no client credential. `grant=id_jag` refuses `client_auth=none`: an
identity provider issues an ID-JAG only to a client it has authenticated. At the second
server, a public client [is possible](#two-servers-two-clients).

## Grant modes

- **`rfc8693`** — `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` with
  `subject_token`, `subject_token_type`, `audience`/`scope`/`resources`, and (for
  delegation) `actor_token`.
- **`jwt_bearer`** — `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with the
  subject as `assertion`. Entra OBO adds `token_param.requested_token_use=on_behalf_of`.
- **`id_jag`** — two steps inside one mint: the subject is exchanged at the identity provider
  for an ID-JAG, which is redeemed at the application's own authorization server. Only the
  final access token is returned. See [ID-JAG](#id-jag-cross-app-access).

## ID-JAG: cross-app access

An ID-JAG (Identity Assertion JWT Authorization Grant) lets your identity provider decide
that one application may call another **for this user**, with no consent screen. Warden
follows
[the IETF draft](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/),
version 06, which Okta calls Cross App Access:

1. Warden sends the user's ID token to the identity provider (`token_url`), with the
   application it is for (`audience`), the `scope` and the `resources`. The identity
   provider decides, and answers with an ID-JAG.
2. Warden redeems the ID-JAG at the application's authorization server
   (`resource_token_url`), for the scope that was granted, and gets the access token.

The subject is the user's ID token (`subject_token_source=user_identity`), or the agent's own
token when the provider issued it as an ID token (`agent_identity`). Its audience must be the
client Warden presents in step 1. `subject_token_type` is `id_token` by default. An access
token, or an assertion Warden signs, is refused: the identity provider did not issue it.

### Two servers, two clients

Each server knows Warden as a client, often under a different id. The source names both: the
`client_*` keys for the identity provider, the `resource_client_*` keys for the application's
server. Keep both in one entry of your secret store, so the source stores nothing:

```bash
warden cred source create crossapp -json '{
  "type": "token_exchange",
  "config": {
    "grant": "id_jag",
    "token_url": "https://idp.example.com/oauth2/v1/token",
    "client_auth": "client_secret_post",
    "resource_token_url": "https://auth.app.example.com/token",
    "resource_client_auth": "client_secret_post",
    "secret_spec": "crossapp-clients"
  }
}'

warden cred spec create app-for-user -json '{
  "source": "crossapp",
  "config": {
    "subject_token_source": "user_identity",
    "audience": "https://auth.app.example.com",
    "resources": "https://mcp.app.example.com/mcp",
    "scope": "todos.read"
  }
}'
```

`crossapp-clients` is a spec that reads the entry, such as a `kv2_read` on a
[keyless Vault source](/federation/credential-chaining/#producers). The entry holds
`client_id`, `client_secret`, `resource_client_id` and `resource_client_secret`.

- **`resource_client_auth`** takes the same methods as `client_auth`. With `private_key_jwt`
  the entry holds `resource_private_key` instead.
- **With a client secret at the identity provider, `resource_client_auth` is required**, so
  that its secret never goes to the other server. With `private_key_jwt` or
  `kms_private_key_jwt` you can leave it out: Warden then signs in to both servers as one
  client.
- **`none` is a public client**: only its id is sent, as `resource_client_id`.
- **`kms_private_key_jwt` signs for both clients or for neither.** The exception is `none`,
  which signs nothing.

The credential's audit metadata names both clients (`client_id`, `resource_client_id`), the
`scope` that was granted, and the ID-JAG's id (`id_jag_jti`), which the logs of both servers
also record.

### The AWS MCP Server, as the user

AWS redeems ID-JAGs at AWS Sign-In, as a public client:

```bash
warden cred source create okta-aws -json '{
  "type": "token_exchange",
  "config": {
    "grant": "id_jag",
    "token_url": "https://<org>.okta.com/oauth2/v1/token",
    "client_auth": "client_secret_post",
    "resource_token_url": "https://us-east-1.oauth.signin.aws/v1/token",
    "resource_client_auth": "none",
    "secret_spec": "okta-aws-clients"
  }
}'

warden cred spec create aws-mcp-for-user -json '{
  "source": "okta-aws",
  "config": {
    "subject_token_source": "user_identity",
    "audience": "https://us-east-1.oauth.signin.aws",
    "resources": "https://aws-mcp.us-east-1.api.aws/mcp"
  }
}'
```

The `okta-aws-clients` entry holds `client_id`, `client_secret` and `resource_client_id`. Serve
it through the generic [`mcp` provider](/provider-backends/mcp/), with
`https://aws-mcp.us-east-1.api.aws/mcp` as its address. The role AWS maps the user to needs
`signin:CreateOAuth2Token`.

:::caution[Not yet verified]
This setup follows AWS's and Okta's documentation, and has not been run end to end against
them. Okta's Cross App Access is the only identity provider AWS lists for it.
:::

## Subject and actor: identities by source

:::caution[Upgrading from v0.18.0]
`auth_token` is renamed to `agent_identity`; the `header` source (which read the
`X-Warden-Subject-Token` / `X-Warden-Actor-Token` request headers) and its subject-trust
keys `subject_issuer` / `subject_audience` / `subject_jwks_url` / `subject_oidc_discovery_url`
are removed. See [Upgrading from v0.18.0](/upgrade/from-v0-18/#3-rfc-8693-token-exchange-reshaped-around-the-user).
:::

Every exchange has a **subject** — the identity the new token will *represent* — and may
name an **actor** — a second identity recorded as *acting on behalf of* the subject.
Whether the minted token names an actor decides the outcome (RFC 8693 §1.1): a token with
no actor is **impersonation**; one that carries an `act` claim is **delegation**.

Each identity is drawn from a **source**, and every source is trusted at origin (there is
no caller-supplied, per-request-validated token path):

| `subject_token_source` | The subject is |
|---|---|
| `agent_identity` | The agent's own verified inbound JWT (the identity it authenticated to Warden with). |
| `user_identity` | The [user principal's](/concepts/delegation/) own auth-method-validated credential — the human the agent acts for. Valid only on a `token_exchange` source. |
| `warden_identity` | A [Warden-minted assertion](/federation/oidc-issuer/) for the caller. |
| `warden_entity` | The same, for the [entity](/identity/entities/) that claims the caller: one subject for an agent, however it signs in. |

A token exchange always needs a subject, so `subject_token_source=none` is not usable here —
the exchange fails at mint without one. `id_jag` takes only `user_identity` and
`agent_identity`.

`actor_token_source` is `agent_identity`, `warden_identity`, `warden_entity`, or `none`. An actor is only
meaningful in the delegation shape, so **`actor_token_source ≠ none` requires
`subject_token_source=user_identity`.**

The canonical **agent-on-behalf-of-user** delegation is therefore:

```
subject_token_source=user_identity   # sub = the user
actor_token_source=warden_identity    # act = the agent
```

→ a downstream token with `sub`=user, `act`=agent, and no stored secret. The
[Delegation page](/concepts/delegation/) is the canonical reference for the dual-principal
model and how the user principal is presented; this page covers the exchange mechanics.

> **Delegation needs an actor slot, which `jwt_bearer` lacks.** The `rfc8693` and `id_jag`
> grants both carry an actor token; the `jwt_bearer`/Entra grant has no slot for one, so an
> actor is rejected there. Impersonation works with every grant. A subject that is *itself*
> already a delegated token (it carries an embedded `act`) yields a delegation result on its own.

## Credential issued

Always `oauth_bearer_token`. It is **dynamic** when the token endpoint returns an expiry
(re-minted on expiry) and non-revocable — bearer tokens expire naturally, so revocation is
a no-op. See [the lifetime model](/concepts/credentials/#lifetime-and-revocation). The
credential's audit metadata records the exchanged `subject`.

## Security

- Caller tokens are forwarded to the configured IdP — the IdP must be trusted to receive them.
- `client_secret` and `private_key` are masked (or sourced via `secret_spec`); subject/actor/minted tokens are never logged.
- `tls_skip_verify` is for development only (a cleartext IdP would expose caller tokens).

## Examples

### Keyless (recommended)

**Chained client secret (`private_key_jwt`)** — Warden signs a client assertion with a private key fetched from another cred spec, so no secret is stored inline. The referenced payload carries `client_id` beside `private_key`.

```bash
warden cred source create idp-pkjwt -json '{
  "type": "token_exchange",
  "config": {
    "token_url": "https://idp.example.com/oauth2/v1/token",
    "client_auth": "private_key_jwt",
    "secret_spec": "idp-client-key"
  }
}'
```

**Public client (`none`)** — no client credential at all; see
[Public clients](#public-clients--client_authnone).

### Inline secret (discouraged)

**RFC 8693 OBO of the agent's own identity** — the agent's verified inbound JWT is exchanged for a token scoped to an internal API.

```bash
warden cred source create idp-exchange \
  -type=token_exchange \
  -config=token_url=https://idp.example.com/oauth2/v1/token \
  -config=client_auth=client_secret_post \
  -config=client_id=warden-gateway \
  -config=client_secret="$OAUTH_CLIENT_SECRET"

warden cred spec create internal-api \
  -source=idp-exchange \
  -config=subject_token_source=agent_identity \
  -config=audience=https://api.internal.example.com \
  -config=scope=read:orders \
  -config=resources="https://api.internal.example.com https://reports.internal.example.com"
```

`resources` is a space-separated list of RFC 8707 resource indicators, sent as repeated
`resource` parameters so the exchanged token can be bound to one or more downstream APIs.

**Agent acting for a user (delegation)** — the user principal is the subject; the agent is the actor. The minted token carries an `act` chain.

```bash
warden cred spec create internal-api-deleg \
  -source=idp-exchange \
  -config=subject_token_source=user_identity \
  -config=actor_token_source=warden_identity \
  -config=audience=https://api.internal.example.com
```

The user is presented via secondary transparent authentication — see
[Delegation](/concepts/delegation/) for how `user_auth_path` is configured. On such a
mount the user's credential rides in `Authorization` and the agent moves to
`X-Warden-Agent-Token` or a client certificate.

**Microsoft Entra OBO (`jwt_bearer`)** — the subject is sent as `assertion` with Entra's on-behalf-of flag.

```bash
warden cred source create entra-obo \
  -type=token_exchange \
  -config=token_url=https://login.microsoftonline.com/$TENANT/oauth2/v2.0/token \
  -config=grant=jwt_bearer \
  -config=client_auth=client_secret_post \
  -config=client_id=$CLIENT_ID \
  -config=client_secret="$CLIENT_SECRET" \
  -config=token_param.requested_token_use=on_behalf_of

warden cred spec create graph \
  -source=entra-obo \
  -config=subject_token_source=agent_identity \
  -config=scope=https://graph.microsoft.com/.default
```

For ID-JAG, see [Two servers, two clients](#two-servers-two-clients).

## Source config

Keys for `warden cred source create <name> -type=token_exchange -config=key=value ...`:

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `token_url` | Yes | — | Token endpoint (HTTPS) of the STS/IdP performing the exchange. |
| `grant` | No | `rfc8693` | Exchange grant: `rfc8693`, `jwt_bearer`, or `id_jag`. |
| `client_auth` | No | `client_secret_post` | How Warden authenticates to the token endpoint: `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `kms_private_key_jwt`, or `none` (a [public client](#public-clients--client_authnone); refused with `id_jag`). |
| `client_id` | Inline auth | — | OAuth2 client ID Warden presents to the token endpoint. Optional with `client_auth=none`; omitted when sourced via `secret_spec`, whose payload carries it. |
| `client_secret` | For secret auth | — | Client secret (masked on read). Omit when sourced via `secret_spec`. |
| `private_key` | For `private_key_jwt` | — | PEM RSA private key that signs the client assertion (masked). Omit when sourced via `secret_spec`. |
| `secret_spec` | No | — | Source the whole client credential — `client_id` with the `client_secret`/`private_key` — from another cred spec via [credential chaining](/federation/credential-chaining/) instead of storing it inline. Refused with `client_auth=none`. |
| `secret_field` | No | — | Field of the referenced `secret_spec`'s credential holding the secret (when its payload has multiple keys). With `id_jag` it picks the identity provider client's secret only. |
| `secret_cache_ttl` | No | *(off)* | Cache the chained secret for a bounded TTL, keyed on the source. |
| `client_assertion_alg` | No | `RS256` | Signing algorithm for the client assertion. `RS256` is the only supported value. |
| `client_assertion_kid` | No | — | Optional `kid` header for the client assertion. |
| `client_assertion_aud` | No | `token_url` | Audience of the client assertion: `token_url` names each endpoint it is sent to, `issuer` names the server's issuer identifier. See [The client assertion's audience](#the-client-assertions-audience). |
| `issuer` | For `client_assertion_aud=issuer` | — | Issuer identifier of the server behind `token_url`. Read only in issuer mode. |
| `ca_data` | No | — | Base64-encoded PEM CA certificate for custom/self-signed CAs. |
| `tls_skip_verify` | No | `false` | Skip TLS certificate verification (development only). |

Vendor-specific token-endpoint parameters go through `token_param.*` (e.g.
`token_param.requested_token_use=on_behalf_of`); they may not override a core exchange
field. With `id_jag` they are sent in step 1, and `scope`, `resource`, `audience` and
`requested_token_type` are refused: the spec's own keys set them.

These apply to `grant=id_jag` only, for [step 2](#id-jag-cross-app-access):

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `resource_token_url` | Yes | — | Token endpoint (HTTPS) of the application's authorization server. |
| `resource_client_auth` | With a client secret at the identity provider | — | How Warden authenticates there: the methods of `client_auth`, `none` included. |
| `resource_client_id` | Inline auth, and inline `none` | — | Client ID there. Omitted with `secret_spec`, whose payload carries it. |
| `resource_client_secret`, `resource_private_key` | Inline auth | — | That client's secret or PEM RSA private key (masked). |
| `resource_client_assertion_kid` | No | — | `kid` header of that client's assertion. |
| `resource_client_assertion_aud` | No | `token_url` | Audience of that client's assertion: `token_url` names `resource_token_url`, `issuer` names `resource_issuer`. |
| `resource_issuer` | In issuer mode | — | Issuer identifier of the application's authorization server. |

## Spec config

Every `token_exchange` spec **must** set `subject_token_source`. Keys operators set with
`warden cred spec create ... -config=key=value`:

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `subject_token_source` | Yes | — | Subject origin: `agent_identity`, `user_identity`, `warden_identity`, or `warden_entity` (a subject is required — `none` fails at mint). |
| `subject_token_type` | No | `jwt`; `id_token` for `id_jag` | RFC 8693 subject token type: `jwt`, `id_token`, `access_token`, `refresh_token`, `saml2`, or a full URN. Some STSs are strict — e.g. Keycloak's Standard Token Exchange accepts only `access_token`. `id_jag` takes `id_token`; `saml2` and `refresh_token` are accepted there too, but no subject Warden has today is one. |
| `actor_token_source` | No | `none` | Delegation actor: `none`, `agent_identity`, `warden_identity`, or `warden_entity`. Non-`none` requires `subject_token_source=user_identity`. |
| `actor_token_type` | No | `jwt` | RFC 8693 actor token type, named the same way. |
| `audience` | For `id_jag` | — | Target audience for the exchanged token. **Required** for `id_jag` (the issuer of the application's authorization server). **Not accepted** for `jwt_bearer` — target via `scope`/`resources`, or `token_param.audience` if your IdP requires it. Optional for `rfc8693`. |
| `scope` | No | — | Scope requested for the exchanged token. With `id_jag`, the identity provider decides on it. |
| `resources` | No | — | RFC 8707 resource indicator(s) — space-separated absolute URIs, sent as repeated `resource` parameters. With `id_jag`, they go to the identity provider too. |

## See Also

- [Delegation](/concepts/delegation/) — the dual-principal model and the user principal.
- [Credential chaining](/federation/credential-chaining/) — sourcing the client secret keylessly.
- [Credentials](/concepts/credentials/) — the source / spec / credential model.
