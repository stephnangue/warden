---
title: "Credential Drivers"
description: "The component that mints the credential Warden injects — organized by what Warden stores and whose identity the upstream sees."
---

A **driver** is the component responsible for minting the credential that Warden
injects into the outbound request. A [credential source](/concepts/credentials/)
names a driver through its `type`; when a workload's request reaches a
[provider](/concepts/providers/) mount, the driver produces the scoped credential
for that upstream and Warden injects it into the proxied call. The workload
presents only its [identity](/identity/authentication/) — it never holds the
credential itself.

See [Credentials](/concepts/credentials/) for the source / spec / credential model
these pages build on.

## Two axes

A driver supports combinations along **two orthogonal axes**, chosen per source/spec.
GitHub is the proof: the *same* driver stores its App key/PAT inline, **or** chains it
keylessly.

### Axis 1 — what Warden stores

This is the axis that matters for security: *does Warden hold a secret?* It is the
recommendation gradient — keyless first, static last. There are two categories:
**Keyless** and **Inline secret**.

#### Keyless (recommended)

Warden stores **nothing**. Either the source federates an
[identity assertion](/federation/oidc-issuer/) for a credential the upstream issues
([`oidc_federation`](/federation/keyless-credentials/)), or it
[chains](/federation/credential-chaining/) the secret from a keyless-federated vault
per request. This is the recommended mode wherever a driver supports it.

The upstream verifies a short-lived assertion and issues a credential directly — no stored secret.

<p align="center"><img alt="Warden mints a short-lived identity assertion for the agent, the cloud STS verifies it against the trusted issuer and returns short-lived keys, which Warden injects" src="/images/warden-cred-keyless-federated-identity.png" width="760"></p>

#### Inline secret (discouraged)

:::caution
The **inline-secret mode** stores a secret in Warden — prefer keyless (promote via
[chaining](/federation/credential-chaining/)) or delegated. If you must store one,
**dynamic** beats **static**, and **static is not for production**.
:::

The secret is **stored in Warden** — any stored secret is attack surface, so promote it
to keyless via chaining. It has two sub-modes, both discouraged relative to keyless:

**Dynamic** — the least-bad inline option: Warden uses the stored secret to mint a **short-lived** credential from the upstream's token service, then injects that.

<p align="center"><img alt="The driver uses a stored key to call the upstream security token service, receives a short-lived token, and injects it" src="/images/warden-cred-inline-dynamic-shared-service.png" width="760"></p>

**Static** — the worst: Warden injects a **long-lived** stored secret unchanged.

<p align="center"><img alt="An agent presents its identity to Warden; the driver injects a stored static key into the request to the upstream" src="/images/warden-cred-inline-static-shared-service.png" width="760"></p>

:::note
**Chaining is the transition** that moves a driver from inline-secret to keyless:
instead of storing the secret, the driver sources it from a keyless-federated vault
per request. See [credential chaining](/federation/credential-chaining/).
:::

### Axis 2 — whose identity the upstream sees

Orthogonal to storage:

- **Shared service identity** — an inline stored/minted credential; the upstream
  sees Warden's own service account and can't tell callers apart.
- **Federated identity (agent + user)** — with native federation the assertion
  names the agent — and, when the spec discloses a [user](/concepts/delegation/), it
  becomes a delegation token with the user as `sub` and the agent in `act` — so the
  upstream authorizes the real agent, and can gate on the user. See
  [Assertion claims](/federation/assertion-claims/).
- **Delegated / on-behalf-of** — the upstream authorizes the *caller*, by one of three
  mechanisms (all on the [Delegation](/concepts/delegation/) page): **`token_exchange`**
  forwards the caller's token so the downstream token carries `sub`=user / `act`=agent
  (RFC 7523 / 8693 / ID-JAG); **`oauth2`** injects a per-user OAuth token (from a
  consent-sealed or [chained](/federation/credential-chaining/) per-user refresh token);
  **`gcp`**, **`azure`** and **`gitlab`** use the platform's own delegation, for Google
  Workspace, Microsoft 365 and a GitLab you run yourself.
  `token_exchange` is *just another driver on Axis 1* — inline or keyless-via-chaining,
  like GitHub.

## Capability matrix

Because drivers are multi-mode, this is the authoritative "what can this driver do"
view. **Keyless** columns are best; **Inline: static** is discouraged.

| Driver (`type`) | Keyless: federation | Keyless: chaining | Inline: dynamic | Inline: static | Delegated |
|---|:--:|:--:|:--:|:--:|:--:|
| `aws` | ✓ | | ✓ | ✓ | |
| `azure` | ✓ | ✓ | ✓ | ✓ | |
| `gcp` | ✓ | | ✓ | | |
| `hvault` | ✓ | | ✓ | ✓ | |
| `alicloud` | ✓ | | ✓ | | |
| `kubernetes` | ✓ | | ✓ | | |
| `anthropic` | ✓ | | | | |
| `openai` | ✓ | | | | |
| `cloudflare` | | ✓ | | | |
| `token_exchange` | | ✓ | ✓ | | ✓ |
| `oauth2` | | ✓ | ✓ | | ✓ |
| `github` | | ✓ | ✓ | ✓ | |
| `gitlab` | | ✓ | ✓ | | ✓ |
| `scaleway` | | ✓ | ✓ | ✓ | |
| `ovh` | | ✓ | ✓ | | |
| `ibm` | | ✓ | ✓ | | |
| `elastic` | | ✓ | ✓ | | |
| `grafana` | | ✓ | ✓ | | |
| `apikey` | | ✓ | | ✓ | |
| `local` | | | | ✓ | |

**Federation** is `auth_method=oidc_federation`: the source stores no secret and
each request exchanges a Warden-minted assertion for a short-lived credential.
Eight drivers accept it — the four clouds, Kubernetes, a secrets vault (`hvault`),
Anthropic and OpenAI. The `anthropic` and `openai` drivers accept nothing else: a static
key for either belongs on an [`apikey`](/credential-drivers/apikey/) source.
**Chaining** is `secret_spec`: the source stores no secret either, but obtains one
per request from another spec. Either way nothing standing sits in Warden's
barrier — they differ in what the upstream trusts, an assertion or a secret.

An assertion for an agent names it by its composite subject,
`wid:<namespaceID>:<mountAccessor>:<principalID>`, and the trust policies on the
upstream bind agents by that prefix. The `wid:` prefix is therefore reserved for agents.
When a spec carries the user into the assertion (`assertion_user_claims`), a user whose
principal begins with `wid:` is refused with `403`, before any assertion is built, so no
user can present an agent's subject.

`azure` authenticates an app registration in three ways: federation, a stored client
secret, or a certificate (`auth_method=certificate`). The certificate's key is either
stored in the source or held in a KMS. With `secret_spec` naming a spec that mints a
signing capability, Warden signs the PS256 assertion Entra ID expects without ever reading
the key, which is the chaining column above.

`token_exchange` is keyless by **chaining**, which is easy to misread. It
forwards a caller-derived subject token — often a Warden assertion — to an STS,
so its *request* is federated; but the source must still authenticate itself to
the token endpoint, and that client credential is what chaining removes. The
exception is a token endpoint that accepts a
[public client](/credential-drivers/token-exchange/#public-clients--client_authnone)
(`client_auth=none`): then there is no client credential to hold.

A chained secret has to come from somewhere. Five mint methods can serve as the
**producer** at the far end of a `secret_spec`: `hvault` `kv2_read`, `aws`
`secret_read` (Secrets Manager), `gcp` `secret_read` (Secret Manager), `azure`
`secret_read` (Key Vault), and `hvault` `transit_signer` — which yields not a secret but a scoped *signing
capability*, so its consumer can sign without the key ever being read. Its consumers are
`token_exchange` and `oauth2` with `client_auth=kms_private_key_jwt`, and `azure` with
`auth_method=certificate`. A producer
can itself be federated, which is what makes a chain keyless end to end. See
[credential chaining](/federation/credential-chaining/#producers).

Keyless is arriving across more drivers over time — treat this as the current map,
not a permanent one.

## Choosing your setup

Two questions, in order:

1. **Whose identity should the upstream see?** A **shared service identity** (an
   inline mint), the **agent ± user** via a [federation assertion](/federation/keyless-credentials/),
   or the **user on-behalf-of** — via [`token_exchange`](/credential-drivers/token-exchange/)
   (RFC 8693 / 7523 / ID-JAG) when the upstream supports it, an
   [`oauth2`](/credential-drivers/oauth2/) per-user refresh token, or — for upstreams with
   no native OBO flow (GitHub, Slack) — a per-user OpenBao/Vault OAuth token via
   [templated policies](/concepts/delegation/#per-user-oauth-token-from-openbao--vault).
2. **Does Warden store a secret?** Prefer **keyless** (federation or
   [chaining](/federation/credential-chaining/)); fall back to **inline secret** only
   when you must, and there **dynamic** beats **static** (which is not for production).

### When no driver matches your upstream

Use [**`apikey`**](/credential-drivers/apikey/). Every other driver exists because its
upstream offers a dynamic-credential API worth speaking to; `apikey` assumes none, and
serves a credential minted out-of-band to any HTTP API that authenticates with a header.
Since most APIs do exactly that, it has the widest reach of any driver here — pair it with
the generic [`rest`](/provider-backends/rest/) or [`mcp`](/provider-backends/mcp/) provider
and Warden brokers an upstream it has never heard of, with no new code.

It is a fallback, not a downgrade: with [chaining](/federation/credential-chaining/) it is
keyless like the cloud drivers, and `credential_fields` lets it carry multi-part
credentials rather than only single tokens. Reach for [`local`](/credential-drivers/local/)
instead only when the value is not an API key at all and needs no verification or header
shaping.

## Reference

Every driver has its own page covering config keys, mint methods, credential types,
and rotation behaviour.

| Driver | `type` | Upstream |
|--------|--------|----------|
| [Alibaba Cloud](/credential-drivers/alicloud/) | `alicloud` | STS AssumeRole |
| [Anthropic](/credential-drivers/anthropic/) | `anthropic` | short-lived API tokens through workload identity federation |
| [AWS](/credential-drivers/aws/) | `aws` | STS, Secrets Manager, RDS / Redshift IAM tokens |
| [Azure](/credential-drivers/azure/) | `azure` | Azure AD bearer tokens, Key Vault secrets |
| [Cloudflare](/credential-drivers/cloudflare/) | `cloudflare` | API tokens and R2 keys, chained from your secret store |
| [Elasticsearch](/credential-drivers/elastic/) | `elastic` | `/_security` API keys |
| [GCP](/credential-drivers/gcp/) | `gcp` | IAM access tokens, service-account impersonation, Google Workspace as the user |
| [GitHub](/credential-drivers/github/) | `github` | App installation tokens and PATs |
| [GitLab](/credential-drivers/gitlab/) | `gitlab` | project and group access tokens, fine-grained tokens, tokens that act for the user |
| [Grafana](/credential-drivers/grafana/) | `grafana` | service-account tokens |
| [HashiCorp Vault / OpenBao](/credential-drivers/vault/) | `hvault` | KV, AWS/GCP/IBM engines, tokens, OAuth2 |
| [IBM Cloud](/credential-drivers/ibm/) | `ibm` | IAM bearer tokens, COS keys |
| [Kubernetes](/credential-drivers/kubernetes/) | `kubernetes` | ServiceAccount tokens via the TokenRequest API |
| [Local](/credential-drivers/local/) | `local` | static secrets stored directly in the spec |
| [OAuth2](/credential-drivers/oauth2/) | `oauth2` | generic OAuth2 providers |
| [OpenAI](/credential-drivers/openai/) | `openai` | short-lived API tokens through workload identity federation |
| [OVHcloud](/credential-drivers/ovh/) | `ovh` | OAuth2 bearer tokens, dynamic S3 credentials |
| [Scaleway](/credential-drivers/scaleway/) | `scaleway` | IAM static or dynamic API keys |
| [Static API Key](/credential-drivers/apikey/) | `apikey` | a static API key, held in the spec, for any HTTP API |
| [Token Exchange](/credential-drivers/token-exchange/) | `token_exchange` | RFC 8693 / RFC 7523 exchange at any OAuth2 STS (Entra OBO, ID-JAG) |

## See Also

- [Keyless credential sources](/federation/keyless-credentials/) — the recommended `oidc_federation` mode.
- [Credential chaining](/federation/credential-chaining/) — moving a driver from inline-secret to keyless.
- [Delegation](/concepts/delegation/) — the delegated / on-behalf-of identity dimension.
- [Credentials](/concepts/credentials/) — the source, spec, and credential model.
- [`warden cred`](/cli/cred/) — the CLI for sources and specs.
