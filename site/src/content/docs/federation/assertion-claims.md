---
title: "Assertion claims"
description: "How Warden shapes and scopes the identity assertion an upstream verifies — the subject, profiles, audience, resource, metadata, the user, and lifetime."
updated: v0.23
---

When an upstream trusts Warden's issuer, it decides *whether* to honor an
[identity assertion](/federation/oidc-issuer/) — and *how narrowly* to scope what it hands
back — by reading the assertion's **claims**. Shaping those claims is how you hold access to
least privilege at the token level: disclose only what a trust policy can read, pin one
assertion to a single resource, and name the user when the agent acts on their behalf.

This page covers the claims Warden puts in the assertions it signs, for a spec with
`warden_entity` or `warden_identity` as a token source, and the spec keys that shape them.

:::note[Internal use only]
An identity assertion is an **internal, per-request artifact**. Warden mints it and exchanges
it at the upstream itself — it is **never handed to the agent**. Agents present only their own
identity to Warden and never see, hold, or send an assertion. The decoded
examples below are here to explain what a *verifier* receives, not something a caller handles.
:::

## The subject: the sign-in or the agent

The spec's `subject_token_source` (or `actor_token_source`) says who the assertion names:

| Source | The agent's `sub` | It names |
|---|---|---|
| `warden_entity` | `wfe:<namespace ID>:<entity ID>` | The agent, as the [entity](/identity/entities/) it is registered as: one subject, however it signs in. Renaming the entity doesn't change it. |
| `warden_identity` | `wid:<namespace ID>:<mount accessor>:<principal>` | The way the agent signed in. One that signs in two ways, with a Kubernetes token and a CI token for example, is two subjects. |

With `warden_entity`, an upstream trusts the agent once, and the trust stands when the agent
moves to another auth mount:

```bash
warden cred spec create orders-db -json '{
  "source": "vault-federated",
  "config": {
    "mint_method": "vault_token",
    "jwt_role": "agents",
    "subject_token_source": "warden_entity"
  }
}'
```

- **Only a registered agent can use it.** A caller no entity claims, or a person, is refused
  with `403`. See [Registering an agent](/identity/entities/#registering-an-agent).
- **The assertion speaks for the entity alone**: its `sub` and the role, and no metadata of the
  sign-in. `assertion_metadata_claims` is refused, and the only agent value a template can read
  is `{{agent.entity_id}}`. `assertion_user_claims` still works.
- **The credential is cached per agent**, so its sign-ins share one.

Both subjects carry the namespace's ID, which Warden generates and a namespace admin cannot
forge, so a trust that binds `sub` alone is still a tenant boundary. `root` is the ID of the
root namespace. A user whose own ID starts with `wfe:` or `wid:` is refused.

The examples below use `warden_entity`. With `warden_identity`, the agent's `sub` is `wid:…`,
and the assertion can also carry the
[agent's metadata](#agent-metadata--assertion_metadata_claims).

## Assertion profiles

A spec's **`assertion_profile`** selects the claim shape. Each profile renders only what
its verifier can bind, so nothing crosses the trust boundary that the other side cannot use.

| Profile | Shape | Fits |
|---|---|---|
| `default` | The agent, and — when a user is disclosed — an RFC 8693 delegation token: the user at the top level, the agent in `act`. | Verifiers that read arbitrary claims: a GCP attribute condition, a secrets vault's `jwt` role, Warden's own JWT auth method, a token-exchange authorization server. |
| `minimal` | The registered claims only — `iss`, `sub`, `aud`, `iat`, `nbf`, `exp`, `jti`. | Verifiers that match `iss`/`sub`/`aud` exactly and read nothing else, such as an Entra ID federated identity credential. |
| `aws` | The registered claims, with the role and projected metadata as **AWS session tags**. | AWS STS `AssumeRoleWithWebIdentity`. Only valid on an `aws` source. |

An unset `assertion_profile` means `default` at mint, for every source. A **new** spec that
mints an assertion on an `aws` source is written with `assertion_profile=aws`, and one on an
`azure` source with `minimal`; the value is stored in the spec, so a read shows it. To create
one in the `default` shape instead, set `assertion_profile=default`. Specs stored before
these defaults existed carry no key and keep minting `default`.

Every profile keeps the agent's subject in the same form, so a trust written against it keeps
matching when a spec moves between profiles.

Each profile's shape is fixed once released — trusts bind to it. A different shape ships as
a new profile name.

## The `default` profile

Every assertion carries the standard `iss`, `aud`, `iat`, `nbf` (backdated by a small
skew leeway), `exp` and `jti`. `exp` is `iat` plus the assertion lifetime — five minutes by
default, see [Lifetime](#lifetime--assertion_ttl). The rest depends on whether the spec
**discloses a user**.

### The agent alone

With no user disclosed, the top level names the agent:

| Claim | Value |
|---|---|
| `sub` | The agent's composite subject, `wfe:…` or `wid:…`. |
| `warden_role` | The role the request runs under, as `<namespace ID>/<role>`. Empty for a role-less caller, such as a root token. |
| `warden_metadata` | The agent's projected metadata. Opt-in, and only with `warden_identity`: see [`assertion_metadata_claims`](#agent-metadata--assertion_metadata_claims). |
| `warden_resource` | The single downstream resource. Opt-in or derived, see [below](#pinning-a-resource--warden_resource). |

```json
{
  "iss": "https://warden.example.com",
  "sub": "wfe:ns-3f2a1b:7c1e2f4a-5b6d-4e8f-9a0b-1c2d3e4f5a6b",
  "aud": "https://vault.example.com",
  "iat": 1755248400,
  "nbf": 1755248370,
  "exp": 1755248700,
  "jti": "a3d9f0c2-8b41-4e77-9f2a-1c6b5e0d4a88",
  "warden_role": "ns-3f2a1b/orders-reader",
  "warden_resource": "secret/orders/db"
}
```

There is no `warden_namespace` at the agent level: the composite `sub` already carries it, and
so does `warden_role`. A trust that binds the role alone therefore matches one namespace only.
`warden namespace read <path>` shows a namespace's `id`.

:::caution[Changed in v0.23.0]
`warden_role` was the bare role name, such as `orders-reader`. A trust that still expects it
matches nothing: see
[Upgrading from v0.22.0](/upgrade/from-v0-22/#2-warden_role-names-its-namespace).
:::

### An agent acting for a user

When the spec discloses a [user](/concepts/delegation/), the assertion is an **RFC 8693
delegation token**. The top level is the **user**, whose authority is used, and `act` is the
**agent** exercising it:

| Claim | Value |
|---|---|
| `sub` | The user's id, as their IdP asserted it — the value the user auth mount's `user_claim` selects, and the same value `{{user.sub}}` templates. |
| `warden_namespace` | The namespace path, such as `team-payments/`. The root namespace renders `root`. |
| `warden_metadata` | The user's projected claims, from `assertion_user_claims`, without `sub`. |
| `act` | The agent: its composite `sub`, `iss` (Warden's issuer URL), `warden_role` and, with `warden_identity`, its `warden_metadata`. |
| `warden_resource` | As above. |

There is no `warden_role` at the user level: a user runs under no role, so only the
agent in `act` carries one.

```json
{
  "iss": "https://warden.example.com",
  "sub": "alice@example.com",
  "aud": "https://vault.example.com",
  "iat": 1755248400,
  "nbf": 1755248370,
  "exp": 1755248700,
  "jti": "5b7e2d91-0c4f-4a3e-8d6b-2f9a1c3e7b40",
  "warden_namespace": "team-payments/",
  "warden_metadata": {
    "username": "alice"
  },
  "act": {
    "iss": "https://warden.example.com",
    "sub": "wfe:ns-3f2a1b:7c1e2f4a-5b6d-4e8f-9a0b-1c2d3e4f5a6b",
    "warden_role": "ns-3f2a1b/orders-reader"
  },
  "warden_resource": "secret/orders/db"
}
```

:::caution[Bind `warden_namespace` together with `sub`]
A user's raw id is not a tenant boundary: two namespaces can each have an `alice`. A
verifier of a delegation token **must** bind `warden_namespace` beside `sub`. The value is
the namespace path, matched exactly, and no child path can equal `root`. Within a
namespace, a user id is unique only as far as you make it — users validated against
different IdPs need a `user_claim` that is unique across them.
:::

When the user's own token carried a verified `act` chain, that chain is nested under the
agent as **prior actors**, oldest innermost, each layer as the IdP attested it — `sub`, and
`iss` when it had one. Per RFC 8693, a verifier applies access control to the top-level
claims and the current actor (`act`) only; nested actors are informational.

A delegation is refused when the **agent's** own token carries an `act` chain: the token
would name the agent as the current actor and misstate who acts.

### When a user is disclosed

Listing `assertion_user_claims` on the spec is necessary but not enough. Warden discloses the
user only when all three hold:

- the spec lists **`assertion_user_claims`** (comma-separated; `sub` alone is the minimal
  form);
- the assertion fills the **subject** slot. An actor token (`actor_token_source=warden_identity`
  or `warden_entity`) always names the agent, since the token service builds `act` from its `sub`;
- the source's verifier can bind claims **beyond `iss`, `sub` and `aud`**. AWS STS, Entra ID
  and Alibaba Cloud RAM cannot, so on an `aws`, `azure` or `alicloud` source the user is
  never disclosed: a raw user id in `sub` with no `warden_namespace` bound beside it would
  let any namespace mint that id.

When the user is withheld, the assertion keeps the agent's composite `sub`, and
`assertion_user_claims` still drives `{{user.<claim>}}` request templating. A spec that lists
it and receives no user principal fails closed.

:::note[Who may act for whom is decided by policy]
The profile renders the pair of principals the agent's policy admitted; it does not decide
that this agent may act for this user. Bind the two with a
[CEL condition](/identity/cel-conditions/#9-bind-the-user-to-the-agent-acting-for-them) on
the agent's policy — for example, the user token's `may_act` claim compared to the agent. Without one, any agent the
policy authorizes may pair with any valid user token.
:::

## The `minimal` profile

`minimal` emits the registered claims and nothing else: `iss`, the agent's composite `sub`,
`aud`, `iat`, `nbf`, `exp`, `jti`. It is for verifiers that match `iss`, `sub` and `aud`
exactly and evaluate no other claim — every `warden_*` claim would only disclose the role,
metadata and user to a party that cannot use them. It is the create-time default for new
Azure federated specs.

An explicit `assertion_resource` (other than `none`) is refused on a `minimal` spec, since
the profile never emits `warden_resource`. `assertion_user_claims` and
`assertion_metadata_claims` are still accepted: they also drive request templating.

## The `aws` profile

An IAM trust policy for a custom OIDC issuer can condition on `sub` and `aud`, and on
**session tags** carried in the `https://aws.amazon.com/tags` claim — nothing else. The
`aws` profile puts what you want to bind there:

```json
{
  "iss": "https://warden.example.com",
  "sub": "wfe:ns-3f2a1b:7c1e2f4a-5b6d-4e8f-9a0b-1c2d3e4f5a6b",
  "aud": "sts.amazonaws.com",
  "iat": 1755248400,
  "nbf": 1755248370,
  "exp": 1755248700,
  "jti": "a3d9f0c2-8b41-4e77-9f2a-1c6b5e0d4a88",
  "https://aws.amazon.com/tags": {
    "principal_tags": {
      "warden_role": ["ns-3f2a1b/orders-reader"]
    }
  }
}
```

- The role becomes the `warden_role` session tag, as `<namespace ID>/<role>`. With
  `warden_identity`, each key named in `assertion_metadata_claims` becomes a tag of the same
  name, such as `"team": ["payments"]`.
- A trust policy conditions on each tag with `aws:RequestTag/<key>`, and the role's permission
  policies read them as `aws:PrincipalTag/<key>` for attribute-based access control.
- No `warden_*` claim is emitted. An explicit `assertion_resource` is refused.
- With no role and no metadata, no tags claim is emitted at all.
- With trusted identity propagation turned on for the IAM provider, `sub` stays with the
  session: CloudTrail records it on each call, and IAM policies, resource policies
  included, read it as `aws:OriginIdentity/Subject`. See
  [Name the agent in CloudTrail](/provider-backends/aws/#name-the-agent-in-cloudtrail).

:::caution[The trust policy must allow `sts:TagSession`]
AWS refuses a web identity token that carries session tags unless the role's trust policy
allows **`sts:TagSession`** as well as `sts:AssumeRoleWithWebIdentity`:

```json
"Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"]
```

`aws` is the create-time default for new AWS federated specs. Set
`assertion_profile=default` on a spec to mint without tags.
:::

AWS's tag limits apply, and Warden checks them before minting so a bad token is refused
with a reason rather than by STS: at most 50 tags (one is the role, so at most 49 metadata
keys); keys up to 128 characters and values up to 256; letters, numbers, spaces and
`_ . : / = + - @` only; no `aws:` prefix; and keys unique ignoring case. Keys are checked
when the spec is written, values at mint. The subject may be at most 255 characters.

Trusted identity propagation tightens the subject's limit to 128 characters, drawn from the
same characters as a tag value. Warden cannot see that setting on the IAM provider, so it
does not check this limit. STS refuses such a token with `InvalidIdentityToken`. A `wfe:`
subject is short enough, whatever the agent's native name is.

## Audience

The audience (`aud`) is a property of the source's federation trust, so it is usually
set **once on the source** and derived per driver. An explicit spec-level
**`assertion_audience`** takes precedence, and is required whenever no source-derived
fallback exists (for example, a Vault source forces the spec key when its `audience`
is unset).

## Signing

Every assertion is signed by the issuer's private key — which **may be held in an
external KMS** so it never lives in Warden (see [signer configuration](/configuration/signer/)).
**`assertion_algorithm`** selects the signature algorithm — `RS256` (default) or
`ES256`; the issuer keeps a key set per algorithm, so switching is a config change, not
a re-key.

## Lifetime — `assertion_ttl`

An assertion lives for the issuer's `assertion_ttl` (`5m` by default; see
[Runtime settings](/federation/oidc-issuer/#runtime-settings)). A spec may ask for a
**shorter** one with its own **`assertion_ttl`**, as a duration such as `90s` or `2m`.

- It is a request, capped by the issuer: the assertion lives for the shorter of the two. A
  spec can shorten its assertions, never lengthen them.
- It must be at least **`60s`**, the clock skew the issuer tolerates — a shorter assertion
  could be judged expired on arrival.
- When the request exceeds the issuer's lifetime, the spec write still succeeds and its
  response carries a warning under `warnings` saying the lifetime will be capped.

## Pinning a resource — `warden_resource`

A minted assertion can name the **single downstream resource** the spec targets, under
a top-level `warden_resource` claim, so a verifier that checks arbitrary bound claims
can pin one assertion to one resource — least privilege at the token level. Only the
`default` profile emits it.

The value is **auto-derived** from the spec's config (pure config reads — nothing
touches the network):

| Spec | `warden_resource` |
|---|---|
| AWS `secrets_manager` | `aws-secretsmanager:<secret_id>` |
| AWS `sts_assume_role` | `aws-iam:<role_arn>` |
| Azure `bearer_token` | `azure:<resource_uri>` (always emitted — `resource_uri` defaults to `https://management.azure.com/`) |
| GCP `impersonated_access_token` | `gcp-iam:<target_service_account>` |
| GCP `access_token` | `gcp-wif:<workload_identity_provider>` |
| GCP `delegated_access_token` | `gcp-dwd:<target_service_account>`. No spec can write this prefix or change the value: Google's grant to [act as a Workspace user](/credential-drivers/gcp/#acting-as-a-workspace-user) is bound to it. |
| Vault (`hvault`) | an **unprefixed** value per mint method — the `<kv2_mount>/<secret_path>`, `<aws_mount>/<role_name>`, `jwt_role`, etc. |
| Alibaba Cloud `assume_role` | `alicloud-ram:<role_arn>` |
| Kubernetes | an **unprefixed** `<namespace>/<service_account>`; emitted only when the spec sets both |
| `token_exchange` (single RFC 8707 resource) | `oauth-resource:<uri>` |

Override the derived value with **`assertion_resource=<value>`**, or suppress the claim
with **`assertion_resource=none`**. Treat the value as **opaque** — never parse it (a
resource id may itself contain `:`, and Vault values carry no prefix at all).

> Enforcement is verifier-side. AWS, Azure and Alibaba Cloud trust policies bind only on
> `sub`/`aud` (and, for AWS, session tags), which is why their profiles drop the claim; it
> is enforced by a verifier that checks arbitrary bound claims — an external `jwt` auth
> mount on a secrets vault, or Warden's own JWT auth method — configured to trust Warden's
> issuer.

## Agent metadata — `assertion_metadata_claims`

On a `warden_identity` spec, set **`assertion_metadata_claims`** (comma-separated) to project
selected keys of the agent's metadata — the
[facts its auth mount maps](/identity/authentication/#facts), the
same values CEL reads as `agent.metadata.<name>` — into the assertion, so an
upstream trust policy can gate on attributes such as `team` or `env` without minting a
distinct upstream role per value. With `assertion_metadata_claims` set to `team,env`, the
`default` profile adds this beside `warden_role`:

```json
"warden_metadata": {
  "team": "payments",
  "env": "prod"
}
```

A `warden_entity` spec that sets it is refused: these facts describe a sign-in, and that
assertion speaks for the entity alone.

It is least-disclosure: only the named keys are included — never the whole metadata map.
In the `default` profile they ride under the agent's nested **`warden_metadata`** claim (in
`act` when a user is disclosed), so they cannot clobber a registered or `warden_*` claim; in
the `aws` profile each becomes a session tag. The set is size-capped (the request fails
closed if exceeded) and folded into the credential-cache key.

## The user — `assertion_user_claims`

When a [user principal](/concepts/delegation/) is present, a `warden_identity` or
`warden_entity` spec may set **`assertion_user_claims`** to name the user in the assertion — the user's `sub`
plus the allowlisted claims. In the `default` profile, a disclosed user becomes the
token's subject and the agent moves into `act`; see
[An agent acting for a user](#an-agent-acting-for-a-user) and
[When a user is disclosed](#when-a-user-is-disclosed). The agent-plus-user model is
detailed on the [Delegation](/concepts/delegation/) page.

A claim named here that the user's token does not carry **fails the request**: it scopes a
security-sensitive path, so it is never silently skipped.

:::caution[Changed in v0.21.0]
The `default` shape was rewritten once, as an RFC 8693 delegation token. `warden_sub`,
`warden_auth_mount`, the nested `warden_user` claim and the agent-level `warden_namespace`
were removed; the agent's composite `sub` is unchanged. See
[Upgrading from v0.20.0](/upgrade/from-v0-20/#1-the-default-assertion-profile-is-an-rfc-8693-delegation-token).
:::

## See also

- [Keyless credential sources](/federation/keyless-credentials/) — where these assertions are exchanged.
- [Warden as an OIDC issuer](/federation/oidc-issuer/) — what mints and signs them.
- [Delegation](/concepts/delegation/) — the user principal, and who may act for whom.
