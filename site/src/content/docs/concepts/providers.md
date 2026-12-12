---
title: "Providers"
---

A **provider** is a mounted backend that fronts an upstream system. A workload
sends its request to a Warden provider mount **as if Warden were the upstream** —
the LLM API, the cloud control plane, the Git host — and Warden authenticates the
caller, checks the request against [policy](/identity/policies/), injects the right
[credential](/concepts/credentials/), proxies the request to the real upstream, and
streams the response back unchanged.

This is the gateway at the center of Warden: the workload talks to a familiar
API surface, holds no upstream secret, and every call passes through one point
where identity is checked, a credential is injected, and the request is
[audited](/concepts/audit/).

## The Gateway Model

A provider exposes a **gateway**: the mount stands in for the upstream's base
URL, and Warden proxies each call through to the real upstream, streaming the
response back byte-for-byte. Whatever form the client uses, Warden resolves the
request to one internal path built from four parts:

```
<mount>/role/<role>/gateway/<upstream-api-path>
```

- `<mount>` — the provider mount that fronts the upstream.
- `role/<role>` — the [role](/identity/roles/) the request runs as. Omitted when the
  role is supplied another way — the mount's `default_role`, or a
  provider-specific extractor (for example, `aws` and other SigV4 providers take
  the role from the access-key ID in the request signature).
- `gateway/` — a fixed marker dividing Warden's routing prefix from the upstream
  call.
- `<upstream-api-path>` — the upstream's own API path, proxied through unchanged.

A client can produce this internal path two ways — spelled out in the URL, or
supplied through headers — described in
[Path routing vs. header routing](#path-routing-vs-header-routing) below.

So a request an agent would normally send to `https://api.openai.com/v1/chat/completions`
becomes a call to the OpenAI mount: Warden authenticates the caller, injects the
credential, rebuilds the upstream URL, and proxies the request. The provider is
transparent to the client beyond the change of address.

### Path routing vs. header routing

The mount, role, and `gateway/` marker do not have to live in the URL. There are
two ways to route the same request. The examples below all reach GitHub's
`GET /user/repos` through a `github/` mount, authenticating the workload with a
JWT.

**Path routing** encodes everything in the URL. The mount comes first, then an
optional `role/<role>` segment, then the `gateway/` marker, then the upstream's
API path:

```bash
# With the role in the path
curl $WARDEN_ADDR/v1/github/role/ci-readonly/gateway/user/repos \
  -H "Authorization: Bearer $WORKLOAD_JWT"

# No role in path or header — the mount's default_role applies
curl $WARDEN_ADDR/v1/github/gateway/user/repos \
  -H "Authorization: Bearer $WORKLOAD_JWT"
```

Warden strips `github/role/ci-readonly/gateway/`, proxies `GET /user/repos` to
`https://api.github.com`, and injects the brokered GitHub token. In the second
request none of the higher-precedence sources apply — no `X-Warden-Role` header,
no role in the path, and `github` has no role extractor — so the mount's
`default_role` is used; if no role resolves at all, the request is denied (see
[How a request flows](#how-a-request-flows) for the full precedence).

**Header routing** moves the mount and role into headers and lets the URL stay
the upstream's **literal path** — no `gateway/` segment, and with
`X-Warden-Provider` set the `/v1/` API prefix becomes optional too:

```bash
curl $WARDEN_ADDR/user/repos \
  -H "X-Warden-Provider: github" \
  -H "X-Warden-Role: ci-readonly" \
  -H "Authorization: Bearer $WORKLOAD_JWT"
```

Here `$WARDEN_ADDR/user/repos` carries GitHub's own path verbatim — Warden
prepends the `/v1/` prefix, reads `X-Warden-Provider`, synthesizes
`github/role/ci-readonly/gateway/user/repos` internally, and routes it exactly as
the path-routed form. This is what lets a client point an existing SDK or tool's
base URL straight at `$WARDEN_ADDR` and issue the upstream's exact requests,
adding only the headers — it works even for clients that can only inject headers
and cannot rewrite the path, such as a git client using `http.extraheader`.
(The `/v1/` prefix is dropped only for `X-Warden-Provider` requests; path-routed
requests still need it, and `sys/` targets are rejected.)

The role header also works *with* path routing: sending `X-Warden-Role` on a
path-routed request overrides whatever role is baked into the URL. (This is a
mechanism for clients that control their own headers — a programmatic caller, a
proxy, or git via `http.extraheader`. An **LLM's MCP tool call cannot** set it
— its client's headers are fixed — so an agent selects a role by the URL
instead; see [MCP and Non-MCP Providers](#mcp-and-non-mcp-providers).)

```bash
# Path says ci-readonly, header wins → ci-admin
curl $WARDEN_ADDR/v1/github/role/ci-readonly/gateway/user/repos \
  -H "X-Warden-Role: ci-admin" \
  -H "Authorization: Bearer $WORKLOAD_JWT"
```

Header routing is **not** available for SigV4-signed requests (`aws`, `alicloud`,
`mcp_aws`) — rewriting the URL would invalidate the client's signature — and is
ignored on `sys/` paths. Use the path-routed form there.

### Namespace in the request

A mount lives in a [namespace](/concepts/namespaces/), and — like the role — the
namespace can be given in the path or in a header. It sits right after the `/v1/`
API prefix, ahead of the mount:

```bash
# In the path
curl $WARDEN_ADDR/v1/team-a/github/role/ci-readonly/gateway/user/repos \
  -H "Authorization: Bearer $WORKLOAD_JWT"

# In a header, leaving it out of the URL
curl $WARDEN_ADDR/v1/github/role/ci-readonly/gateway/user/repos \
  -H "X-Warden-Namespace: team-a" \
  -H "Authorization: Bearer $WORKLOAD_JWT"
```

Warden prepends the `X-Warden-Namespace` value to the request path before
resolving the namespace, so the two forms are equivalent — and a path already
under a namespace combines with the header rather than conflicting. The root
namespace needs neither. The CLI sets the header from `WARDEN_NAMESPACE`.

### How a request flows

1. **Authenticate.** With no `X-Warden-Token`, the provider hands the caller's
   credential to the auth mount named by its `auto_auth_path` config, which
   admits it and records the facts it verified and the caller's native identity
   (see [Authentication](/identity/authentication/#implicit-authentication)). The
   caller need not hold that credential: Agent Substrate's egress gateway, for
   example, [presents it for the agent](/identity/authentication/#an-agent-that-holds-no-credential).
2. **Resolve the role.** Warden takes the role the request names from — in order —
   the `X-Warden-Role` header, the `role/<role>/gateway/` path segment, a
   provider-specific extractor (e.g. the access-key ID in an AWS SigV4
   `Authorization` header, or a Basic-Auth username), then the mount's
   `default_role` (see [How a request selects a role](/identity/roles/#how-a-request-selects-a-role)).
   The role must be one the caller's [groups](/identity/groups/) grant on this
   request — the static groups that list its entity when the caller is a
   registered agent, the virtual groups its facts match otherwise. A role no
   group grants is refused.
3. **Authorize.** Warden evaluates the request against the role's
   [policies](/identity/policies/) before any credential is minted. Providers that need to
   gate on request content can have the body parsed for this check; a denied
   request never reaches the upstream. On a mount configured with `user_auth_path`,
   a second [user principal](/concepts/delegation/) is resolved first — it grants no
   permissions of its own, but a policy condition can require it, and a denial for a
   missing user answers `401` with a `WWW-Authenticate` challenge so the client can
   authenticate one and retry.
4. **Inject the credential.** The role names a credential spec; Warden
   mints (or reuses) that [credential](/concepts/credentials/) and injects it into the
   proxied request — a bearer token, an `X-Vault-Token` header, a re-computed
   AWS SigV4 signature, or whatever the upstream expects.
5. **Proxy and stream.** Warden forwards the request to the upstream and streams
   the response back. The credential lives only inside this hop; the workload
   never receives it.

Some read-only or protocol-negotiation paths can be served without
authentication (for example, a Git smart-HTTP probe that needs the upstream's
`WWW-Authenticate` challenge before the client retries with credentials).

### When Warden itself refuses

A request can fail at Warden before the upstream sees it: the identity has expired, policy
denies the call, the credential cannot be minted, or the upstream does not answer within the
mount's `timeout`. Where the client is an SDK built for the upstream, a provider answers
these failures **in the upstream's own error format**, so the SDK parses the error and
shows Warden's reason instead of failing on an unfamiliar body:

| Provider | A failure Warden raises is answered as |
|---|---|
| `aws` | The error each AWS service sends, in its own protocol — query and REST-XML, EC2, S3, JSON — so a refused SigV4 call reads like any other AWS error. |
| `openai` | OpenAI's error body, with a `warden_`-prefixed `code` (`warden_permission_denied`, `warden_upstream_timeout`, …). |
| `anthropic` | Anthropic's error body, with the error type for the status. |
| `mcp`, `mcp_aws` | A JSON-RPC error that echoes the call's `id`, so the client's session survives — see [MCP](/provider-backends/mcp/#when-a-call-is-refused). |

Every message starts with `Warden:`, so it cannot be mistaken for one from the upstream,
and the status is the one Warden chose — the format changes, the status does not. Other
providers answer with Warden's generic JSON error.

The status says whether a retry can help. A mint the upstream **refused** — a rejected
grant, a `401` or `403` from a token endpoint — answers `403`, which clients do not retry;
an upstream that was **unreachable or briefly unable** to issue answers `503`, which they
do. When the mount's `timeout` passes before the upstream answers, the client gets
`504 Gateway Timeout`.

## MCP and Non-MCP Providers

Server-side every provider is the same gateway. What differs is **how an agent
talks to it** — and that splits providers into two kinds:

- **MCP providers** (`mcp`, `mcp_aws`) front an upstream **MCP server**. The
  agent reaches them with an **MCP client** pointed at the gateway URL, which
  the operator wires up ahead of time (for Claude Code, `claude mcp add`) — one
  attachment per role. The agent doesn't build the URL at runtime; it calls the
  attached server whose role fits the task. This pre-wiring has a cost: for MCP,
  role/URL setup is pre-distributed config, and runtime discovery is *advisory*
  rather than connective (see
  [Discovery → Connective for non-MCP, advisory for MCP](/concepts/discovery-and-skills/#connective-for-non-mcp-advisory-for-mcp)).
- **Non-MCP providers** (everything else — `vault`, `github`, `openai`, `aws`,
  `rds`, `rest`, …) front a REST, DB, or cloud API. The agent makes the
  **request itself over HTTP**, to the gateway URL that `list_roles` returns for the
  role (see [Discovery and Skills](/concepts/discovery-and-skills/)), presenting
  its identity on each call.

Either way the **role** rides in the gateway URL (`…/role/<role>/gateway/`, or
the `AWS_ACCESS_KEY_ID` slot / `?role=` query for the SigV4 and access
providers), so an agent selects a role by **targeting that role's URL** — for
MCP, by choosing the attached server; for non-MCP, by using the role's URL from
`list_roles`. An LLM's **MCP tool call** can't set the `X-Warden-Role` header
(its client's headers are fixed and no role rides in the call), so the URL is the
selector; the header stays a routing override for clients that control their own
headers ([Path routing vs. header routing](#path-routing-vs-header-routing)).
Each provider's [skill](/concepts/discovery-and-skills/) spells out the exact mechanics.

## Enabling a Provider

Enable a provider with `provider enable`, naming the provider type. By default
the mount path matches the type; override it with `-path` to mount several
instances of the same type:

```bash
warden provider enable openai
warden provider enable rest -path=internal-api/ -description="Internal billing API"
```

Providers are mounted under `sys/providers/<path>` and scoped to the current
[namespace](/concepts/namespaces/); the namespace is baked into the agent-facing URL
(`/v1/<namespace>/<mount>/...`). The full command surface:

```bash
warden provider enable <type> [-path=<path>] [-description=<text>]
warden provider list
warden provider read    <path>
warden provider tune    <path> -description=<text>   # update description in place
warden provider disable <path>
```

### Configuring a mount

A provider's behaviour is set at its own `config` path. Implicit authentication
requires `auto_auth_path`; `default_role` is the fallback role, a role of the
namespace:

```bash
warden write <mount>/config \
  auto_auth_path=auth/jwt/ \
  default_role=api-reader
```

Each provider adds its own config keys — an upstream address, TLS options, and so
on. The brokered credential is *never* part of mount config; the mount only says
where to send traffic and how to authenticate the caller.

> **Identifying a mount by description.** When several mounts of the same type
> exist, match them by the operator-set **mount description**, not by sniffing
> the upstream URL from config. The description states what the operator intends
> the mount for (which account, which region, which model); the URL is a backend
> detail that can change without changing meaning.

## How Credentials Are Bound

A provider does not name a credential spec. It only declares which credential
*type* it can inject and reads `req.Credential` at request time. The binding
comes from the role: a [role](/identity/roles/)'s `cred_spec_name` names a credential
spec, and when a gateway request runs under a role its groups grant, Warden resolves
and mints that [credential](/concepts/credentials/). The same mount
therefore serves different access levels depending on the role the request
names — without any per-mount credential configuration.

## Built-in Providers

Warden ships built-in providers for many common upstreams. A few representative
ones, by area:

| Area | Providers |
|------|-----------|
| AI / LLM | `anthropic`, `openai`, `cohere`, `mistral` |
| [Model Context Protocol](/concepts/mcp/) | `mcp`, `mcp_aws` |
| Cloud platforms | `aws`, `azure`, `gcp`, `alicloud`, `ibmcloud`, `ovh`, `scaleway` |
| Databases (IAM auth) | `rds`, `redshift` |
| Source / CI | `github`, `gitlab`, `tfe`, `ansible_tower` |
| Observability | `datadog`, `dynatrace`, `newrelic`, `grafana`, `honeycomb`, `prometheus`, `sentry`, `splunk` |
| Office, as the user | `gws` (Google Workspace), `msgraph` (Microsoft 365) |
| Collaboration / ITSM | `slack`, `pagerduty`, `servicenow`, `atlassian` |
| Infrastructure | `vault`, `kubernetes`, `elastic`, `cloudflare` |
| Generic | `rest` |

Most inject a bearer token or an API key; cloud providers (`aws`, `alicloud`,
`mcp_aws`) re-sign the request with freshly minted credentials rather than
setting a header.

### The generic REST provider

The `rest` provider fronts **any single-token REST API** through configuration
alone — no bespoke provider code. Point it at an upstream and tell it where to
put the token:

```bash
warden provider enable rest -path=internal-api/
warden write internal-api/config \
  base_url=https://api.internal.example.com \
  token_header=X-API-Key \
  token_prefix="" \
  auto_auth_path=auth/jwt/ \
  default_role=api-reader
```

| Config key | Meaning |
|------------|---------|
| `base_url` | Upstream API base URL (required). |
| `token_header` | Header the brokered token is injected into (default `Authorization`). |
| `token_prefix` | Prefix prepended to the token (default `Bearer `; set empty for a raw token). |
| `headers` | Static `name=value` headers added to every proxied request. |

The token value itself is never stored in the mount configuration — it is minted
per request and injected into the configured header.

## Provider Skills

A provider may ship an agent-facing **skill** — a markdown guide describing how
to drive it — seeded into Warden's skills the first time a provider of that type is
mounted.
This is how an AI agent learns to use a mount it has been granted. See
[Discovery and Skills](/concepts/discovery-and-skills/).

## See Also

- [Authentication](/identity/authentication/) — how a gateway request is authenticated.
- [Roles](/identity/roles/) — how the role on each request selects access and credential.
- [Credentials](/concepts/credentials/) — what gets injected into the proxied request.
- [Namespaces](/concepts/namespaces/) — the scope a provider mount lives in.
- [Discovery and Skills](/concepts/discovery-and-skills/) — how agents find and use mounts.
