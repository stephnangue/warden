---
title: "Slack MCP"
description: "Front the Slack MCP server with Warden: mint a per-user Slack OAuth token at request time from grants held in OpenBao/Vault, so no Slack credential lives in Warden or on the agent."
---

This guide walks through exposing the **Slack MCP (Model Context Protocol)
server** to agents via Warden's generic [`mcp`](/provider-backends/mcp/) provider. MCP
clients (Claude Code, Cursor, Continue, Cline, Goose, ...) point at Warden
instead of `mcp.slack.com`; Warden authenticates the caller, mints a Slack OAuth
access token bound to the chosen role, injects it as `Authorization: Bearer
<token>`, and streams JSON or SSE responses back unchanged. Agents never hold the
Slack token.

The Slack MCP server authenticates with **OAuth 2.0 (confidential client),
user-level permissions** — there is **no bot-token (`xoxb-…`) path**. Every token is
some specific person's, scoped to what they consented to.

> **This is not the same credential as the `slack` REST provider.** The `slack`
> REST provider injects a static bot token (`xoxb-…`, modelled as `api_key`). The
> Slack **MCP** server does not accept that token — it requires an OAuth user
> token. The two mounts therefore use different credentials and cannot share a
> credspec.

## How a request flows

Because Slack only issues user tokens, the question is **which user's**. Warden can hold
one person's grant and use it for everybody, or resolve each caller to their own — and
only the second is a production answer.

An OpenBao/Vault **OAuth secrets engine** holds each user's Slack refresh token from their
one-time consent and mints a fresh access token per request. Warden reads the calling
user's own credential, because the path is templated by their subject.

<p align="center"><img alt="An agent presents the user's ID token and its own identity to Warden, which authenticates to an external OpenBao or Vault with a KMS-signed assertion carrying user and agent claims, reads the path slack/creds templated by the user's subject where the OAuth secrets engine mints a fresh Slack access token from that user's stored refresh token, and injects it as a bearer token to the Slack MCP server" src="/images/warden-prov-mcp-slack-vault-minted-access-token.png" width="860"></p>

Warden reaches the store keylessly — it logs in with a signed assertion rather than a
stored token — so neither a Slack credential nor a store token sits in Warden's storage.
The `{{user.sub}}` template is what makes the read per-user: one person's Slack token can
never be served to another, enforced by the path rather than by policy alone.

This matters more on Slack than on most upstreams. A Slack user token carries that
person's channel membership and DM history, so serving one grant to every caller does not
merely blur attribution — it hands every agent user the reach of whoever consented.

This is [the chaining mode](/provider-backends/mcp/#chaining--from-openbaovault) from the
generic MCP page, pointed at a Slack OAuth engine.

## Prerequisites

- Docker and Docker Compose installed and running
- A **Slack app that is allowed to use MCP.** Slack restricts MCP to **internal
  apps** (built for and installed in your own workspace/org) or
  **directory-published** (Marketplace) apps — *unlisted apps are prohibited from
  using MCP*. The app must have a **fixed app ID**, and a **workspace admin** must
  approve the MCP client integration.
- That app configured as a **confidential OAuth client** (Client ID + Client
  Secret) with the **user-token scopes** covering the tools you want to expose
  (e.g. `channels:history`, `chat:write`, `search:read.public`), and a redirect
  URL you control registered on it
- An MCP client that supports remote MCP servers over HTTP (Claude Code, Cursor,
  Continue, Cline, Goose, ...)

:::note[New to Warden?]
Follow [Local dev setup](/provider-backends/local-dev-setup/) to start a local dev environment (Ory Hydra + a Warden dev server) before Step 1.
:::

## Step 1: Configure JWT Auth

Enable the JWT auth method and point it at your identity provider's JWKS endpoint. Enabling the mount and configuring the key source is covered once in [JWT auth](/auth-methods/jwt/#step-1-configure-the-key-source); the commands below are for the local dev setup.

> **Set this up before configuring the provider.** The provider resolves
> `auto_auth_path` per request — writing the config only checks that it is
> non-empty, not that the mount exists — so a gateway call fails with `no auth
> mount registered ... for implicit auth` if the referenced auth mount isn't
> there yet.

```bash
warden auth enable jwt
warden write auth/jwt/config '{
  "jwks_url": "http://localhost:4444/.well-known/jwks.json",
  "bound_issuer": "http://localhost:4444",
  "bound_audiences": ["warden"]
}'
```

### Enable audit logging

So every MCP call is recorded, enable a file audit device once per cluster (a
`warden server -dev` instance ships with none):

```bash
warden audit enable -file-path=/tmp/warden-audit.log file
```

Each gateway request then writes a request/response pair to that file — the agent
identity, the bound credential (`type`/`source_name`/`spec_name`), the policy
decision (the `mcp_decision` for MCP policy rules), and the upstream URL.

## Step 2: Mount and Configure the Provider

Enable the generic `mcp` provider at a path that identifies Slack, with a
description that names the product behind the mount. Because a `mcp` mount can
front any MCP server, the description is how agents and the discovery flow tell
mounts apart — set a clear one:

```bash
warden provider enable -path=slack-mcp -description="Slack MCP — workspace acme, user-consented" mcp
```

Verify the provider is enabled:

```bash
warden provider list
```

Configure the provider. **`mcp_url` is required — there is no default.** Point it
at Slack's MCP endpoint. `timeout` bounds a **single call** and defaults to
**60 seconds** — raise it when individual tool calls run long. A long-lived SSE session is
bounded by `listen_timeout` instead, which still defaults to 10 minutes:

```bash
warden write slack-mcp/config <<EOF
{
  "mcp_url": "https://mcp.slack.com/mcp",
  "auto_auth_path": "auth/jwt/",
  "max_body_size": 10485760
}
EOF
```

See [Provider configuration](/provider-backends/configuration/) for the full list of common config fields (`proxy_domains`, `timeout`, `tls_skip_verify`, `ca_data`, and more).

Verify the configuration:

```bash
warden read slack-mcp/config
```

## Step 3: Create a Role and Grant It

Create the role, then a virtual group that grants it to callers admitted through the JWT mount. The role lists both policies from Step 5 by name: the capability policy that grants the path and the MCP policy that governs the calls. The spec and the policies come in Steps 4 and 5; until they exist, the role write warns.

```bash
warden role create mcp-user -json '{
  "policies": ["mcp-slack-access", "mcp-slack-access-calls"],
  "cred_spec_name": "slack-mcp-creds",
  "provider_path": "slack-mcp/"
}'

warden identity group create mcp-user-agents -json '{
  "type": "virtual",
  "roles": ["mcp-user"],
  "rules": [
    { "mount": ["auth/jwt/"] }
  ]
}'
```

:::caution[In production, register the agent]
The group above grants the role to every agent the mount admits: fine for trying the provider, not for production. In production, register each agent: create an [entity](/identity/entities/) for it, have its team [sponsor](/identity/sponsors/) it, and grant the role through a [static group](/identity/groups/) that lists the entity. Mark the role `governed_only` so no virtual group can grant it. Claim the agent's native identity last ([Rolling out](/identity/entities/#rolling-out)); [Governing an agent](/tutorials/identity/govern-an-agent/) walks through it.
:::

A rule with only `mount` grants the role to every token the mount admits. Narrow it with the token's facts, as shown in [JWT auth](/auth-methods/jwt/#step-4-grant-the-role-with-a-group). See [Roles](/identity/roles/) and [Groups](/identity/groups/) for every field.

## Step 4: Create the Credential

The Slack MCP server is an OAuth 2.0 **resource server** that consumes user-scoped access
tokens. Something has to play the OAuth client, hold each user's refresh token, and mint a
fresh access token per request — either an OpenBao/Vault OAuth secrets engine (Option A) or
Warden itself (Option B).

Either way you need a registered Slack app first, because Slack does **not** support
Dynamic Client Registration. That is a click-by-click job with two easy-to-miss gates —
the app must be **enabled for MCP**, and **Token Rotation** must be on or Slack returns no
refresh token at all. It is written up in
[Appendix: Register the Slack app](#appendix-register-the-slack-app); come back here with
the **Client ID** and **Client Secret**.

Slack publishes OAuth server metadata for the MCP endpoint, so you can confirm
the endpoints below via discovery:

- `https://mcp.slack.com/.well-known/oauth-protected-resource`
- `https://mcp.slack.com/.well-known/oauth-authorization-server`

Two routes from here. **Option A resolves each caller to their own Slack grant** and is
what to run in production; Option B binds one person's consent to a spec everyone shares,
and is for trying the upstream out.

#### Option A: Per-user grants from OpenBao/Vault (recommended)

The flow in the diagram above. Each user consents once, into the store; Warden mints from
whichever grant belongs to the caller. The source is keyless, so no store token lives in
Warden either.

```bash
warden cred source create slack-vault-src -json '{
  "type": "hvault",
  "config": {
    "vault_address": "https://vault.example.com",
    "auth_method": "oidc_federation",
    "jwt_role": "warden-agents",
    "jwt_mount": "jwt",
    "audience": "https://vault.example.com"
  }
}'

warden cred spec create slack-mcp-creds -json '{
  "source": "slack-vault-src",
  "min_ttl": 600,
  "max_ttl": 3600,
  "config": {
    "mint_method": "oauth2",
    "subject_token_source": "warden_identity",
    "assertion_user_claims": "sub",
    "oauth2_mount": "slack",
    "credential_name": "{{user.sub}}"
  }
}'
```

Warden reads `slack/creds/<resolved name>` and the engine mints against that user's stored
grant. The mount needs a user leg (`user_auth_path`) — with no user on the request there is
no `{{user.sub}}` to resolve and the mint fails closed, which is the behaviour you want:
better a clear failure than quietly falling back to someone else's token.

Registering the Slack app with the engine and capturing each user's consent is
OpenBao/Vault-side setup — see [OAuth 3LO credential store](/federation/oauth-3lo-store/),
which also covers the enrollment contract (each user must be enrolled under the name
`credential_name` resolves to) and how a templated policy on the store gates it a second
time. The app registration above is the same either way.

#### Option B: A single consent held in Warden — development only

:::danger[Not for production]
This binds **one person's Slack grant** to a spec every caller then shares, so every agent
user acts with that person's channel and DM reach. It also cannot be provisioned without
someone at a browser. Use Option A in production.
:::

Create the `oauth2` source pointing at Slack's authorize and token endpoints:

```bash
warden cred source create slack-oauth-src -json '{
  "type": "oauth2",
  "config": {
    "auth_url": "https://slack.com/oauth/v2_user/authorize",
    "token_url": "https://slack.com/api/oauth.v2.user.access"
  }
}'
```

Create the spec carrying the app's OAuth client credentials, the pinned callback,
and the requested scopes. Write the payload to a file rather than passing it inline, so
the client secret never lands in shell history — `-json` takes `@file.json`, or `-` to
read stdin:

```bash
cat > slack-spec.json <<'EOF'
{
  "source": "slack-oauth-src",
  "min_ttl": 600,
  "max_ttl": 3600,
  "config": {
    "auth_method": "authorization_code",
    "client_id": "<your-client-id>",
    "client_secret": "<your-client-secret>",
    "redirect_uri": "http://127.0.0.1:8765/callback",
    "scopes": "channels:read channels:history chat:write users:read search:read.public"
  }
}
EOF

warden cred spec create slack-mcp-creds -json @slack-spec.json
rm slack-spec.json
```

Complete the one-time consent. Warden binds the pinned loopback port, opens the
browser to Slack, captures the authorization code on the redirect, and exchanges
it for tokens server-side — the client secret never leaves the server:

```bash
warden cred spec connect slack-mcp-creds
```

Re-run `connect` whenever you need to re-authorize — after revoking the grant,
changing the app's scopes, or rotating the secret. Add `-force` to replace a live
authorization without the confirmation prompt, or `-no-browser` on a headless
host to print the URL to open elsewhere.

> **Only got an access token, no refresh token?** Slack returns a refresh token
> only when the app has **Token Rotation** enabled (step 6 of
> [Appendix: Register the Slack app](#appendix-register-the-slack-app)). With it off, Slack issues a non-expiring access token and no refresh
> token — usable, but a long-lived secret that never auto-rotates. Enable Token
> Rotation on the app, then re-run `warden cred spec connect slack-mcp-creds
> -force` to obtain the rotating access + refresh pair.

Verify:

```bash
warden cred spec read slack-mcp-creds
```

The agent's effective access is the intersection of three things: the app's
configured scopes, what the user granted at consent time, and what the Warden
policy bound to the role permits (the MCP policy — see [Step 5](#step-5-create-a-policy)).
The OAuth token bounds what Slack will allow; the Warden policy can only narrow
it further, never widen it. See
[Token Scopes and Tool Availability](#token-scopes-and-tool-availability).

#### Record the acting user in the audit log

An audit record already captures **who made the request** — the agent identity
(`auth.principal_id` and the verified `auth.actors` chain). With the
authorization-code flow it can also capture **whose Slack identity was
forwarded** — the consenting user — so the two are correlated on every proxied
call.

That second identity travels in a separate, non-secret **`metadata`** block on
the credential, logged *in the clear* — distinct from the credential's `data`
(the raw token), which the audit layer HMAC-salts by default. Two **source-level**
settings control it:

- `metadata_fields` — comma-separated fields to copy into the metadata block
  (default `sub`; empty disables).
- `introspection_url` — Slack user tokens are **opaque** (not JWTs), so Warden
  cannot decode identity locally. Warden GETs this endpoint once per token mint
  with the access token attached and copies **top-level scalar** fields from the
  JSON response.

Slack's `auth.test` needs no extra scope and returns flat `user_id`, `user`,
`team_id`, `team` fields (use it rather than the nested `users.identity`, whose
`user.id`/`user.email` live under a sub-object that the top-level extractor skips):

```bash
warden cred source update slack-oauth-src -json '{
  "config": {
    "introspection_url": "https://slack.com/api/auth.test",
    "metadata_fields": "user_id,user,team_id"
  }
}'
```

A response audit event for an MCP call then carries both axes — the agent that
called, and the Slack user it acted as — while the token stays salted:

```json
{
  "type": "response",
  "auth": {
    "principal_id": "agent-alpha",
    "actors": [{ "subject": "agent-alpha" }]
  },
  "response": {
    "credential": {
      "type": "oauth_bearer_token",
      "source_name": "slack-oauth-src",
      "spec_name": "slack-mcp-creds",
      "metadata": { "user_id": "U12345678", "user": "grace", "team_id": "T12345678" },
      "data": { "api_key": "hmac-sha256:..." }
    }
  }
}
```

> Slack returns HTTP 200 even on auth errors (`{"ok": false, ...}`). Warden's
> introspection is best-effort: a response with no matching fields yields no
> metadata rather than failing the mint. `auth.test` exposes only non-sensitive
> identifiers; if you capture a sensitive field instead, add its path to the audit
> device's `salt_fields` (e.g. `response.credential.metadata.email`) to HMAC it
> rather than log it in the clear.

## Step 5: Create a Policy

MCP traffic passes through two complementary layers of authorization. The minted
Slack access token is the security boundary — its scopes and the consenting
user's workspace permissions bound what the agent can actually do in Slack
regardless of what Warden lets through. On top of that, Warden's MCP policies
provide governance-style restrictions enforced at the
gateway: allow- and deny-lists for JSON-RPC methods, tool names, resource URIs,
prompt names, and selected tool arguments.

An MCP policy is **body-authoritative** and **deny-by-default** — Warden
strict-parses the JSON-RPC body and a block grants only what it allow-lists
(`initialize`, `ping`, `notifications/*` and `server/discover` stay exempt for the handshake and discovery). See
[Body-Authoritative Authorization](/identity/policies/mcp/#body-authoritative-authorization)
for the full semantics and [Denial reasons](/identity/policies/mcp/#denial-reasons) for the
`rule_type` values recorded on each decision.

All examples below use `capabilities = ["create", "read", "delete"]` — the three
MCP Streamable HTTP verbs on the `/gateway/` URL (POST for JSON-RPC, GET for the
SSE stream, DELETE for session terminate). MCP policy enforcement only fires on the
POST half.

The simplest setup grants the gateway and leans on the OAuth token's scopes for
everything:

```bash
warden policy write mcp-slack-access - <<EOF
path "slack-mcp/role/+/gateway*" {
  capabilities = ["create", "read", "delete"]
}
EOF

warden policy write -type mcp mcp-slack-access-calls - <<EOF
path "slack-mcp/role/+/gateway*" {
  methods   { allowed = ["*"] }
  tools     { allowed = ["*"] }
  resources { allowed = ["*"] }
  prompts   { allowed = ["*"] }
}
EOF
```

Bind **both** names on the role — an MCP policy comes into scope by being
listed in the role's `policies`, exactly like a capability policy.

A policy that restricts the agent to a vetted set of Slack tools:

```bash
warden policy write mcp-slack-readonly - <<EOF
path "slack-mcp/role/+/gateway*" {
  capabilities = ["create", "read", "delete"]
}
EOF

warden policy write -type mcp mcp-slack-readonly-calls - <<EOF
path "slack-mcp/role/+/gateway*" {
  methods { allowed = ["tools/list", "tools/call", "resources/list", "resources/read"] }
  tools { allowed = ["list_channels", "get_messages", "get_thread", "search_messages"] }
}
EOF
```

An open-then-subtract shape — allow every method and tool, then blocklist the
dangerous ones. Under deny-by-default the `["*"]` allow-lists are required; the
`denied` list carves exceptions out of them. It is
[final](/identity/policies/mcp/#several-mcp-policies): no other policy on the role can allow what it
names.

```bash
warden policy write mcp-slack-safe - <<EOF
path "slack-mcp/role/+/gateway*" {
  capabilities = ["create", "read", "delete"]
}
EOF

warden policy write -type mcp mcp-slack-safe-calls - <<EOF
path "slack-mcp/role/+/gateway*" {
  methods { allowed = ["*"] }
  tools {
    allowed = ["*"]
    denied  = ["delete_*", "remove_*", "archive_channel"]
  }
}
EOF
```

Argument-level gates restrict the *values* passed to `tools/call`. A per-call
CEL `condition` reads `call.args.<key>` from the parsed body — guard with
`has(...)` (or optional `?` access) so a tool that doesn't take `channel_id`
at all isn't affected. The policy below permits posting, but only to an approved
set of channels:

```bash
warden policy write mcp-slack-approved-channels - <<EOF
path "slack-mcp/role/+/gateway*" {
  capabilities = ["create", "read", "delete"]
}
EOF

warden policy write -type mcp mcp-slack-approved-channels-calls - <<EOF
path "slack-mcp/role/+/gateway*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["post_message"] }
  condition = "!has(call.args.channel_id) || call.args.channel_id in ['C0123456789', 'C0987654321']"
}
EOF
```

When a request hits the MCP policy gate and is denied, Warden returns HTTP 403
with a structured JSON body and an RFC 6750 `WWW-Authenticate` header; MCP client
SDKs surface this to the agent as a tool-call failure with an actionable message.
The audit log records the matched rule and the offending tool/parameter so
operators can debug policy decisions centrally. An MCP mount with **no MCP policy
in scope denies every call** (`no_mcp_policy`) — there is no pass-through default,
so to let the OAuth token's scopes alone enforce authorization, write a wildcard
MCP policy that allows every method and tool.

## Step 6: Point an MCP Client at Warden

Get a JWT from your identity provider — see [Obtaining a JWT](/auth-methods/jwt/#obtaining-a-jwt) (the local dev setup issues one from Hydra). Export it as `$JWT_TOKEN`.

Configure your MCP client to point at the Warden mount. The URL pattern is:

```
${WARDEN_ADDR}/v1/slack-mcp/role/{role}/gateway
```

> **No trailing slash after `gateway`.** Slack's MCP endpoint is
> `https://mcp.slack.com/mcp` (no trailing slash) and **301-redirects**
> `…/mcp/`. Warden forwards the path after `gateway` verbatim, so end the URL at
> `gateway` (not `gateway/`) to hit `…/mcp` exactly. This is the opposite of
> GitHub's and GCP's MCP mounts, whose upstreams expect the trailing slash.

For Claude Code, Cursor, Continue, Cline, Goose, and other clients that accept
Streamable HTTP MCP servers via a JSON config block:

```json
{
  "mcpServers": {
    "slack": {
      "type": "http",
      "url": "${WARDEN_ADDR}/v1/slack-mcp/role/mcp-user/gateway",
      "headers": {
        "Authorization": "Bearer ${JWT_TOKEN}"
      }
    }
  }
}
```

> **Heads-up on `${VAR}` in headers.** MCP clients vary in what they substitute
> in `.mcp.json`. Claude Code and Cursor expand `${VAR}` in stdio `env` blocks
> and in the `url` field, but **HTTP-transport `headers` values are a known
> gap** — the literal `${JWT_TOKEN}` string ships on the wire. For the
> `Authorization` header (and the routing headers in the next example), paste the
> actual values instead of `${...}` placeholders, or run the JSON through
> `envsubst` at deploy time.

> **Warden replaces the client-side Slack OAuth flow.** Pointing an MCP client
> straight at `https://mcp.slack.com/mcp` would make the client perform Slack's
> OAuth dance itself. Through Warden the client never sees Slack's OAuth — Warden
> already holds the consented token and injects it. The client only authenticates
> to Warden (JWT/cert).

### Claude Code (CLI)

Add the server straight from the command line instead of hand-editing the JSON.
The shell expands `$JWT_TOKEN` when the command runs, so the token is written into
the config as a literal value — sidestepping the header-substitution gap noted
above:

```bash
claude mcp add --transport http slack \
  "${WARDEN_ADDR}/v1/slack-mcp/role/mcp-user/gateway" \
  --header "Authorization: Bearer ${JWT_TOKEN}"
```

This writes a `local`-scope entry (visible only to you, only in this directory)
by default. Add `--scope project` to write a shared `.mcp.json` you can commit, or
`--scope user` to make it available across all your projects.

Confirm Claude Code registered it and completes the MCP handshake — this is where
a missing lifecycle method in your policy (see Step 5) would surface as a hang:

```bash
claude mcp list
```

Then just ask Claude to use it; it discovers whatever tools your policy and the
consented token allow:

```
> Summarize the last 20 messages in #incidents and list any unresolved threads.
```

The `role` segment in the URL selects which credential spec — and thus which
consented Slack identity — backs the calls, via the role's `cred_spec_name`
binding from Step 3 (here, `slack-mcp-creds`). The Hydra JWT is short-lived —
when it expires, refresh it, then `claude mcp remove slack` and re-add with the
new token.

### Header-routed alternative

Some MCP clients dislike long URLs, or you want one base URL to mux several
Warden providers. Pass the mount path as `X-Warden-Provider`, the namespace as
`X-Warden-Namespace`, and the role as `X-Warden-Role` instead — Warden
synthesises the canonical gateway path from the headers. Look up the mount path by
its description first (several `mcp` mounts may front different products, so match
on `description`, not `type`):

```bash
path=$(warden provider list -o json | jq -r '.[] | select(.description=="Slack MCP — workspace acme, user-consented") | .path' | head -1)
```

The `path` is what `warden provider list` returns (e.g., `slack-mcp/`,
`team-comms/slack-mcp/`), **not** the literal string `mcp` — Warden routes on the
mount path, not the provider type.

```json
{
  "mcpServers": {
    "slack": {
      "type": "http",
      "url": "${WARDEN_ADDR}/",
      "headers": {
        "Authorization": "Bearer ${JWT_TOKEN}",
        "X-Warden-Provider": "slack-mcp/",
        "X-Warden-Namespace": "<namespace>",
        "X-Warden-Role": "mcp-user"
      }
    }
  }
}
```

The same caveat applies here as above: paste the actual mount path, namespace,
role, and (if you're not handing the file to `envsubst`) JWT in the `headers`
map — `${VAR}` placeholders in HTTP-transport headers don't get expanded by the
major clients today.

### Smoke-test with curl

List the tools the server exposes:

```bash
curl -X POST "${WARDEN_ADDR}/v1/slack-mcp/role/mcp-user/gateway" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Call a tool (the tool name depends on the Slack MCP server's catalog):

```bash
curl -X POST "${WARDEN_ADDR}/v1/slack-mcp/role/mcp-user/gateway" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"post_message","arguments":{"channel":"C0123456789","text":"deploy complete"}}}'
```

End the URL at `gateway` with **no trailing slash** — Warden forwards the path
after `gateway` verbatim, so `gateway` maps to `https://mcp.slack.com/mcp` while
`gateway/` would map to `https://mcp.slack.com/mcp/`, which Slack 301-redirects.

### Troubleshooting

- **`HTTP 400` with `"App is not enabled for Slack MCP server access"`** (JSON-RPC
  `code: -32600`). The Slack app hasn't been enabled for MCP. Open the app's
  **Agents & AI Apps** page (`https://api.slack.com/apps/<APP_ID>/app-assistant`)
  and turn on the **Model Context Protocol** toggle (Step 2 of *Register the Slack
  app*). Warden is working — the request reached Slack and Slack rejected it. The
  error body even links to the exact app settings page.
- **`HTTP 301`.** The upstream URL ended in a trailing slash (`…/mcp/`). Ensure the
  client URL ends at `gateway` (no trailing slash) and `mcp_url` is
  `https://mcp.slack.com/mcp`.
- **Consent returned only an access token, no refresh token.** Token Rotation is
  off on the app — see step 6 of
  [Appendix: Register the Slack app](#appendix-register-the-slack-app).

## TLS Certificate Authentication

Steps 1, 3 and 6 above use JWT authentication. Alternatively, you can authenticate
with a TLS client certificate. This is useful for workloads that already have
X.509 certificates — Kubernetes pods with cert-manager, VMs with machine
certificates, or SPIFFE X.509-SVIDs from a service mesh.

:::note[Prerequisite]
Certificate auth requires mTLS on the Warden listener so the client certificate can be presented during the handshake. See [Enabling mTLS on the listener](/auth-methods/cert/#enabling-mtls-on-the-listener).
:::

The provider mount, the role, the credential and the policies are identical — the
`mcp-slack-access` policies from Step 5 work for either auth method. Replace the
JWT mount, the provider's `auto_auth_path`, the group and the client setup with the
following.

### Enable Cert Auth

```bash
warden auth enable cert
```

### Configure Trusted CA

Provide the PEM-encoded CA certificate that signs your client certificates:

```bash
warden write auth/cert/config trusted_ca_pem=@/path/to/ca.pem
```

### Configure Provider for Cert Auth

Update the provider config to point at the cert auth mount:

```bash
warden write slack-mcp/config <<EOF
{
  "mcp_url": "https://mcp.slack.com/mcp",
  "auto_auth_path": "auth/cert/",
  "max_body_size": 10485760
}
EOF
```

### Grant the Role to Certificates

Grant `mcp-user` with a group whose rule trusts the cert mount and matches the certificate's common name:

```bash
warden identity group create mcp-user-agents -json '{
  "type": "virtual",
  "roles": ["mcp-user"],
  "rules": [
    { "mount": ["auth/cert/"], "cn": ["agent-*"] }
  ]
}'
```

Selectors take glob patterns. A rule can also match `serial`, `ou`, `org`, `dns_san`, `email_san`, `uri_san` or `ca`. See [Grant the role with a group](/auth-methods/cert/#step-4-grant-the-role-with-a-group).

For MCP-client mTLS patterns (local terminating sidecar, or `mcp-remote` as a
Node bridge) and role selection with a certificate, see the equivalent section in
the [generic provider README](/provider-backends/mcp/#tls-certificate-authentication) — the
patterns are identical; substitute this mount's `path` (`slack-mcp/`) for the
provider value in the header-routed configs.

## Token Scopes and Tool Availability

The Slack MCP server enforces Slack's OAuth model on the user token, so the
**upstream ceiling** on what a tool can do is set by the token's user scopes and
the consenting user's workspace permissions — Warden policy can narrow this but
never widen it. A `tools/call` that fails with a Slack permission error
(`missing_scope`, `not_in_channel`, …) means the app lacks a required user scope
or the consenting user can't see that resource; a `tools/call` denied by Warden
with a `403` + RFC 6750 `WWW-Authenticate` header (and a `rule_type` in the audit
log) means the [Step 5](#step-5-create-a-policy) MCP policy blocked it. Read
the error to tell the two layers apart.

Common mappings (Slack **user-token** scopes):

| Tool family | Slack user scope |
|-------------|------------------|
| List channels | `channels:read`, `groups:read` |
| Read messages / history | `channels:history`, `groups:history` |
| Post messages | `chat:write` |
| Look up users | `users:read` |
| Search | `search:read.public` |

Provision the Slack app with the user scopes covering the intended tool surface.
Because access is user-scoped, an agent acting through this mount can only reach
what the consenting user can — re-run `warden cred spec connect slack-mcp-creds`
to re-consent after changing scopes.

**Rotate the OAuth client secret** by updating the spec, then re-running consent:

```bash
printf '{"config":{"client_secret":"%s"}}' "$(cat /path/to/new-client-secret)" \
  | warden cred spec update slack-mcp-creds -json -
warden cred spec connect slack-mcp-creds -force
```

Then remove the old secret from the Slack app's **OAuth & Permissions** settings.


## Appendix: Register the Slack app

Slack's MCP overview documents the *requirements* but not the click-by-click app
setup, so the steps below combine the MCP-specific constraints (from Slack's
docs) with Slack's standard app-creation flow. Exact UI labels may shift.

1. **Create the app.** Go to <https://api.slack.com/apps>, sign in to the
   workspace/org that will use it, and click **Create New App → From scratch**.
   Enter a name (e.g. `warden-mcp`) and pick the workspace, then **Create App**.

2. **Enable the app for MCP — this is the gate that bites silently.** In the app
   config under **Agents & AI Apps** (URL `https://api.slack.com/apps/<APP_ID>/app-assistant`),
   enable the Agents & AI Apps feature, then turn on the **Model Context Protocol**
   toggle. Skipping this is *not* caught at consent time — the OAuth flow succeeds
   and tokens mint fine, but every MCP call returns HTTP 400 with
   `{"error":{"code":-32600,"message":"App is not enabled for Slack MCP server access..."}}`.
   Enabling the feature also unlocks the assistant-related scopes.

3. **Keep it internal — this is the MCP gate.** Under **Settings → Manage
   Distribution**, leave **public distribution OFF**. Slack permits **internal**
   apps (installed only in your own org) or **Marketplace-published** apps, and
   **prohibits "unlisted" apps** — one where public distribution is on but the app
   was never listed. So keep it private (internal), or go all the way to a
   Marketplace listing; don't stop in between. If your workspace enforces app
   approval, a **workspace admin** must approve the app (Slack admin console →
   **Manage apps**).

4. **Add the user-token scopes.** Under **OAuth & Permissions → Scopes → User
   Token Scopes** (not *Bot* Token Scopes — the MCP server uses the user-token
   `v2_user` flow), add the scopes for the tools you'll expose, e.g.
   `channels:history`, `channels:read`, `chat:write`, `users:read`,
   `search:read.public`. See
   [Token Scopes and Tool Availability](#token-scopes-and-tool-availability).

5. **Register the redirect URL.** Under **OAuth & Permissions → Redirect URLs →
   Add New Redirect URL**, enter the loopback callback Warden will use — it must
   **exactly match** the `redirect_uri` on the cred spec below, e.g.
   `http://127.0.0.1:8765/callback`. Click **Add → Save URLs**.

6. **Enable Token Rotation.** Under **OAuth & Permissions**, turn on **Token
   Rotation**. This is required for Warden's refresh-on-demand model: *without it,
   Slack issues a long-lived, non-expiring access token and **no refresh token**,*
   so the consent in the next section returns only an access token. With it on,
   the OAuth response carries a 12-hour access token (`xoxe.` prefix,
   `expires_in: 43200`) **and** a refresh token, which Warden seals and rotates.
   ⚠️ **Irreversible** — once enabled, token rotation cannot be turned off, so test
   on a throwaway app first if you're unsure.

7. **Grab the credentials.** Under **Basic Information → App Credentials**, copy
   the **Client ID** and **Client Secret** (and note the **App ID** — Slack
   requires a fixed app ID for MCP). Store the client secret in a file for the
   next step so it never lands in shell history.

8. **Install / get admin approval.** Under **OAuth & Permissions → Install to
   Workspace**, review the requested user scopes and authorize. If admin approval
   is required, an admin approves it in the admin console.
