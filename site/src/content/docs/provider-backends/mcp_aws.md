---
title: "AWS MCP"
description: "Front an AWS-hosted MCP server with Warden: the agent and the user it acts for are both authenticated, the agent is federated into short-lived STS credentials, and the tool call is signed with SigV4."
---

The `mcp_aws` provider enables proxied access to AWS-hosted MCP (Model Context Protocol) servers through Warden. MCP clients (Claude Code, Cursor, Continue, Cline, Goose, ...) point at Warden instead of the AWS MCP endpoint; Warden authenticates the caller, mints short-lived STS credentials bound to the chosen role, signs the upstream request with AWS SigV4, and streams JSON or SSE responses back unchanged. Agents never hold an IAM access key.

The same provider fronts both **AWS's hosted MCP Server** (the GA product reached at `aws-mcp.{region}.api.aws/mcp`, which exposes a single `call_aws` tool that gives agents access to every AWS API) and **customer-owned MCP servers hosted on Bedrock AgentCore Runtime or Gateway** (where the tools and their argument shapes are whatever the customer's server exposes). One mount per upstream — describe each mount so operators and agents can pick the right one.

## How a request flows

Unlike the [`aws` provider](/provider-backends/aws/), this mount can carry **two
principals**: the agent making the call, and the user it is acting for. Both are
authenticated by Warden. Only the **agent** is described to AWS: an IAM trust policy for a
custom issuer can bind only `sub`, `aud` and session tags, so the user stays in Warden,
where policy can require them, bind them to the agent, and decide what they reach.

The recommended setup stores **no AWS credentials at all**.

<p align="center"><img alt="An agent presents both the user's ID token and its own identity to Warden, which authenticates both, builds an assertion for the agent, has an external KMS sign it, trades it at AWS STS for temporary credentials, and signs the MCP JSON-RPC call to the AWS MCP server with SigV4" src="/images/warden-prov-mcp-aws-oidc-fed.png" width="860"></p>

1. The user authenticates and the agent holds their ID token.
2. The agent calls Warden presenting **both** credentials — the user's token and its own
   identity — and asserts a role. Warden authenticates each against its own auth mount.
3. The asserted role selects the credential spec. Warden builds the assertion that spec
   calls for: the agent's subject, with its role and any projected metadata as **session
   tags**. It goes to an **external KMS** unsigned.
4. The KMS returns it signed. No signing key lives in Warden.
5. Warden presents it to **STS** as `AssumeRoleWithWebIdentity` against the spec's
   `role_arn`.
6. STS verifies it against the trusted issuer and returns temporary credentials.
7. Warden signs the MCP JSON-RPC call with SigV4 and forwards it upstream.

An IAM trust policy conditions on the agent's `sub` and its session tags — say,
`aws:RequestTag/warden_role` — and the role's permission policies can read the tags as
`aws:PrincipalTag/<key>`. The user never reaches STS: a raw user id in `sub` would carry no
namespace beside it, so any Warden namespace could mint it. To vary what a tool call reaches
by the human behind it, give each population its own Warden role and spec, and bind the
user to the agent with a [CEL condition](/identity/cel-conditions/#agent-acting-for-a-user).
To reach the AWS MCP Server **as the user** instead, through your identity provider, see
[ID-JAG with AWS](/credential-drivers/token-exchange/#the-aws-mcp-server-as-the-user).

:::note[Steps 3–6 run only on a cache miss]
Warden caches the minted credential, so most tool calls skip straight from step 2 to step
7. No assertion is built, the KMS is not called, and STS is not called — the assertion is
materialized only after a miss is confirmed, so a hit costs nothing.

The entry is keyed by namespace, the agent's token id, the spec name **and the user's token
id**, so one user's STS credentials are never served to another. It lives for the shorter
of the credential's own lease and the session, and an expired entry counts as a miss and
re-mints. Concurrent misses for one key are coalesced into a single mint.

Either principal re-authenticating yields a new token id and therefore a fresh mint, which
is what makes revoking either one take effect.
:::

The KMS leg is optional, and **recommended in production**: with a
[`signer` stanza](/configuration/signer/) configured, Warden holds no key material at all —
the issuer's private key stays in the KMS and Warden only ever asks it to sign. Omit the
stanza and the issuer signs with a locally held key instead. The exchange at STS is
identical either way, so the diagram covers both.

### When you must store IAM keys

Where you cannot create an OIDC trust relationship, Warden holds IAM keys in encrypted
storage and rotates them.

<p align="center"><img alt="Warden resolves the asserted role to a credential spec, reads that spec's IAM keys from encrypted storage, calls STS AssumeRole for temporary credentials, and signs the MCP JSON-RPC call to the AWS MCP server with SigV4" src="/images/warden-prov-mcp-aws-static-sts.png" width="860"></p>

Steps 3 and 4 become a storage read instead of a signing call, and step 5 is a plain
`AssumeRole`. The user is still authenticated at step 2 — the mount is still a protected
resource, and policy can still require a user. What changes is what Warden holds: a
long-lived IAM key, which federation removes entirely.

Caching behaves the same way: steps 3–6 run only on a miss, and the entry is still keyed
per user, so two people sharing an agent still get separate STS sessions.

## Credential modes

| Mode | Supported | How |
|---|---|---|
| **Keyless federation** ✅ *recommended* | Yes | `auth_method=oidc_federation`. **Nothing stored.** |
| **Stored root → short-lived mint** | Yes | `auth_method=static`; IAM keys in Warden storage, rotated automatically |
| **Static inline** | No | Every mode mints through STS |
| **Chaining** | No | An `aws` source takes no `secret_spec`, so nothing can feed it |
| **Delegated user token** | No | The upstream is signed with SigV4, not a forwarded bearer token |

See the [AWS credential driver](/credential-drivers/aws/) for every source and spec key,
and [Delegation](/concepts/delegation/) for how the two principals are established.

## Why use Warden in front of this?

AWS ships its own client-side helper, `mcp-proxy-for-aws`, that signs MCP requests with SigV4 using credentials it reads from the local AWS configuration (env vars, profile, IMDS, process provider). Running it works, but it pushes the security boundary all the way down to every agent host: an `~/.aws/credentials` file on each laptop, each container, each CI runner. Compromise one host, leak whatever IAM that profile holds.

With Warden in front:

- **Clients present an identity Warden recognizes, never IAM credentials.** That identity is whatever the operator's chosen Warden auth method accepts — a short-lived JWT (issued by an OIDC provider, or a Kubernetes cluster), or a TLS client certificate presented during the mTLS handshake (cert-manager, SPIFFE, machine certificates). No IAM access keys on the agent host. No `~/.aws/credentials`, no `AWS_ACCESS_KEY_ID`, no profile.
- **STS credentials are minted per request** by the `aws` source driver and live inside the Warden server only. They never leave the broker.
- **Revocation is "delete the role"**, not "rotate keys on N machines". The next request mints fresh credentials under the new policy; nothing on the agent side changes.
- **Every signed call lands in CloudTrail** tied to the assumed-role identity and (via Warden's audit log) to the originating Warden session. The audit trail joins both sides.

For a single developer with a laptop and personal AWS creds, `mcp-proxy-for-aws` is fine. For a fleet of agents — production workflows, CI runners, shared dev environments — having Warden broker the credentials is the difference between credential hygiene that scales and a sprawling credential surface.

## Prerequisites

- Docker and Docker Compose installed and running
- An AWS account with an **IAM role** the broker assumes on the agent's behalf, carrying
  permissions for the AWS operations the agent will make
- An MCP client that supports remote MCP servers over HTTP (Claude Code, Cursor, Continue, Cline, Goose, ...)

On the keyless path that role's trust policy allows `sts:AssumeRoleWithWebIdentity` **and
`sts:TagSession`** from an **IAM OIDC identity provider** pointed at Warden's issuer — see
[Keyless credentials](/federation/keyless-credentials/). There is **no IAM user and no
access key** to create. Turn on trusted identity propagation on that provider, and
CloudTrail names the agent behind each call; see
[Name the agent in CloudTrail](/provider-backends/aws/#name-the-agent-in-cloudtrail).

Falling back to stored keys adds one: permanent IAM credentials for an identity holding
`sts:AssumeRole` on the target role, which stay inside Warden's credential source and never
reach the agent. The [`aws` provider's appendix](/provider-backends/aws/#appendix-iam-setup-for-stored-keys)
covers creating that user and its policies.

:::note[New to Warden?]
Follow [Local dev setup](/provider-backends/local-dev-setup/) to start a local dev environment (Ory Hydra + a Warden dev server) before Step 1.
:::

## Step 1: Configure JWT Auth

Enable the JWT auth method and point it at your identity provider's JWKS endpoint. Enabling the mount and configuring the key source is covered once in [JWT auth](/auth-methods/jwt/#step-1-configure-the-key-source); the commands below are for the local dev setup.

:::caution[Auth paths are not checked against mounted backends]
`auto_auth_path` is required to be non-empty, but Warden does **not** verify that the mount
it names actually exists — nor for `user_auth_path`. A typo is accepted
at write time and surfaces only when a request arrives and fails to authenticate. Enable
the auth mounts first, and re-read the config after writing it.
:::

```bash
warden auth enable jwt
warden write auth/jwt/config '{
  "jwks_url": "http://localhost:4444/.well-known/jwks.json",
  "bound_issuer": "http://localhost:4444",
  "bound_audiences": ["warden"]
}'
```

## Step 2: Mount and Configure the Provider

Enable the `mcp_aws` provider at a path of your choice:

```bash
warden provider enable mcp_aws
```

To mount at a custom path — useful when you intend to mount more than one (one per AWS deployment pattern, or one per region):

```bash
warden provider enable -path=aws-mcp -description "AWS MCP Server (us-east-1) — S3+DynamoDB reach" mcp_aws
```

Verify the provider is enabled:

```bash
warden provider list
```

Configure the provider. For the GA AWS MCP Server, the default URL resolves the signing region automatically; for Bedrock AgentCore or non-standard hosts, you may need to set `region` explicitly.

`timeout` bounds a **single call** and defaults to **60 seconds** — raise it only if
individual tool calls genuinely run long. A long-lived SSE session is bounded by
`listen_timeout` instead, which defaults to 10 minutes. Before v0.20.0 `timeout` covered
the whole session and defaulted to 10 minutes, so a mount carrying `"timeout": "10m"` from
an older setup is now granting every single call ten minutes.

```bash
warden write mcp_aws/config <<EOF
{
  "mcp_aws_url": "https://aws-mcp.us-east-1.api.aws/mcp",
  "auto_auth_path": "auth/jwt/",
  "max_body_size": 10485760
}
EOF
```

For a customer-owned MCP server on Bedrock AgentCore Runtime:

```bash
warden write mcp_aws/config <<EOF
{
  "mcp_aws_url": "https://runtime.bedrock-agentcore.us-east-1.amazonaws.com/agents/myMcp/invocations",
  "auto_auth_path": "auth/jwt/",
  "max_body_size": 10485760
}
EOF
```

For hosts where the signing region cannot be inferred from the URL (GovCloud, China partition, custom test hosts), set `region` explicitly:

```bash
warden write mcp_aws/config <<EOF
{
  "mcp_aws_url": "https://my-mcp.example.com/mcp",
  "region": "us-west-2",
  "auto_auth_path": "auth/jwt/",
  "max_body_size": 10485760
}
EOF
```

### Carrying the user as well as the agent

Everything above authenticates the **agent** only. To make the mount carry a user too — the
two-principal flow the diagrams show — add `user_auth_path`, naming the auth mount that
authenticates them:

```bash
warden write mcp_aws/config <<EOF
{
  "user_auth_path": "auth/user-oidc/"
}
EOF
```

That single key makes the mount a **protected resource**, which changes how credentials
arrive on the wire:

| | Agent-only mount | With `user_auth_path` |
|---|---|---|
| `Authorization` | the agent | **the user** |
| The agent presents | — | `X-Warden-Agent-Token`, or a client certificate |

An agent that used to send its own token in `Authorization` must move to
`X-Warden-Agent-Token` when you set this, or its request resolves to the wrong principal.
Sending both `X-Warden-Token` and `Authorization` to a protected-resource mount is a `400`.

The user is admitted with no role: the user token's audience is bound by the user auth
mount's `bound_audiences`, or by this mount's resource identifier. A config write is a
partial update, so the keys you omit keep their values. See
[Delegation](/concepts/delegation/) for the full model, and
[Protected resource metadata](/cli/protected-resource/) for the `401` challenge that tells
a client where to authenticate.

See [Provider configuration](/provider-backends/configuration/) for the full list of common config fields (`proxy_domains`, `timeout`, `tls_skip_verify`, `ca_data`, and more).

Verify the configuration:

```bash
warden read mcp_aws/config
```

## Step 3: Create a Role and Grant It

Create the role, then a virtual group that grants it to callers admitted through the JWT mount. The role lists both policies from Step 5 by name: the capability policy that grants the path and the MCP policy that governs the calls. The spec and the policies come in Steps 4 and 5; until they exist, the role write warns.

```bash
warden role create s3-reader -json '{
  "policies": ["mcp-aws-s3-readonly", "mcp-aws-s3-readonly-calls"],
  "cred_spec_name": "aws-s3-reader",
  "provider_path": "mcp_aws/"
}'

warden identity group create s3-reader-agents -json '{
  "type": "virtual",
  "roles": ["s3-reader"],
  "rules": [
    { "mount": ["auth/jwt/"] }
  ]
}'
```

:::caution[In production, register the agent]
The group above grants the role to every agent the mount admits: fine for trying the provider, not for production. In production, register each agent: create an [entity](/identity/entities/) for it, have its team [sponsor](/identity/sponsors/) it, and grant the role through a [static group](/identity/groups/) that lists the entity. Mark the role `governed_only` so no virtual group can grant it. Claim the agent's native identity last ([Rolling out](/identity/entities/#rolling-out)); [Governing an agent](/tutorials/identity/govern-an-agent/) walks through it.
:::

A rule with only `mount` grants the role to every token the mount admits. Narrow it with the token's facts, as shown in [JWT auth](/auth-methods/jwt/#step-4-grant-the-role-with-a-group). See [Roles](/identity/roles/) and [Groups](/identity/groups/) for every field.

## Step 4: Create a Credential Source and Spec

An `aws` credential source configured for another provider can be reused here unchanged —
`mcp_aws` consumes the same source-and-spec shape. Skip to Step 5 if you have one. Every
source and spec key is documented on the
[AWS credential driver page](/credential-drivers/aws/).

### 4a. Keyless federation (recommended)

A federated source stores nothing and takes **no `rotation_period`** — there is no secret
to rotate:

```bash
warden cred source create aws-src -json '{
  "type": "aws",
  "config": {
    "auth_method": "oidc_federation",
    "region": "us-east-1",
    "audience": "sts.amazonaws.com"
  }
}'
```

`subject_token_source=warden_identity` makes Warden mint the assertion. A new spec on an
AWS source is stored with
[`assertion_profile=aws`](/federation/assertion-claims/#the-aws-profile): the agent's role
travels as the `warden_role` session tag, written `<namespace ID>/<role>`, and each key named
in `assertion_metadata_claims` as a tag of its own:

```bash
warden cred spec create aws-s3-reader -json '{
  "source": "aws-src",
  "min_ttl": 600,
  "max_ttl": 7200,
  "config": {
    "mint_method": "sts_assume_role",
    "subject_token_source": "warden_identity",
    "role_arn": "arn:aws:iam::<ACCOUNT_ID>:role/s3-reader-role",
    "ttl": "1h",
    "assertion_metadata_claims": "team"
  }
}'
```

The role's trust policy must allow **`sts:TagSession`** beside
`sts:AssumeRoleWithWebIdentity`, or STS refuses the tagged token; it can then condition on
`aws:RequestTag/warden_role` (`root/aws-user` for a role `aws-user` of the root namespace) and
`aws:RequestTag/team`. To mint without tags, set
`assertion_profile=default` on the spec. Tag keys must be valid AWS tag keys, at most 49 of
them besides the role.

`assertion_user_claims` is accepted here, and fails closed on a claim the user's login
does not carry, but on an AWS source it **never puts the user in the assertion** — it only
feeds `{{user.<claim>}}` request templating. See
[Assertion claims](/federation/assertion-claims/#when-a-user-is-disclosed).

### 4b. Stored IAM keys

The source holds a permanent IAM access key Warden uses to call STS. It needs an IAM user
and its keys — the [`aws` provider's appendix](/provider-backends/aws/#appendix-iam-setup-for-stored-keys)
has that setup, including the `sts:AssumeRole` policy the user requires.

```bash
warden cred source create aws-src -json '{
  "type": "aws",
  "rotation_period": 86400,
  "config": {
    "auth_method": "static",
    "access_key_id": "<AccessKeyId>",
    "secret_access_key": "<SecretAccessKey>",
    "region": "us-east-1"
  }
}'

warden cred spec create aws-s3-reader -json '{
  "source": "aws-src",
  "min_ttl": 600,
  "max_ttl": 7200,
  "config": {
    "mint_method": "sts_assume_role",
    "role_arn": "arn:aws:iam::<ACCOUNT_ID>:role/s3-reader-role",
    "ttl": "1h"
  }
}'
```

`rotation_period` is how often Warden rotates the source's IAM access keys — integer
seconds in JSON. Longer periods are acceptable when the IAM user only holds
`sts:AssumeRole`; `43200`–`86400` (12–24h) suits stricter environments.

### Either way

Each request mints a fresh STS session bound to the target role. The session lives `ttl`
(clamped by `min_ttl`/`max_ttl`); subsequent requests mint new sessions. SigV4 imposes a
separate 15-minute clock on the signed request itself — see the "Quirks" section of the
skill for what that means for long-running tool calls.

Multiple specs over one source give different Warden roles different reach — one spec per
assumed-role ARN, one Warden role bound to each spec. The role the agent asserts on a
request is what picks between them.

Verify:

```bash
warden cred spec read aws-s3-reader
```

## Step 5: Create a Policy

MCP traffic passes through two complementary layers of authorization. The IAM role's permissions are the security boundary — they bound what the agent can actually do at AWS regardless of what Warden lets through. On top of that, Warden's MCP policies provide governance-style restrictions enforced at the gateway: allow- and deny-lists for JSON-RPC methods, tool names, resource URIs, prompt names, and selected tool arguments.

An MCP policy is **body-authoritative** and **deny-by-default** — Warden strict-parses the JSON-RPC body and a block grants only what it allow-lists (`initialize`, `ping`, `notifications/*` and `server/discover` stay exempt for the handshake and discovery). See [Body-Authoritative Authorization](/identity/policies/mcp/#body-authoritative-authorization) for the full semantics and [Denial reasons](/identity/policies/mcp/#denial-reasons) for the `rule_type` values recorded on each decision.

All examples below use `capabilities = ["create", "read", "delete"]` — the three MCP Streamable HTTP verbs on the `/gateway` URL (POST for JSON-RPC, GET for the SSE stream, DELETE for session terminate). MCP policy enforcement only fires on the POST half.

The simplest setup grants the gateway and leans on IAM for everything:

```bash
warden policy write mcp-aws-access - <<EOF
path "mcp_aws/role/+/gateway*" {
  capabilities = ["create", "read", "delete"]
}
EOF

warden policy write -type mcp mcp-aws-access-calls - <<EOF
path "mcp_aws/role/+/gateway*" {
  methods   { allowed = ["*"] }
  tools     { allowed = ["*"] }
  resources { allowed = ["*"] }
  prompts   { allowed = ["*"] }
}
EOF
```

Bind **both** names on the role — an MCP policy comes into scope by being
listed in the role's `policies`, exactly like a capability policy.

A policy that restricts the agent to the `call_aws` tool but only against a vetted set of AWS services. The AWS MCP Server prefixes every tool name with `aws___` (three underscores) — confirm via `tools/list` on the live server. The tool takes `service_name`, `operation_name`, and `region_name` arguments — a per-call CEL `condition` over `call.args` gates those argument values:

```bash
warden policy write mcp-aws-s3-readonly - <<EOF
path "mcp_aws/role/+/gateway*" {
  capabilities = ["create", "read", "delete"]
}
EOF

warden policy write -type mcp mcp-aws-s3-readonly-calls - <<EOF
path "mcp_aws/role/+/gateway*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools { allowed = ["aws___call_aws"] }
  condition = "!has(call.args.service_name) || call.args.service_name in ['s3', 'dynamodb']"
}
EOF
```

An open-then-subtract shape — allow every method and tool, then block dangerous operations regardless of which service they target. Under deny-by-default the `["*"]` allow-lists are required; the `condition` reads `call.args.operation_name` and denies the dangerous prefixes/names on top:

```bash
warden policy write mcp-aws-safe - <<EOF
path "mcp_aws/role/+/gateway*" {
  capabilities = ["create", "read", "delete"]
}
EOF

warden policy write -type mcp mcp-aws-safe-calls - <<EOF
path "mcp_aws/role/+/gateway*" {
  methods { allowed = ["*"] }
  tools { allowed = ["*"] }
  condition = <<-CEL
    !has(call.args.operation_name) || !(
      call.args.operation_name.startsWith("delete_") ||
      call.args.operation_name.startsWith("terminate_") ||
      call.args.operation_name in ["put_bucket_policy", "put_role_policy", "put_user_policy"]
    )
  CEL
}
EOF
```

Argument-level gates restrict the *values* passed to `tools/call`. One `condition` can constrain both which services may be called and within what regions:

```bash
warden policy write mcp-aws-us-only - <<EOF
path "mcp_aws/role/+/gateway*" {
  capabilities = ["create", "read", "delete"]
}
EOF

warden policy write -type mcp mcp-aws-us-only-calls - <<EOF
path "mcp_aws/role/+/gateway*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools { allowed = ["aws___call_aws"] }
  condition = <<-CEL
    (!has(call.args.service_name) || call.args.service_name in ["s3", "dynamodb", "lambda"]) &&
    (!has(call.args.region_name) || call.args.region_name in ["us-east-1", "us-east-2", "us-west-2"])
  CEL
}
EOF
```

An MCP policy composes with runtime conditions so you can layer environment guards on top of tool-level restrictions:

```bash
warden policy write mcp-aws-business-hours - <<EOF
path "mcp_aws/role/+/gateway*" {
  capabilities = ["create", "read", "delete"]
  condition = <<-CEL
    cidrContains("10.0.0.0/8", request.client_ip) &&
    now.getHours("UTC") >= 8 && now.getHours("UTC") < 18 &&
    now.getDayOfWeek("UTC") in [1, 2, 3, 4, 5]
  CEL
}
EOF

warden policy write -type mcp mcp-aws-business-hours-calls - <<EOF
path "mcp_aws/role/+/gateway*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools { allowed = ["aws___call_aws"] }
}
EOF
```

When a request hits the MCP policy gate and is denied, Warden returns HTTP 403 with a structured JSON body and an RFC 6750 `WWW-Authenticate` header; MCP client SDKs surface this to the agent as a tool-call failure with an actionable message. The audit log records the matched rule and the offending tool/parameter so operators can debug policy decisions centrally.

These Warden-level denials are **distinct** from AWS-side `AccessDeniedException` errors. The latter come from the upstream MCP server when the IAM role lacks a required permission; they stream back as native AWS error responses inside the tool-call result. Operators debugging permission issues should check `error_description` (or the response body shape) to tell the two layers apart.

An MCP mount with **no MCP policy in scope denies every call** (`no_mcp_policy`). There is no pass-through default: to let the IAM role alone enforce authorization, write a wildcard MCP policy that allows every method and tool.

## Step 6: Point an MCP Client at Warden

Get a JWT from your identity provider — see [Obtaining a JWT](/auth-methods/jwt/#obtaining-a-jwt) (the local dev setup issues one from Hydra). Export it as `$JWT_TOKEN`.

Configure your MCP client to point at the Warden mount. The URL pattern is:

```
${WARDEN_ADDR}/v1/mcp_aws/role/{role}/gateway
```

**Note no trailing slash on `gateway`.** AWS's hosted MCP Server (and Bedrock AgentCore) lives at exactly `/mcp` and rejects `/mcp/` with a JSON-RPC `-32600 Invalid request path`. This is the opposite convention from GitHub's hosted MCP server, where the trailing slash is required.

For Claude Code, Cursor, Continue, Cline, Goose, and other clients that accept Streamable HTTP MCP servers via a JSON config block:

```json
{
  "mcpServers": {
    "aws": {
      "type": "http",
      "url": "${WARDEN_ADDR}/v1/mcp_aws/role/s3-reader/gateway",
      "headers": {
        "Authorization": "Bearer ${JWT_TOKEN}"
      }
    }
  }
}
```

> **Heads-up on `${VAR}` in headers.** MCP clients vary in what they substitute in `.mcp.json`. Claude Code and Cursor expand `${VAR}` in stdio `env` blocks and in the `url` field, but **HTTP-transport `headers` values are a known gap** — the literal `${JWT_TOKEN}` string ships on the wire. For the `Authorization` header (and the routing headers in the next example), paste the actual values instead of `${...}` placeholders, or run the JSON through `envsubst` at deploy time.

#### Claude Code CLI

Rather than hand-editing `.mcp.json`, Claude Code can register the server from the command line. Because the command runs in your shell, `${WARDEN_ADDR}` and `${JWT_TOKEN}` are expanded before they're written to config — sidestepping the `${VAR}`-in-headers gap above:

```bash
claude mcp add --transport http aws \
  "${WARDEN_ADDR}/v1/mcp_aws/role/s3-reader/gateway" \
  --header "Authorization: Bearer ${JWT_TOKEN}"
```

`--transport http` selects the Streamable HTTP transport (not the default stdio); `--header` is repeatable. Add `--scope user` to make the server available across every project (the default `local` scope binds it to the current directory). Keep the `gateway` suffix **without** a trailing slash, as in the URL-pattern note above.

To use header-routed mode instead (see the next section for when), pass each routing header with its own `--header` flag against the base URL:

```bash
claude mcp add --transport http aws "${WARDEN_ADDR}/" \
  --header "Authorization: Bearer ${JWT_TOKEN}" \
  --header "X-Warden-Provider: mcp_aws/" \
  --header "X-Warden-Namespace: <namespace>" \
  --header "X-Warden-Role: s3-reader"
```

Confirm the handshake and list the exposed tools with `claude mcp list`; remove the server with `claude mcp remove aws`.

#### Header-routed alternative

Some MCP clients dislike long URLs, or you want one base URL to mux several Warden providers. Pass the mount path as `X-Warden-Provider`, the namespace as `X-Warden-Namespace`, and the role as `X-Warden-Role` instead — Warden synthesises the canonical gateway path from the headers. Look up the mount path first:

```bash
path=$(warden provider list -o json | jq -r '.[] | select(.type=="mcp_aws") | .path' | head -1)
```

When more than one `mcp_aws` mount exists, replace `head -1` with a `select(.description=="...")` matching the mount you want — the `path` alone doesn't tell you which IAM role or region the mount fronts.

The `path` is what `warden provider list` returns (e.g., `mcp_aws/`, `team-data/aws-mcp/`), **not** the literal string `mcp_aws` — Warden routes on the mount path, not the provider type.

```json
{
  "mcpServers": {
    "aws": {
      "type": "http",
      "url": "${WARDEN_ADDR}/",
      "headers": {
        "Authorization": "Bearer ${JWT_TOKEN}",
        "X-Warden-Provider": "mcp_aws/",
        "X-Warden-Namespace": "<namespace>",
        "X-Warden-Role": "s3-reader"
      }
    }
  }
}
```

The same caveat applies here as above: paste the actual mount path, namespace, role, and (if you're not handing the file to `envsubst`) JWT in the `headers` map — `${VAR}` placeholders in HTTP-transport headers don't get expanded by the major clients today.

### Smoke-test with curl

List the tools the server exposes:

```bash
curl -X POST "${WARDEN_ADDR}/v1/mcp_aws/role/s3-reader/gateway" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Call a tool. For AWS's hosted MCP Server, every AWS API call goes through the single `call_aws` tool — the JSON-RPC arguments select the service, operation, and target region:

```bash
curl -X POST "${WARDEN_ADDR}/v1/mcp_aws/role/s3-reader/gateway" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"call_aws","arguments":{"service_name":"s3","operation_name":"list_buckets","region_name":"us-east-1","parameters":{}}}}'
```

The `region_name` inside the tool arguments selects which AWS region's API to call. This is independent of the mount's signing region — a single mount fronting `aws-mcp.us-east-1.api.aws` already serves agents operating against any AWS region's APIs, as long as the bound IAM role's permissions cover those operations.

For a Bedrock AgentCore-hosted MCP server, the available tools and their argument shapes come from whatever the customer's server exposes — discover them via `tools/list`.

The **absence** of a trailing slash on `gateway` matters — Warden composes the upstream URL as the mount's configured base + whatever follows `gateway` in the inbound path. For AWS's hosted MCP Server and Bedrock AgentCore, `/mcp/` returns JSON-RPC `-32600 Invalid request path`; only `/mcp` is accepted. This is the opposite convention from GitHub's hosted MCP server, where the trailing slash is required.

## TLS Certificate Authentication

Steps 1, 3 and 6 above use JWT authentication. Alternatively, you can authenticate with a TLS client certificate. This is useful for workloads that already have X.509 certificates — Kubernetes pods with cert-manager, VMs with machine certificates, or SPIFFE X.509-SVIDs from a service mesh.

:::note[Prerequisite]
Certificate auth requires mTLS on the Warden listener so the client certificate can be presented during the handshake. See [Enabling mTLS on the listener](/auth-methods/cert/#enabling-mtls-on-the-listener).
:::

The provider mount, the role, the credential source and spec, and the policies are identical — the policies from Step 5 work for either auth method. Replace the JWT mount, the provider's `auto_auth_path`, the group and the client setup with the following.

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
warden write mcp_aws/config <<EOF
{
  "mcp_aws_url": "https://aws-mcp.us-east-1.api.aws/mcp",
  "auto_auth_path": "auth/cert/",
  "max_body_size": 10485760
}
EOF
```

### Grant the Role to Certificates

Grant `s3-reader` with a group whose rule trusts the cert mount and matches the certificate's common name:

```bash
warden identity group create s3-reader-agents -json '{
  "type": "virtual",
  "roles": ["s3-reader"],
  "rules": [
    { "mount": ["auth/cert/"], "cn": ["agent-*"] }
  ]
}'
```

Selectors take glob patterns. A rule can also match `serial`, `ou`, `org`, `dns_san`, `email_san`, `uri_san` or `ca`. See [Grant the role with a group](/auth-methods/cert/#step-4-grant-the-role-with-a-group).

### Make Requests with Certificates

`curl` smoke test, role from the URL path:

```bash
curl --cert client.pem --key client-key.pem \
    --cacert warden-ca.pem \
    -X POST "https://warden.internal/v1/mcp_aws/role/s3-reader/gateway" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

#### MCP Client JSON Config (cert auth)

**State of mTLS in MCP clients today.** The MCP specification does not standardize a client-side TLS configuration block, and the major IDE clients (Claude Code, Cursor, Continue) do not currently expose first-class fields for client certificate / key paths in their HTTP server configuration. Until that lands, two portable patterns work — both using header-routed mode so the MCP client only needs to set headers, never a deep URL.

Look up the mount path and namespace first:

```bash
path=$(warden provider list -o json | jq -r '.[] | select(.type=="mcp_aws") | .path' | head -1)
namespace=$WARDEN_NAMESPACE   # whatever your default namespace is
```

The `path` is the mount path Warden returns from `warden provider list` (e.g., `mcp_aws/`, `team-data/aws-mcp/`), **not** the literal string `mcp_aws`. Same gotcha as the JWT header-routed flow in the skill.

**Pattern A: Local mTLS-terminating sidecar (recommended).** Run a sidecar (Envoy, nginx, stunnel, `mtls-proxy`) on the agent host that holds the client cert/key and the trusted CA. The MCP client talks plain HTTP over loopback to the sidecar; the sidecar terminates client TLS, validates Warden's server cert, and forwards the request over mTLS with the validated client certificate attached as `X-SSL-Client-Cert` (URL-encoded PEM) or `X-Forwarded-Client-Cert`. Warden trusts the forwarded header when the listener is configured to do so.

```json
{
  "mcpServers": {
    "aws": {
      "type": "http",
      "url": "http://127.0.0.1:9443/",
      "headers": {
        "X-Warden-Provider": "mcp_aws/",
        "X-Warden-Namespace": "<namespace>",
        "X-Warden-Role": "s3-reader"
      }
    }
  }
}
```

Substitute `mcp_aws/` with your mount's actual `path` and `<namespace>` with your namespace before saving — see the env-var caveat in Step 6: `${VAR}` placeholders in HTTP-transport `headers` are not expanded by the major MCP clients today. Drop the `X-Warden-Role` header when the provider's `default_role` already names the role.

**Pattern B: `mcp-remote` as a Node-based bridge.** Many MCP installations already use `mcp-remote` (an npx-launched HTTP-to-stdio bridge) for transport-shape reasons. It runs in Node.js, so Node's TLS environment variables flow through: `NODE_EXTRA_CA_CERTS=/path/to/warden-ca.pem` for a custom CA. Client certificate handling via `mcp-remote` requires a custom Node TLS context and is not as turnkey — for most deployments Pattern A is simpler. A typical CA-only setup (Warden's server cert validated by a private CA; mTLS still requires Pattern A) looks like:

```json
{
  "mcpServers": {
    "aws": {
      "command": "npx",
      "args": [
        "mcp-remote",
        "https://warden.internal/",
        "--transport", "http-only",
        "--header", "X-Warden-Provider: mcp_aws/",
        "--header", "X-Warden-Namespace: <namespace>",
        "--header", "X-Warden-Role: s3-reader"
      ],
      "env": {
        "NODE_EXTRA_CA_CERTS": "/path/to/warden-ca.pem"
      }
    }
  }
}
```

`--header` accepts repeated values for adding custom headers; consult your `mcp-remote` version's docs if it differs. This authenticates Warden's server cert against a private CA but does **not** supply a client cert.

#### Selecting the role with a certificate

With cert auth, the role is resolved (in priority order):

1. `X-Warden-Role` header on the request — what the JSON examples above set
2. `/role/<role>/` segment in the URL path — not used in header-routed mode, but available when an MCP client cannot send custom headers
3. `default_role` set on the provider's config — a role of the namespace, used when the request names none; the JSON config can then drop `X-Warden-Role` entirely

## Region behavior

The mount's `region` is the **SigV4 signing region for the upstream MCP endpoint**, not a restriction on which AWS region the agent's API calls target. AWS's MCP Server makes API calls in any region; the agent picks the target region via `region_name` inside the tool arguments. One mount fronting `aws-mcp.us-east-1.api.aws/mcp` already serves agents operating against every AWS region's APIs.

A second mount is only needed when the operator specifically wants the MCP server itself in another region — for latency, data sovereignty, or failover.

## IAM Permissions and Tool Availability

The upstream MCP server enforces permissions per call against the assumed-role identity. The set of operations available through a given mount is determined by the **bound IAM role's policy**, not by Warden policy. An `AccessDeniedException` from a `tools/call` request typically means the bound role lacks a required permission.

Provision the IAM role with permissions covering the intended operation surface, and bind one credential spec per Warden role to give different agents different reach.

Common patterns:

| Role's intent | IAM policy shape |
|---------------|-------------------|
| Read-only S3 reach | `s3:ListBucket`, `s3:GetObject`, `s3:GetBucketLocation` on the target buckets |
| DynamoDB query / scan | `dynamodb:Query`, `dynamodb:Scan`, `dynamodb:GetItem` on the target tables |
| Lambda invocation | `lambda:InvokeFunction` on the target functions |
| EC2 inventory | `ec2:Describe*` (read-only inventory of regions and instances) |
| CloudWatch logs read | `logs:DescribeLogGroups`, `logs:GetLogEvents` on the target log groups |

The CloudTrail entry for each AWS API call captures both the assumed-role identity and (via Warden's audit log linkage) the originating Warden session. Treat the IAM role as the security boundary and the MCP policy as governance over which JSON-RPC shapes ever reach AWS.

