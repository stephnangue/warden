---
title: "Model Context Protocol (MCP)"
updated: v0.23
---

The **Model Context Protocol** is the JSON-RPC protocol an AI agent uses to talk
to an *MCP server* — to list and call its **tools**, read its **resources**, and
fetch its **prompts**. Warden fronts MCP servers the same way it fronts any other
upstream: the agent points its MCP client at a Warden mount as if it were the
server, and Warden authenticates the caller, **authorizes the individual
JSON-RPC call**, injects the upstream [credential](/concepts/credentials/), and proxies
the request — streaming the response back untouched, except that a **list**
method's response is [pruned](/identity/policies/mcp/#filtering-list-responses) to
the items the caller is allowed to use.

What makes MCP special in Warden is the middle step. For most [providers](/concepts/providers/)
authorization is path-and-method; for MCP, Warden parses the JSON-RPC **body** and
decides per call which tool, resource, or prompt — with which arguments — the
agent may invoke. That is how you govern what an agent can actually *do* through a
server, not just whether it can reach it.

## The MCP Providers

Two providers front MCP servers; both proxy MCP over streamable HTTP (single JSON
responses and SSE both flow through, and the `Mcp-Session-Id` header round-trips):

- **`mcp`** — a generic MCP server reached over HTTP. Configured with the
  upstream `mcp_url`, it injects a **bearer token** (from the brokered credential)
  as `Authorization: Bearer …`.
- **`mcp_aws`** — AWS-hosted MCP servers (the AWS MCP endpoint and Bedrock
  AgentCore). Instead of a bearer header it **SigV4-signs** the request with the
  brokered AWS credentials.

Both are mounted and routed like any provider — see [Providers](/concepts/providers/) for
gateway paths and routing. One convention trips people up: the `mcp` skill's
client URL ends in a **trailing slash** (`…/gateway/`) while `mcp_aws` omits it
(`…/gateway`), because the AWS endpoint rejects a trailing slash. Warden routes
either shape; the convention exists to match what each upstream expects.

## Authorizing Calls

A request to an MCP gateway needs two policies on its [role](/identity/roles/): a
[capability policy](/identity/policies/capability/) that grants the gateway's path, and an
[MCP policy](/identity/policies/mcp/) that allows the call. The MCP policy names what the
role may use, and Warden checks it against the body of each call before anything reaches
the upstream:

```bash
warden policy write -type mcp github-tools - <<'EOF'
path "mcp/role/+/gateway*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools   { allowed = ["get_*", "list_*"] }
}
EOF
```

Anything the policy doesn't allow is denied, and left out of the lists the agent reads.
With no MCP policy on the role, every call is denied.
[MCP policies](/identity/policies/mcp/) has the full rules, the conditions on arguments,
and the [denial reasons](/identity/policies/mcp/#denial-reasons).

## Warden as an MCP Server (Discovery Interface)

Everything above is about Warden **fronting** an upstream MCP server. Warden also
answers MCP for **its own** capabilities, so an agent can discover what it is
allowed to do *before* it picks a role and touches a gateway. This discovery
interface lives at `/v1/sys/mcp` in every namespace and takes no role: it
authorizes on the identity the agent presents (a bearer JWT, an mTLS client
certificate, or a person's ticket). A caller in a sub-namespace selects it with
the `X-Warden-Namespace` header or by path (`/v1/<namespace>/sys/mcp`).

It is served through the request path like any other path, and every call is
audited. The namespace's built-in policies authorize it: `default-cbp` grants the
path, and `default-mcp` is its MCP contract, under the
[same gates](/identity/policies/mcp/#evaluation-order) as a gateway's.
Lifecycle methods, `tools/list`, `resources/templates/list`, `logging/setLevel`
and `subscriptions/listen` need no credential; every other call answers `401`
without one. Unlike a gateway, it filters lists inside a batch call by call, and
refuses a batch of more than 50 messages. See
[Discovery and Skills](/concepts/discovery-and-skills/#every-call-is-authorized-and-audited).

It exposes two tools:

- **`list_roles`** — the roles [groups](/identity/groups/) grant the caller's
  identity. This is the agent's menu (see [Roles](/identity/roles/)). Each
  role comes with its operator-written **description**, the **provider** type it
  is used with, its **skill** as a `skill://<name>/SKILL.md` URI, and the **url**
  to call it at, relative to the Warden address. Warden derives the last three
  from the role's `provider_path` and `skill` fields.
- **`read_skill`** — given a role's `skill` URI, returns that **skill**: the
  markdown recipe that teaches the agent how to drive the provider.

The same skills are served through the MCP Skills extension (`skills/list`,
`skills/get`, and `resources/read` on `skill://` URIs), and an identity can read
only the skills its roles lead to. See
[Discovery and Skills](/concepts/discovery-and-skills/#skill-reads-are-identity-bound).

The loop, then, is: connect to `/v1/sys/mcp` → `list_roles` to see the menu → pick
the role whose description fits → `read_skill` on its `skill` URI to learn how to
drive it → do the work. The role a request runs as is the `role/<role>/` segment
of its gateway URL. For an MCP provider that gateway is already attached to the
agent's MCP client — one attachment per role, so the agent picks the attached
server whose role fits; a non-MCP provider is called over HTTP at the role's
`url`, and another role means another URL. The discovery interface only *tells*
the agent what it can do — the work still flows through the gateways described
above.

## Using an MCP Mount

An agent points its MCP client at the mount's gateway URL and presents its
identity — a bearer credential (the JWT in `IDENTITY_TOKEN`, shown below) or an
mTLS client certificate on the TLS connection — which Warden resolves through
[transparent authentication](/identity/authentication/):

```json
{
  "type": "http",
  "url": "$WARDEN_ADDR/v1/mcp/role/<role>/gateway/",
  "headers": { "Authorization": "Bearer $IDENTITY_TOKEN" }
}
```

The agent need not hold that credential itself. On
[Agent Substrate](https://ate.dev/docs/), its MCP client sends a placeholder in
the `Authorization` header, and the egress gateway replaces it with a short-lived
JWT that names the agent. See
[An agent that holds no credential](/identity/authentication/#an-agent-that-holds-no-credential).

From there the agent uses MCP normally — `tools/list`, `tools/call`, and the rest
— while Warden injects the real upstream credential and applies the policy. As
with every mount, the agent finds the right one by its description, not its type
(see [Discovery and Skills](/concepts/discovery-and-skills/)); each provider also ships a
skill that documents its quirks.

## See Also

- [MCP policies](/identity/policies/mcp/) — the rules for each call, and the denial reasons.
- [Policies](/identity/policies/) — how capability and MCP policies combine.
- [Providers](/concepts/providers/) — how MCP mounts are enabled and routed.
- [Credentials](/concepts/credentials/) — the bearer token or AWS credential injected.
- [Audit](/concepts/audit/) — where each MCP decision is recorded.
- [Discovery and Skills](/concepts/discovery-and-skills/) — how an agent finds an MCP mount.
- [Roles](/identity/roles/) — the discovery loop `list_roles`/`read_skill` mirrors, one role per step.
