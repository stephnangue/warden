---
title: "Capability policies"
description: "The policy type that grants access: capabilities on a path, deny rules that hold whatever else is granted, and CEL conditions that narrow a grant."
added: v0.24
---

A **capability policy** (`cbp`) decides which paths a caller may reach, and what it may
do there. It is the only [policy type](/identity/policies/#policy-types) that grants
access: a request that no capability policy grants is denied. Through a
[gateway](/concepts/providers/), the path is the upstream's own, so a capability policy
can also authorize single operations of the upstream.

```bash
warden policy write app-ro - <<'EOF'
path "secret/data/app/*" {
  capabilities = ["read", "list"]
}
EOF
```

How the paths match, how several policies combine and how to give a rule an end date are
the same for every type: see [Path matching](/identity/policies/#path-matching),
[How policies decide a request](/identity/policies/#how-policies-decide-a-request) and
[Path expiration](/identity/policies/#path-expiration).

## Capabilities

A path block grants one or more capabilities, which map to request operations:

| Capability | Grants |
|------------|--------|
| `read` | read a path |
| `create` / `update` | write a path |
| `delete` | delete a path |
| `list` | list keys under a path |
| `scan` | recursively enumerate keys under a path |
| `patch` | partial update |
| `sudo` | access to root-protected paths (in addition to the operation capability) |
| `deny` | refuse everything the path matches, whatever else grants it (see [Deny](#deny)) |

A capability corresponds to the request's **HTTP method**, not the action it
ultimately triggers: a `GET` needs `read`, a `POST` needs `create`, a `PUT` needs
`update`, a `DELETE` needs `delete`, a `PATCH` needs `patch`. For a proxied
[gateway](/concepts/providers/) request, that is the workload's own method against the
upstream. (`create` and `update` are reconciled by an existence check, so writes
that allow both are simplest.)

## Deny

Anything no policy grants is already refused, so most policies need no `deny`. Use one
for a rule that must hold **whatever else is granted**:

```hcl
path "files/role/+/gateway/hr/*" {
  capabilities = ["deny"]
}
```

A role that carries this policy can't reach `hr/`, even if another of its policies
grants `hr/handbook` by its exact path. The order of the policies and of the stanzas
makes no difference.

**A deny with an exception.** Write the exception in the deny itself, as a
`condition`. The deny then applies only when its condition holds, and the exception
still needs a grant:

```hcl
path "files/role/+/gateway/hr/*" {
  capabilities = ["deny"]
  condition    = "!request.path.endsWith('/gateway/hr/handbook')"
}

path "files/role/+/gateway/hr/handbook" {
  capabilities = ["read"]
}
```

The exception can also be a group, for a guardrail that people can pass in an
emergency:

```hcl
path "files/role/+/gateway/prod/*" {
  capabilities = ["deny"]
  condition    = "!('break-glass' in agent.groups)"
}
```

:::caution[A deny with a condition that can't be read applies]
A condition that **errors** fails closed, and for a deny that means it refuses. So
`request.data.amount > 1000` on a deny refuses an amount over 1000, and also a request
with no amount, or whose body Warden didn't read. **Don't add a `has()` guard to a
deny**: `has(request.data.amount) && request.data.amount > 1000` lets a caller past by
leaving the field out, or by sending the body under another type. On a grant it is the
other way round: the guard is right there.
:::

**A deny for everyone in a namespace.** A deny binds the roles whose `policies` list
it. To bind every role, put it in the namespace's
[built-in](/identity/policies/#built-in-policies) `default-cbp`, after what that policy
already holds. It then applies to operators too, `warden-admin` included: only
[`warden-root`](/identity/built-in-roles/#warden-root) passes it. A deny on a path as
wide as `sys/*` locks everyone else out.

When a deny refuses a request, the [audit log](/concepts/audit/) names the policy that
holds it, in `auth.policy_results.denying_policy`.

## Fine-grained access

A path block can gate access on request context and values with a
**`condition`** — a [CEL](https://cel.dev) expression that must evaluate to
`true` for the rule to apply. It expresses source IP, time of day, token
attributes, numeric comparisons, set membership, cross-field relationships, and
arbitrary boolean logic in one place:

```hcl
path "db/issue-grant" {
  capabilities = ["create"]
  condition    = "request.data.ttl_seconds <= 3600 && agent.metadata.env == 'prod'"
}
```

A `condition` is evaluated against the request after capability and path
matching select the rule — it refines a grant, it does not create one. On a
[`deny`](#deny), it says when the deny applies.

**A condition gates only its own stanza.** Two stanzas can name the same path, in one
policy or in two, and each keeps its own condition. Here anyone with the role reads,
and only the office network deletes:

```hcl
path "files/role/+/gateway/app/*" {
  capabilities = ["read"]
}

path "files/role/+/gateway/app/*" {
  capabilities = ["delete"]
  condition    = "cidrContains('10.0.0.0/8', request.client_ip)"
}
```

When several stanzas on the path grant the **same** capability, one is enough: a stanza
with no condition grants it outright, and otherwise any of their conditions has to hold.
`sudo` answers to its own stanza in the same way.

**What an expression can read.** Conditions evaluate against a fixed set of
namespaces built from the request: `request` (path, operation, client IP, mount
details, body values), `agent` (the authenticating principal), `user` (the
optional second principal it acts for), and `now`. The
[CEL Condition Cookbook](/identity/cel-conditions/#quick-reference) carries the
full field reference; it is the single source for that table.

Secret material (the token value, accessor) is never exposed. `request.data` is
the request body for non-MCP providers; MCP tool-call arguments are exposed as
`call.args` in an [MCP policy](/identity/policies/mcp/), a separate policy type with its
own CEL environment — referencing `call` here is a compile-time error.

**Comments.** HCL `#` comments go anywhere outside a condition. Inside a
condition, including a multi-line `<<EOT` one, the text is CEL: a `#` there is
a syntax error and the policy is refused when written. Use CEL's `//` comment
there instead.

**Helpers beyond the CEL built-ins:**

- `cidrContains(cidr, ip)` — replaces `source_ip`, e.g.
  `cidrContains("10.0.0.0/8", request.client_ip)`.
- Time/day come from the built-ins on `now`: `now.getHours("America/New_York")`,
  `now.getDayOfWeek("UTC")` (`0` = Sunday).

**Semantics:**

- **Fail-closed.** On a grant, a condition that evaluates `false` *or errors* (a type
  mismatch, or reading a key that isn't present) denies the request. This means
  reading an **absent** field denies — the safe default for an authorization
  gate. To treat a missing value as acceptable, say so explicitly with optional
  syntax: `request.data.?ttl_seconds.orValue(0) <= 3600`. On a [`deny`](#deny), a
  condition that errors makes the deny apply.
- **A body is read one way.** Warden refuses with `400` a body that the upstream could
  read differently: a JSON object that repeats a key, a malformed `Content-Type`, or a
  forwarded request with the same field in its URL and its body.
- **A body Warden did not read has no fields.** On a gateway, `request.data` holds the
  body only when it is JSON (`application/json`, `text/json`, any `+json` type, or
  unlabelled) or form data, within the mount's `max_body_size`; any other type streams
  through with no fields. So a default like `orValue(0)` lets a caller past a body
  condition by relabelling the body. Gate a body field with `has()` instead —
  `has(request.data.amount) && request.data.amount <= 100` — so an unread body is
  refused. See [Request bodies and policy](/provider-backends/configuration/#request-bodies-and-policy).
- **Typing is runtime.** `request.data` / `call.args` values are typed from the
  request, so `request.data.amount > 1000` is a real numeric comparison and a
  string `"1000"` does **not** satisfy it (it denies, fail-closed).
- **Identity-independent.** The expression is compiled
  once and evaluated against each token's own values at request time, so one
  compiled policy stays correct across every token that shares it.
- **Bounded.** Expressions are type-checked and cost-bounded at policy-write
  time; an invalid, non-boolean, or too-expensive expression is rejected when the
  policy is written, not at request time. Note this catches undeclared
  *namespaces*, not undeclared *fields*: because the namespaces are dynamic maps,
  a mistyped `agent.metadta.env` compiles and then fails closed at request time.

Examples:

```hcl
# numeric cap on a request-body field
condition = "request.data.ttl_seconds <= 3600"

# request-body constraints: require a field, restrict a value, forbid a key
condition = "has(request.data.owner) && request.data.tier in ['gold', 'silver'] && !has(request.data.internal)"

# set membership over agent metadata
condition = "agent.metadata.env in ['dev', 'staging']"

# require a delegate in the act chain
condition = "size(agent.actors) > 0"

# require a verified user bound to this agent
condition = "user.present && user.metadata.authorized_agent == agent.principal"
```

For worked examples in four classes — an agent acting alone, an agent acting for
a user, request/network/time shaping, and MCP tool calls — see the
[CEL Condition Cookbook](/identity/cel-conditions/).

## See Also

- [Policies](/identity/policies/) — how policies combine, match paths, and are managed.
- [MCP policies](/identity/policies/mcp/) — the type that narrows a grant to single MCP calls.
- [CEL Condition Cookbook](/identity/cel-conditions/) — worked conditions and the field reference.
- [Request bodies and policy](/provider-backends/configuration/#request-bodies-and-policy) — which bodies a condition can read.

