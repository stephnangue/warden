---
title: "Policy enforcement"
description: "Authorize every call an agent makes at runtime, down to the tool, the argument and the person it acts for, default-deny."
sidebar:
  order: 1
---

_Authorize every call at runtime — down to the argument, and on whose behalf._

## Reaching a system shouldn't mean doing anything in it

Most access control is coarse and static. You grant an agent a credential — a
token, a scope, a key — and within whatever that credential covers, the agent can
do anything, for as long as the credential lives. The grant answers only one
question: *which systems can you reach?* It says nothing about *what you may do*
once you are there.

For an agent, that gap is the whole risk. "Can reach GitHub" silently becomes "can
delete any repository." "Can query the database" becomes "can read every table."
The grant that lets an agent do its narrow job also lets a hijacked or
hallucinating version of that agent do everything else the system allows. And
because grants are rarely narrowed, they accumulate: an agent ends up holding the
union of everything it has ever needed, long after it needs it.

MCP makes the gap concrete. An MCP server exposes a bundle of tools, and a coarse
grant hands the agent *all* of them, with *any* arguments — `delete_database`
sitting next to `get_repository`, `env=production` as reachable as `env=staging`.
Granting "the server" is granting every tool it will ever expose.

## Authorize every call, down to the argument

Warden authorizes the **request**, not the connection. Authority rides on each
call and is evaluated the moment the call arrives, against the
[policy](/identity/policies/) of the [role](/identity/roles/) a group grants the
agent for that request. Authorization is **default-deny** — a call succeeds only if
a rule grants exactly the capability it needs. Because roles are granted per
request, an agent can be granted a read-only role for routine work and name a
higher-privilege role only for the one call that genuinely needs it. Nothing
accumulates; each call is judged on its own terms.

The check reaches past the path into the content of the request. A policy can gate
an operation on its [parameters](/identity/policies/capability/#fine-grained-access) and on
request context — source IP, time of day, day of week, and the caller's own
[verified attributes](#authorize-on-whose-behalf-it-acts) — before any credential
is minted. For [MCP](/concepts/mcp/) traffic it goes all the way inside the tool
call: Warden decides, per call, **which tool** the agent may invoke, **which
resource or prompt** it may name, and **which arguments** it may pass — refusing
the call before it reaches the upstream. That is how you govern what an agent
actually *does* through a server, not merely whether it can reach it.

A denied MCP call comes back as an HTTP 403 with a short reason naming the
offending tool or parameter, so the agent can correct course instead of guessing at
an opaque failure — and every decision, allow or deny, is recorded.

Some rules are not "which tool" but "how much": a payment under €1,500, a grant no
longer than an hour, a refund within a smaller cap than a charge. For these a
policy carries a [`condition`](/identity/cel-conditions/) — a CEL expression
evaluated against the same request, down to the tool-call arguments
(`call.args.amount <= 1500`, `call.args.currency in ["USD","EUR"]`). Like every
other gate it fails closed: the value has to be present and within bounds, or the
call is refused. The budget rides on the call, not on a human's trust in the agent.

## Authorize on whose behalf it acts

The path-and-capability check answers one question: *what can this agent reach?*
But one agent often serves a whole team, acting for different people. So there is a
second question: *on whose behalf is this call made, and are they allowed?*

Warden answers it from the credential itself. When an agent authenticates, the
[auth method](/identity/authentication/) records what it verified on the
credential as **facts** — a clearance level, a team, the user it is acting for —
drawn from the IdP's claims, the client certificate, or the Kubernetes account.
The facts it maps reach policy as **metadata**, and a rule can insist on them: the
role decides which systems the agent may reach, and the metadata decides whether
*this* call is one the rule admits. Both have to hold.

Picture one "warehouse reader" agent shared across the company. When it acts for a
finance analyst, the token it presents carries `department=finance` at a
confidential clearance; when it acts for an outside contractor, the token carries
neither. Both calls are granted the same role, so by path and capability alone
either could read the finance tables. But the rule that grants that path also
requires `department=finance` at that clearance — so the analyst's call goes
through and the contractor's is refused. Same agent, same role, same path; only the
verified identity on the token changed.

Because the check runs against the token's own attributes at request time — never
baked into the rule — one policy stays correct for every identity that shares it,
with nothing to maintain per person. The attribute that decided each call lands in
the [audit log](/concepts/audit/), so a grant or a denial is explainable down to
*why*. (The condition reads
[`agent.metadata.<name>`](/identity/policies/capability/#fine-grained-access).)

## Benefits

- **Least privilege per step** — each call gets the narrowest role that fits it,
  not one grant that fits everything.
- **Down to the action and argument** — policy gates the specific tool, resource,
  and parameter values, not just which system is reachable.
- **No privilege accumulation** — authority is decided again on every call, so
  nothing lingers on the connection to be misused later.
- **On whose behalf, not just what** — a shared role still gates on the person the
  agent acts for, by the verified attributes on its token.

## In practice

An agent drives a GitHub MCP server through Warden. Its policy allows the
`tools/call` method for `get_repository` and `list_issues`, denies any tool matching
`delete_*`, and refuses, with a condition, a call whose `env` argument is `prod`.
The agent works normally — listing issues, reading repositories — until a poisoned
issue body convinces it to call `delete_repository`. Warden reads the tool call,
matches the denied-tools rule, and refuses it with a 403 before it reaches GitHub.
The repository is untouched, and the attempt is in the [audit log](/concepts/audit/)
with the exact tool that was blocked.

## See Also

- [Policies](/identity/policies/) — the policy types, how they combine, and how
  paths match.
- [Roles](/identity/roles/) — how a request selects a role, and how groups grant
  it per request.
- [MCP policies](/identity/policies/mcp/) — authorizing individual tool calls by
  name and argument.
- [Agent governance](/use-cases/agent-governance/) — where every allow and deny is
  recorded, with the agent and the team that answers for it.
- [Credential brokering](/use-cases/credential-brokering/) — the credential Warden
  brings only once the call is allowed.
