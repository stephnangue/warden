---
title: "Agent governance"
description: "Register every agent, name the team that answers for it, stop it in one place, and keep a record of everything it did."
sidebar:
  order: 2
---

_Know every agent, who answers for it, and what it did — and stop it in one place._

Governing an agent means four things: knowing it exists, knowing who answers for
it, being able to stop it, and having a record of every call it made.

## Agents nobody owns, in systems nobody sees whole

A useful agent reaches dozens of systems — a cloud control plane, a Git host,
observability tools, a database or two, a handful of MCP servers. Each was built
with its own idea of identity, its own way of writing policy, and its own audit
log. Wire an agent into all of them and you have not built one access model; you
have inherited fifteen. There is no single place to ask "what can this agent
reach?", and no single place to change the answer — so offboarding an agent means
fifteen edits, and the one you forget is the one that leaks.

The agents themselves often belong to nobody. They are created and destroyed
constantly, and the easy way to give a fleet of them access is a shared service
account. A credential proves which workload is calling, not who is accountable for
it — so when something goes wrong, the upstream's log points at the shared account:
the same identity for every agent, every task, and every user behind them. Many
agents often share one MCP server too, and if attribution comes only from the
identity that authenticated, every agent's actions collapse into the server's.

And the record itself is often unsafe to keep. Naive logging captures the
credentials in flight, so the audit trail becomes a second copy of the secrets —
too sensitive to ship to the SIEM where it would actually be useful.

## Every agent registered, owned and stoppable

Register an agent as an [entity](/identity/entities/) and it carries a description
of what it does, a [sponsor](/identity/sponsors/) — the team that answers for it —
and a state: active, suspended or retired. A registered agent holds roles only
through the [static groups](/identity/groups/) that list it by name, and only while
it is sponsored, described and active. If its sponsor steps away, or it is
suspended, it loses them on its next call.

Stopping an agent is one change. [Suspending](/identity/entities/#lifecycle) its
entity refuses its next request, through every mount and every upstream, with no
token to revoke — and the members of its sponsor group can do it themselves.

A namespace can also refuse agents nobody registered. [Start by
watching](/identity/entities/#rolling-out): Warden records, on every request, the
reason it would refuse the caller. When every agent you rely on is registered, turn
refusal on, and an agent nobody claimed gets nothing.

## One control plane

Warden is the single point every agent request passes through, so it is the single
place these concerns live. One agent identity is validated once and carried to
every upstream the policy permits. One [policy](/identity/policies/) surface,
written in one language, governs access across every system — the same
default-deny rules whether the agent is calling a cloud API, a Git host, or an MCP
server. The [providers](/concepts/providers/) Warden ships front clouds,
databases, code hosts, observability stacks, SaaS, and MCP servers alike, so adding
a system means adding a provider, not standing up another access model.

Where independence matters, [namespaces](/concepts/namespaces/) give it. Each
team, product, or environment gets a hard boundary: its providers, identities, and
policies are invisible to every other namespace, and a policy in one can never
grant access in another. One Warden serves many teams on shared infrastructure
without their access models bleeding together.

## Know what every agent did

Warden sits in the path of every request, so it records every request — a
[forensic log](/concepts/audit/) of who asked for what, which policy decision was
made, and which credential was issued. Each operation produces paired request and
response entries carrying the caller's native identity, the
[role](/identity/roles/) granted for the call and the group that granted it, the
policies in force, the [namespace](/concepts/namespaces/), the upstream called,
and — for a brokered call — a description of the credential Warden minted. When the
agent is registered, the entry also names its entity — its ID, its name, and
whether it is governed — so the trail ends at a known agent and the team that
answers for it, not at a credential nobody claims.

Attribution survives the extra hop. A caller's token can carry a
[delegation](/concepts/delegation/) chain — the subjects it is acting *on behalf
of* — and Warden records it beside the authenticated identity. The chain is the
verified RFC 8693 `act` claim, so every actor on the record is one the issuing IdP
or trust domain vouched for, with that issuer recorded beside it when the claim
names one. When an agent acts for a verified [user](/concepts/delegation/) — a
human, or another agent — every credential minted for that call is stamped with the
user (`auth.user`): who they are, the namespace their credential was admitted in,
and the user token's own `act` chain, so a call that passed through several hands is
traced back along all of them. Naming who a call is for can never *widen* what the
caller may do, so the chain is safe to trust for forensics without becoming a way
to escalate.

The record is built to be kept. Secrets are **never written in clear**: sensitive
values are replaced with a keyed HMAC, deterministic enough to correlate a value
across the log yet impossible to reverse, so the log is safe to ship to a SIEM. For
[MCP](/concepts/mcp/) traffic the detail goes per tool call: every decision is
recorded on **both allow and deny**, with the tool or parameter that decided it — a
complete account of what an agent did through a server, not just what it was
blocked from doing.

## Benefits

- **An owner for every agent** — each registered agent names the team that answers
  for it, and an agent nobody claimed can be refused.
- **One place to stop it** — suspending an agent stops it on its next call,
  everywhere, with no token to revoke.
- **One policy surface, hard boundaries** — access to every upstream is set and
  reviewed in one place, and namespaces keep teams apart on shared infrastructure.
- **A record safe to ship** — every request is tied to the agent and the person
  behind it, with secrets HMAC-hashed, never in clear.

## In practice

A platform team runs one Warden for the whole company. Agents across several teams
reach AWS, GitHub, Datadog, a production database, and a set of MCP servers — all
through Warden, under policies the platform team writes in one place. Each team
works inside its own namespace, so `team-a`'s systems and secrets are invisible to
`team-b`, and each agent is an entity its team sponsors. Onboarding a new upstream
is one provider; offboarding an agent is one entity retired — not a sweep across
fifteen systems.

When an unexpected change turns up, an investigator reads the audit log. The call
came through the shared `mcp-gateway` identity, claimed by the entity `mcp-gateway`
that the platform team sponsors, and the entry also names the actor `agents/alpha`
from the token's verified `act` chain — so the trail leads to the specific agent
behind the call and to the team that answers for the gateway, not just to the
identity that authenticated. The credential Warden issued is described in the same
entry, its secret HMAC'd. If the team needs to stop the gateway while they look,
one of them suspends its entity, and its next request is refused through every
upstream.

## See Also

- [Entities](/identity/entities/) and [Sponsors](/identity/sponsors/) — registering
  an agent, and the team that answers for it.
- [Groups](/identity/groups/) — the static groups that grant a registered agent its
  roles.
- [Namespaces](/concepts/namespaces/) — the hard isolation boundary for mounts,
  policies, and tokens.
- [Audit](/concepts/audit/) — what is recorded, and how secrets are hashed.
- [Delegation](/concepts/delegation/) — the verified actor chain and how it
  reaches the log.
- [Policy enforcement](/use-cases/policy-enforcement/) — the per-call decisions the
  log records.
- [Credential brokering](/use-cases/credential-brokering/) — why the identity on
  each entry is the agent's own, not a shared key.
