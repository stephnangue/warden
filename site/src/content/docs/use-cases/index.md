---
title: "Use cases"
description: "Policy enforcement, agent governance and credential brokering: what Warden does for agents in production."
sidebar:
  order: 0
---

An agent only earns its keep when it can reach real systems — clouds, code hosts,
databases, observability stacks, MCP servers. That reach is also exactly what makes
an agent dangerous: a program that decides what to do by reading text, with access
to production. Warden answers with three things it does on every call: it
**authorizes every request**, **governs every agent**, and **never hands them a
credential**.

| Use case | The problem | What Warden does |
|----------|-------------|------------------|
| [Policy enforcement](/use-cases/policy-enforcement/) | Reaching a system means doing anything in it — every tool, every argument, for anyone the agent fronts. | Authorizes each call at runtime, down to the tool and argument and on whose behalf the agent acts, default-deny. |
| [Agent governance](/use-cases/agent-governance/) | Agents nobody owns, behind shared identities, across dozens of systems that each keep their own policy and log. | Registers every agent with the team that answers for it, stops it in one place, and records everything it did. |
| [Credential brokering](/use-cases/credential-brokering/) | Every integration puts another secret in the agent, where it leaks. | Brings a scoped credential into each request — including for the person the agent acts for — while the agent carries only its identity. |

## One injected call, stopped three times

The three are not alternatives: a deployment relies on all of them at once. Take an
incident-response agent that reads Grafana dashboards. A malicious annotation in
one of them tells it to delete every dashboard and send the Grafana API key to an
outside host. The agent tries, and none of it lands:

- **There is no key to send.** The agent holds no Grafana key: Warden fetches it
  from the team's secret store on each request and injects it upstream.
  ([Credential brokering](/use-cases/credential-brokering/))
- **The deletes are refused.** The role granted to the agent allows only reads, so
  each `DELETE` is refused before it reaches Grafana, with no state change.
  ([Policy enforcement](/use-cases/policy-enforcement/))
- **The attempt has a name and an owner.** Each refusal is in the audit log under
  the registered agent that made it, and the team that sponsors that agent can
  suspend it in one change, through every system it reaches.
  ([Agent governance](/use-cases/agent-governance/))

The injection becomes a logged non-event the on-call engineer reviews later, not an
outage to recover from.

## Looking for…

- **Per-user access** — an agent acting as the person behind it:
  [Acting for a person](/use-cases/credential-brokering/#acting-for-a-person).
- **Audit and attribution** — who did what, on whose behalf:
  [Know what every agent did](/use-cases/agent-governance/#know-what-every-agent-did).
- **Breach containment** — a prompt-injected or hijacked agent: the example above,
  and [Policy enforcement](/use-cases/policy-enforcement/).
- **Teams on shared infrastructure** — namespaces:
  [One control plane](/use-cases/agent-governance/#one-control-plane).

## See Also

- [Concepts](/concepts/) — how Warden works, end to end.
- [Architecture](/architecture/) — the broker in the request path, at a glance.
- [Agent Flow](/agent-flow/) — the path an agent takes once its identity is
  established.
- [Authentication](/identity/authentication/) — how an agent presents the
  identity Warden brokers from.
