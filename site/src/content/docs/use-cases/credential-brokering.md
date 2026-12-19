---
title: "Credential brokering"
description: "Give agents access without giving them secrets: Warden brings the upstream credential into each request, including for the person the agent acts for."
sidebar:
  order: 3
---

_Give agents access without giving them secrets._

## Every integration is one more secret in the agent

An agent only earns its keep when it can reach real systems — a Git host, a cloud
control plane, a database, an MCP server. Each of those wants a credential, so the
usual answer is to hand the agent one: an API key in an environment variable, a
token in a `.env` file, a service-account key baked into the image. Every new
integration adds another long-lived secret, and every one of them lives wherever
the agent lives.

That is exactly where secrets are hardest to protect. A key in the agent's
environment is a key in its process memory, its logs, its crash dumps, and its chat
context — one stray log line or one poisoned prompt away from leaking. And because
these credentials are long-lived and broadly scoped, a leak is standing access an
attacker can use for as long as the key stays valid, from anywhere, with nothing
tying it back to the agent that lost it.

The cost compounds with scale. Ten agents reaching ten systems is a hundred places
a secret can sit, each on its own rotation schedule, each a thing to provision when
an agent is created and revoke when it is retired.

## Warden brings the credential; the agent carries only an identity

Instead of handing the agent a key, Warden **brokers access**: at request time it
mints or retrieves a scoped, short-lived [credential](/concepts/credentials/) for
the upstream the agent is calling, and injects it into the proxied request rather
than handing it over. The agent presents **only its own identity** and never
receives a credential of its own.

The identity is something the agent already has — a JWT, a TLS client certificate,
or a SPIFFE SVID. The agent points an ordinary client at Warden as if Warden were
the upstream. Warden validates that identity through
[implicit authentication](/identity/authentication/#implicit-authentication),
resolves the roles its [groups](/identity/groups/) grant on this request,
authorizes the call, mints the credential, injects it, and streams the response
back. The credential lives only inside that one hop.

Because the same identity reaches *every* upstream, there are no per-system keys to
distribute and none to rotate per integration — the agent is **secretless**,
carrying an identity rather than a wallet of credentials. That identity is also
what every [policy](/identity/policies/) decision and [audit](/concepts/audit/)
entry ties back to, so access is attributable to the agent that used it rather than
to a shared key.

## No secret trove at the gateway either

A broker full of stored keys would become the very honeypot it is meant to remove.
So Warden need not hold a standing secret to broker *from*:

- **Keyless.** Where the upstream trusts it, a
  [keyless](/federation/keyless-credentials/) source proves who the caller is and
  lets the upstream issue the credential itself. There is no secret anywhere to
  steal.
- **Chained from your store.** Where the upstream only issues secrets, Warden
  [chains](/federation/credential-chaining/) the one it needs from your own secret
  store on each request, so it stays where you already manage it. In production,
  this is how to run a stored secret.
- **Held by Warden.** Storing the secret in Warden itself is the quick start, and
  the fallback when there is no store to chain from. Warden then
  [rotates](/concepts/credentials/#rotation) it on a schedule it manages, staging
  the change for upstreams that need time to propagate a new key.

Whichever it is, the credential never reaches the agent.

## Acting for a person

An agent rarely acts for itself. It answers a question for Alice, files a ticket
for Bob, opens a pull request for a whole team. With a single service identity,
every upstream call arrives as the *same* principal: the upstream cannot scope
access to the actual person, or record who a change was really for. Doing it the
old way means a credential, role, or policy per user — and most upstreams agents
reach (GitHub, Slack, and many more) have **no native on-behalf-of flow** at all.

Warden resolves **two identities per request**: the **agent** that calls, and the
**[user](/concepts/delegation/)** it acts for — a human, or another agent —
presented per request and validated through the same auth methods. The user is
identity-only, so it never widens what the agent may do; it is there to *scope* and
*attribute* the access. Carrying the user through to the upstream works three ways:

- **Native on-behalf-of.** Where the upstream or its IdP supports it, Warden
  exchanges the user's token. With **RFC 8693** or **ID-JAG** the downstream token
  carries both identities (`sub`=user, `act`=agent); **RFC 7523** (jwt-bearer, e.g.
  Entra OBO) has no actor slot, so it is impersonation — `sub`=user, no `act`. And
  with [keyless federation](/federation/keyless-credentials/), Warden's own
  assertion becomes the same kind of delegation token — the user as `sub`,
  qualified by `warden_namespace`, and the agent in `act` — so a verifier that
  evaluates arbitrary claims (a GCP attribute condition, a secrets vault's `jwt`
  auth mount) scopes access to that user while still binding the agent. (AWS STS,
  Entra ID and Alibaba Cloud RAM bind trust only on `sub`/`aud`, so there the
  assertion names the agent alone.)
- **The platform's own delegation.** Warden acts as the user in
  [Gmail, Drive and Calendar](/provider-backends/gws/), in
  [Microsoft 365](/provider-backends/msgraph/), and in a
  [GitLab you run yourself](/provider-backends/gitlab/#acting-for-the-user).
- **A per-user token from OpenBao or Vault, at scale.** For the many upstreams with
  no on-behalf-of flow, Warden reaches an **OAuth-app secrets engine** in OpenBao or
  Vault with a per-user identity assertion; a single **templated policy** there
  scopes the read to that user and returns a genuine per-user token, which Warden
  injects. One policy covers every user — no role per user — so on-behalf-of works
  for GitHub, Slack, and the rest, across a whole fleet.

Either way the credential is minted per user, cached per user, and bounded by both
the agent's and the user's token lifetimes — and every mint is attributed to the
user in the [audit log](/concepts/audit/) (`auth.user`), without the raw user
credential ever being recorded.

## Benefits

- **No secret in the agent** — there is nothing in the process, the environment, or
  the chat context to leak, log, or commit.
- **One identity, every system** — the agent authenticates as itself everywhere, so
  there are no per-integration keys to provision, distribute, or rotate.
- **Short-lived by default** — Warden mints a scoped credential per request and
  injects it for a single hop, so access does not outlive the work it was minted
  for.
- **The real person, even without on-behalf-of** — the upstream authorizes the
  verified human behind the agent, with one policy for every user.

## In practice

A coding agent needs to push to GitHub. It runs with a SPIFFE SVID and speaks plain
HTTPS to Warden's GitHub provider; it holds no GitHub token and no app key. When it
makes the call, Warden validates the SVID, checks that a group grants it the role
the request names, mints a short-lived GitHub App **installation token** from the
App's private key — chained from the team's secret store, so Warden fetches it per
mint rather than storing it — injects it into the push, and streams GitHub's
response back. No long-lived GitHub credential ever lands in the agent's
environment or its repository secrets.

A support agent triages tickets for many users. When it acts for Alice, her
identity is presented alongside the agent's; Warden reaches the OAuth-app engine
with a per-user assertion, the templated policy returns *Alice's* GitHub token, and
the agent opens the pull request **as Alice** — even though GitHub has no
on-behalf-of flow. The audit entry names the agent and Alice, and tomorrow's request
for Bob reuses the same one policy with no new role to create.

## See Also

- [Credentials](/concepts/credentials/) — sources, specs, drivers, lifetime, and
  rotation.
- [Keyless credentials](/federation/keyless-credentials/) and
  [credential chaining](/federation/credential-chaining/) — reaching upstreams
  without storing their secrets in Warden.
- [Delegation](/concepts/delegation/) — the two-principal model and the
  on-behalf-of mechanisms.
- [Assertion claims](/federation/assertion-claims/#an-agent-acting-for-a-user) —
  carrying the user in Warden's own assertion.
- [Authentication](/identity/authentication/) — implicit authentication and the
  credential forms an agent presents.
- [Policy enforcement](/use-cases/policy-enforcement/) — the per-call decision made
  before any credential is minted.
