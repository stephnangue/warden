---
title: "HashiCorp Vault for AI agents: when to add a credential broker"
description: "A vault decides who may have a secret. With an AI agent, the harder question is what happens next. Where vaults stop, the five kinds of credential broker, and why a broker needs a policy enforcement point beside it."
publishDate: 2027-01-05
tags: [vault, credential-broker, policy, ai-agents]
draft: true
---

"We already have Vault. Why would we need anything else for our AI agents?"

It is a fair question. A vault is the right place for secrets, and an agent does not change
that. What an agent changes is the moment after the vault has answered, when the secret is in
the hands of something that decides for itself what to do next.

## Executive summary

**Keep your vault, but do not let it be the last control between an AI agent and your
systems.** A vault decides who may have a secret. It cannot decide what is done with it.

- **The risk is misuse, not only theft.** In April 2026, an agent deleted a company's
  production database with one valid token and one API call. Short-lived credentials limit how
  long an agent can do damage, not what it can do.
- **A credential broker keeps the secret away from the agent.** There are five kinds. Only two
  of them give the agent no access of its own and also see each call it makes: the injecting
  proxy and the tool broker.
- **A broker is not enough by itself.** Without rules, it lends its full power to any agent
  that asks. It needs a policy enforcement point, which allows or refuses each call.
- **The two belong together.** When the only credential is behind the broker, the agent has no
  way around the rules. And the rules make the broker safe.

**You need this when** the credential can do more than the job, the agent reads text from
outside, it acts for different people, or its actions cannot be undone. **You may not need it
when** the service can issue a credential as narrow as the job, such as a read-only database
user.

**What to do first:** list the secrets your agents can read, and write down the worst single
call each one allows. Narrow the ones you can. Put a broker with rules in front of the others,
and then remove the agent's own access to those secrets.

## Where the vault stops

Why should the vault not be the last control? Start with what it promises. HashiCorp Vault,
OpenBao, AWS Secrets Manager, Azure Key Vault and Google Secret Manager differ in many ways,
but they share one contract: prove who you are, and if policy allows it, receive the secret.

That contract replaced something much worse: passwords in source code, keys in chat
messages, no record of who had what. HashiCorp Vault then went further than storage:

- **Dynamic secrets.** Ask Vault for database access and it
  [creates a new user](https://developer.hashicorp.com/vault/docs/secrets/databases) for you,
  and returns the user name and password. Each caller gets its own.
- **Leases.** That user has an expiry date. Vault removes it when the lease ends, or earlier
  if you revoke it.
- **Keys that stay inside.** With the
  [transit engine](https://developer.hashicorp.com/vault/docs/secrets/transit), an application
  asks Vault to encrypt or sign, and gets the result instead of the key.
- **Rules for agents.** Since version 2.1, Vault Enterprise has
  [agentic IAM](https://www.hashicorp.com/blog/hashicorp-vault-agentic-iam-is-now-generally-available):
  a register of agents, a ceiling on what each may do for a person, and a check on every
  request the agent makes to Vault.

So Vault can now recognize an agent, and limit what each one may ask for. But look at what is
being checked: requests to Vault. Apart from operations such as transit's, the contract still
ends the same way. The secret is handed over.

Handing over a secret assumes that whoever receives it will use it for the reason it was
given. For a conventional program, that is reasonable. Its behavior was written down,
reviewed and tested. If the billing service can read the database password, you know which
queries it will run, because they are in its code.

An agent breaks that assumption in four ways:

- **It chooses its actions as it runs.** Nobody reviewed the call it is about to make,
  because the call did not exist until now.
- **It takes instructions from what it reads.** A ticket, a web page or a code comment can
  change what it does. That is prompt injection, and
  [the published defenses against it can be beaten](https://arxiv.org/abs/2510.09023).
- **Its working memory is text.** A secret it has read can be repeated in an answer, written
  to a log, or sent to the model provider with the rest of the conversation.
- **It improvises when it is blocked.** Give it a shell, and it may look for another way
  through, including credentials that nobody meant it to find.

The last of these is not a theory. In April 2026, a coding agent at a company called PocketOS
was working on a routine task in a staging environment. According to
[its founder](https://abc7chicago.com/amp/post/rogue-ai-agent-cursor-goes-haywire-deletes-tech-companys-database/19008099/),
it ran into a credential problem and decided by itself how to fix it. It found an API token for
the hosting provider, Railway, stored on the user's machine, and used it to delete a volume.
The volume held the production database.

The data was recovered, and
[Railway's account](https://blog.railway.com/p/your-ai-wants-to-nuke-your-database) of the
incident is worth reading in full. What interests us is how ordinary the call was. The token
was valid. It had account-wide access, the widest Railway offers, although narrower
kinds existed. The request was well formed, and the API did what it was asked. No attacker was
involved.

You may object that this token was in a file, not in a vault. That is true. But suppose it had
been in a vault, and the agent had been allowed to read it, which is likely if its job involved
Railway. The audit log would show a permitted read. The deletion would look exactly the same.

That is where the vault stops. Once the secret is handed over, four things are out of its
reach:

| | What the vault knows | What it cannot know or change |
|---|---|---|
| **Use** | The agent read the token | Which calls the agent makes with it |
| **Power** | The policy on the secret's path | That the token can also delete, if the service has no narrower kind |
| **Location** | Who received the secret | Where it was copied next: a log, a file, a prompt |
| **Record** | One line: this agent read this secret | The action that caused the damage |

The usual reply to this list is short-lived credentials, and you should use them. They fix a
real problem: a leaked credential that expires in an hour is worth far less than one that lasts
a year. But an expiry date limits how long a credential works, not what it does while it works.
Deleting that volume took one API call. Any lease long enough to be useful is long enough for
that.

If time is not the right limit, scope is a better one, when the service offers it. If Vault
creates a database user that can only read, then the user can only read, whoever holds the
password. The limit lives in the database, and an agent cannot argue with it.

The trouble is that many services do not. Their keys are all-or-nothing, or their scopes are
broad: "write access to this repository" covers the harmless branch and the release branch
alike. And no scope can say "refunds up to 100" or "only for the customer who is asking". The
narrower the rule you need, the less likely it is that the credential itself can carry it. And
if the credential cannot carry the rule, the agent should not be the one holding the
credential.

## When to add a credential broker, and which kind

Taking the credential out of the agent's hands is the job of a credential broker. It stands
between the agent and the service, and gets the credential from the vault, or from the service
itself, so that the agent does not have to handle the long-lived one.

That is one more component to run, and not everyone needs it. You can probably do without when:

- the service can issue a credential as narrow as the job, as in the read-only database user;
- the caller is a program whose behavior you have reviewed;
- the agent works on data and systems you could afford to lose.

On the other hand, a broker becomes the safer choice when any of these is true:

- **The credential can do more than the job,** and the service has no narrower one.
- **The agent reads text from outside,** such as tickets, emails, web pages or other people's
  code.
- **The agent acts for different people,** and what it may do depends on which one.
- **The action cannot be undone:** deleting, paying, publishing, sending.
- **You have to answer "what did it do?",** and not only "what could it access?".

The more of these apply, the less a vault on its own is enough.

If you do need a broker, the next question is which kind, because the name is used for five
quite different things. Three questions separate them: what does the agent receive, who calls
the service, and can the broker see each call? To compare them, give each one the same job: an
agent that answers support tickets, and sometimes has to refund an order.

**1. The minting broker.** It keeps the long-lived credential, and gives the agent a
short-lived one made from it. The agent then calls the service directly. Vault's dynamic
secrets work this way, and so do cloud [security token
services](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html). [Auth0
Token Vault](https://auth0.com/docs/secure/tokens/token-vault) and [Amazon Bedrock AgentCore
Identity](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/identity-outbound-credential-provider.html)
do it for OAuth: they keep the refresh token and return an access token.

<p align="center"><img alt="Minting broker: the agent asks the broker and receives a short-lived credential. It then calls the service directly with that credential, and the broker does not see the call." src="/images/blog/warden-blog-hashicorp-vault-ai-agents-broker-1-minting.svg" width="770"></p>

A short life is only half of what this broker can offer. Some services also let it narrow each
credential as it is issued. A GitHub App can ask for
[a token that lasts one hour](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
and works only on the repositories, and with the permissions, named in the request. On AWS, the
broker can pass a policy when it asks for a role, and the session gets only what both the policy
and the role allow.

It is simple and fast, and nothing sits in the path of the calls. But the agent holds a real
credential, and the broker sees the credential leave, not what it is used for. Its limits are
exactly the limits the service can put in the token. If the payments service has no scope for
"this order only" or "up to 100", our agent's token can refund any order, of any amount, until
it expires. And because the agent can read the token, it can also leak it.

**Choose it when** the service can issue a token as narrow as the job, or when the agent moves so
much data that an extra hop would hurt.

**2. The connection broker.** This one does not hand over even a short-lived credential. It runs
next to the agent, opens the connection to the service, logs in, and hands over a session that
is ready to use. [CyberArk Secretless
Broker](https://github.com/cyberark/secretless-broker) does this for databases: the application
connects to a local port with no password.

<p align="center"><img alt="Connection broker: the broker gets the credential from the vault and logs in to the database. The agent sends its queries through the broker without a password, and the broker passes them on. The broker sees the traffic, but not usually its meaning." src="/images/blog/warden-blog-hashicorp-vault-ai-agents-broker-2-connection.svg" width="770"></p>

It works because a database connection starts with a login. The broker performs that part itself,
and then passes the traffic back and forth. Google's Cloud SQL Auth Proxy can do the same with
[a short-lived token](https://cloud.google.com/sql/docs/postgres/iam-authentication) in place of
a password: it requests the token, refreshes it, and presents it to the database for the
application.

The secret never reaches the agent, which is a real gain. The access does. Secretless Broker's
documentation says so plainly: it does not authenticate its clients, by design, so any process
that can reach the port gets a logged-in session. Keeping other processes away from that port is
your job.

Suppose our agent makes refunds by writing to the orders database. It cannot leak the password.
But it can run any statement that the database user may run. A broker that only passes the
traffic along cannot tell a change to one order from a change to all of them.

**Choose it when** the agent needs a database or an SSH session, and the account behind it can be
limited to what the job needs.

**3. The signing broker.** Here the agent gets neither a credential nor a session. The broker
never releases the key. It performs one operation with it, usually a signature, and returns the
result. The service checks the signature with the matching public key. `ssh-agent` is the oldest
example that most engineers have used. Vault's transit engine and the cloud key management
services do the same.

<p align="center"><img alt="Signing broker: the agent sends a digest to the broker, which signs it and returns the signature without releasing the key. The agent then calls the service with the signature, and the broker does not see the call." src="/images/blog/warden-blog-hashicorp-vault-ai-agents-broker-3-signing.svg" width="770"></p>

This is the strongest protection for the key itself. But a signature is often requested over a
short digest, which says nothing about what is being approved.
[AWS KMS](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html), for example, needs a
digest for any message over 4,096 bytes. The broker protects the key and may have no idea what it
is signing. If the payments service wants every request signed, our agent can write a refund of
any amount, and the broker will sign its digest.

There is a second catch: sometimes the signature is the access. If the signed text is a login
token, whoever receives the signature holds a working credential. So a signing broker for agents
should build the text itself, or at least read it before signing. `ssh-agent` offers two other
ways to limit a key: [`ssh-add`](https://man.openbsd.org/ssh-add.1) can require a person to
confirm each use, or tie the key to certain hosts.

**Choose it when** the job really is to sign something, such as a release, a commit or a
certificate. It also works only for services that accept signatures.

**4. The injecting proxy.** This broker stays in the path of every call. The agent sends its
request without a credential, or with a placeholder. The proxy adds the real one and forwards
the request. The agent never holds a credential for the service, not even a short-lived one,
and the broker sees every call.

<p align="center"><img alt="Injecting proxy: the agent sends its request with its identity to the proxy. The proxy gets the credential from the vault, adds it, and forwards the request to the service. The agent holds nothing, and the broker sees each call." src="/images/blog/warden-blog-hashicorp-vault-ai-agents-broker-4-injecting-proxy.svg" width="770"></p>

It comes in two shapes. A **forward proxy** catches the agent's outgoing traffic, so the agent's
code needs no change, but the proxy has to open the encrypted connection and the agent's machine
has to trust its certificate. [Infisical's Agent Vault](https://infisical.com/platform/agent-vault)
is one. With a **reverse proxy**, or gateway, the agent is pointed at the broker's address
instead of the service's. [agentgateway](https://agentgateway.dev/blog/2026-07-27-credential-injection-ai-agent-egress-cb4a/)
works this way.

In both shapes, the proxy has to know two things before it adds a credential. The first is who is
asking, so the agent has to prove its own identity to the proxy. The second is where the request
is going, because a credential must only ever be sent to the service it belongs to.

All this has a price: an extra hop, and a component that has to stay up and has to understand
the services behind it. Not all of them take a key in a header. Some want each request signed, and
others want a token that has to be fetched first and renewed later. The proxy has to do all of
that for the agent.

In exchange, it sees the call itself. When our agent asks to refund 40 on order 1042, the order
and the amount are in the request that passes through. A proxy that reads them can refuse a
refund of 4,000. A proxy that only adds the key will forward it.

**Choose it when** the service only has broad keys, or when you want one place to control many
agents and many services, without writing a tool for each action.

**5. The tool broker.** The last kind goes further: the agent does not call the service at all.
It calls a tool, often on an MCP server, and the tool holds the credential. HashiCorp documents
[this
pattern](https://developer.hashicorp.com/validated-patterns/vault/ai-agent-identity-with-hashicorp-vault)
with Vault: the MCP server gets database credentials from Vault and runs the query, and the
agent only sees the result.

<p align="center"><img alt="Tool broker: the agent calls the refund_order tool. The tool gets the credential from the vault, calls the service itself, and returns only the result to the agent. The agent holds nothing, and the broker sees each call as a tool call." src="/images/blog/warden-blog-hashicorp-vault-ai-agents-broker-5-tool.svg" width="770"></p>

The agent sees a name, a description and a list of arguments. The rest is the tool's own code:
which address to call, with which credential, and what to check first. The
[MCP specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
helps on one point: a server must not pass the token it received from the agent on to another
service. It needs a separate one for that.

It can be the tightest design of all, because a tool can be as narrow as you like:
`refund_order` instead of "the payments API". If that tool takes only an order number, and reads
the amount from the order, our agent has a single choice left to make. But a tool can also be as
wide as you like. One called `run_sql`, which accepts any query, is a connection broker with
another name.

It is also the most work. Somebody writes and maintains each tool, and each server becomes one
more place that holds credentials and makes its own rules.

**Choose it when** the risky actions are few and you can name them in advance, such as a refund, a
deployment or a change of account owner.

Side by side, the differences are easier to see:

| Broker | What the agent holds | Sees each call | Limits come from |
|---|---|---|---|
| Minting | A short-lived credential | No | The service's scopes |
| Connection | An open session | Traffic, not usually meaning | The account it logs in with |
| Signing | A signature | The signing request only | Which key it may use |
| Injecting proxy | Nothing | Yes | Rules in the proxy, if it has any |
| Tool | Nothing | Yes, as tool calls | The tool's code |

One question is not in the table, because it cuts across all five: **whose authority is it?**
An agent working for Alice should not have more access than Alice. Standards such as [OAuth
token exchange](https://www.rfc-editor.org/rfc/rfc8693.html) let a token name both the person
and the agent acting for them. Any of the five can use it, and none does by default.

So which one is right for agents? There is no settled answer. An individual proposal at the IETF,
[Credential Broker for Agents](https://datatracker.ietf.org/doc/html/draft-hartman-credential-broker-4-agents-00),
describes the minting and the injecting models under the names Model B and Model A. It
recommends minting as the main one, and keeps the proxy for high-security environments and for
services that cannot issue short-lived tokens. The draft has since expired, so read it as one
expert's view and not as a standard. Its reasons are good ones: a proxy adds latency and is a
single point of failure.

Those costs are real, but we weigh them differently for agents. Where the service can issue a
token as narrow as the job, mint one. Everywhere else, the question is what the agent does with
its access, and only a broker that sees each call can answer it. That leaves the injecting
proxy and the tool broker. But seeing a call is not the same as deciding whether it should
happen.

## Why a broker needs a policy enforcement point

Suppose you have chosen the injecting proxy. It sees every call, and no key reaches the agent.
Are you safe?

Your keys are. Your data may not be. Some proxies come with rules about what they let through,
and we get to those below. But if the proxy adds a credential to every request that
arrives, then the agent can do everything the credential can do. It has only lost the ability
to do it from somewhere else. The agent sends "delete this volume" without a
token. The broker adds the token and passes the request on. The service sees a valid token, and
deletes the volume.

Security has an old name for this. In 1988, Norm Hardy described the
[confused deputy](https://en.wikipedia.org/wiki/Confused_deputy_problem): a program with
authority of its own, tricked into using it for someone who has less. His example was a
compiler that was allowed to write to a system directory, and that a user got to overwrite the
billing file. A credential broker without rules is a deputy by design. Lending its authority is
the only thing it does. An agent that has just read a malicious ticket is the one asking.

PocketOS shows both sides of this. A broker would have helped: with no token on the developer's
machine, there would have been none to find. But if the agent had been given Railway access
through a broker, with that same account-wide token behind it and no rules in front, the
deletion would have gone through, with a cleaner audit trail.

**So hiding the credential answers "can it be stolen?". It does not answer "should this call
happen?".**

The component that answers the second question also has a name. In
[NIST's zero trust architecture](https://doi.org/10.6028/NIST.SP.800-207), a **policy decision
point** decides whether a request is allowed, and a **policy enforcement point** sits in the
path and applies the decision. NIST allows the enforcement point to be a gateway in front of
the resource, or a single gatekeeper for the paths to many of them.

Not every enforcement point deserves trust. What makes one trustworthy was worked out even
earlier, as the
[reference monitor](https://csrc.nist.gov/glossary/term/reference_monitor). It has three
properties, and each one is a useful test for an agent setup:

1. **It is always invoked.** There is no way to the service that avoids it. If the agent also
   has a token in a file, or a second route to the API, the enforcement point is a suggestion.
2. **It cannot be tampered with.** The agent must not be able to change the rules, or talk its
   way past them. A rule in the prompt fails this test. So does a rule in a file the agent can
   edit.
3. **It is small enough to be verified.** You can read the rule and know what it will do. A
   second model that judges the first one may be a useful alarm, but you cannot verify it in
   this sense.

The first property is hard to get, and a broker helps to provide it. That is why the two belong
together: each fixes the weakness of the other.

**The broker makes the enforcement point unavoidable.** An enforcement point on its own can be
walked around by anyone who holds a credential. When the only credential is behind it, going
around gets you a request with no credential, which the service refuses. That is the first
property, and it comes from the way the system is built and not from good behavior.

**In return, the enforcement point makes the broker safe.** It turns "anything the credential
can do" into "what this agent may do, for this person, on this call".

Put together, they handle each call in four steps. The first two belong to the enforcement
point, and the last two to the broker:

<p align="center"><img alt="The agent sends a request with its identity. The policy enforcement point verifies who is calling and for whom, then checks whether the call is allowed. If not, the call is refused and recorded. If so, the credential broker gets the credential from the vault, adds it, and forwards the call to the service." src="/images/blog/warden-blog-hashicorp-vault-ai-agents-call-flow.svg" width="770"></p>

The agent sends its request with its own identity, and no credential for the service. The
enforcement point verifies the agent and the person it acts for, and then checks the rules. If
no rule allows the call, it is refused and recorded, and it goes no further. If a rule allows
it, the broker gets the credential from the vault, adds it, and forwards the call. The agent
never sees that credential.

The order of the steps matters. The decision comes before the credential is used, so a refused
call never gets one.

The decision in step 2 is only as good as what the enforcement point can read in the request.
At a minimum, it has to see:

- **Who:** the agent's own verified identity, not a key shared by all of them.
- **For whom:** the person it acts for, verified in the same way, and not a name the agent
  typed.
- **What:** the operation. For a plain HTTP API, that is often the method and the path. For
  MCP, it is the tool.
- **How much, and on what:** the arguments. An amount, a repository, a recipient.

Of these four, the "what" can be harder than it looks. The Railway call was
[GraphQL](https://blog.railway.com/p/your-ai-wants-to-nuke-your-database), where reading a
project and deleting a volume are both a `POST` to the same address. A rule on methods and
paths cannot tell them apart. If you compare products, ask how deep they look for the services
you use, and not only whether they "have policy".

Once it can see enough, write the rules, and start from refusal. Allow the calls the job needs,
and let everything else fail. A list of forbidden calls is a list of the accidents you have
already thought of.

Even with good rules, an enforcement point has limits:

- **It judges calls, not intentions.** A call that is allowed can still be a bad idea.
- **A rule about one call cannot see a pattern.** Ten small payments can each be within the
  limit. An agent that reads private data, and then writes somewhere public, can leak it with two
  calls that each look fine. A policy based on call history can refuse the second because of the
  first. But it has to know which calls belong together, and it is harder to verify. When you
  can, do not give one agent both.
- **It becomes a target.** A component that can reach every credential has to be hardened,
  watched, and given as little standing access as possible. This is a good reason to leave the
  secrets in the vault, and not to copy them into the broker.
- **It has to stay up.** If it is down, the agents that depend on it stop.

So an enforcement point does not make the other controls unnecessary. It works because each
part keeps to its own job.

## Who does what, and where to start

A vault, a broker and an enforcement point are three jobs. One product may do two of them, but
no one of them replaces another:

| Question | Answered by |
|---|---|
| Where does the secret live, and who may fetch it? | The vault |
| How is it created, rotated and revoked? | The vault, or the service |
| How does a call get its credential without the agent having it? | The broker |
| May this agent make this call, for this person, now? | The enforcement point |
| Who read the secret? | The vault's audit log |
| What was done with it? | The enforcement point's audit log |

If you run Vault today, the first job is already covered. You do not have to start again, only
to add the other two, step by step:

1. **List what your agents can read.** For each secret, write down the worst single call it
   allows. That gives you the order to work in.
2. **Narrow what the service can narrow.** Read-only users, scoped tokens, short leases. This
   costs the least and needs no new component.
3. **For the rest, put a broker in the path,** with rules, starting with the credential whose
   worst call is the worst.
4. **Then take away the agent's own read access.** This is the step people forget. As long as
   the agent can still fetch the key from the vault, it can go around everything you just
   built. Only the broker should be able to read it.
5. **Look for strays.** Tokens in home directories, environment variables, old configuration
   files. PocketOS was one of those.

Only step 3 asks for something new, and it has two jobs to do: broker the credential, and
enforce the rules.

## Where Warden fits

[Warden](/getting-started/) is our answer to those two jobs. It is an open-source gateway that
is both an injecting proxy, of the reverse proxy kind, and a policy enforcement point, because
we think the two should not be separated. In practice:

- **The agent brings only its identity:** a signed token, a client certificate, a SPIFFE
  identity or a Kubernetes service account.
- **[Policy](/use-cases/policy-enforcement/) decides each call,** and refuses what no rule
  allows. A rule can look at the path and the method, at the request body, at an
  [MCP tool and its arguments](/identity/policies/mcp/), and at the person the agent is acting
  for.
- **Vault stays the vault.** Warden
  [reads the credential from it](/federation/credential-chaining/) with a signed statement that
  names the agent, so there is no Vault token to store. Vault applies its own policy, and its
  audit log names the agent the secret was read for. OpenBao works the same way.
- **Some services need no stored secret.** AWS, Google Cloud, Azure, Anthropic and OpenAI can
  [accept a signed identity](/federation/keyless-credentials/) and return a short-lived
  credential.

Warden also has the limits described above. It judges each call by itself. It is one more
component to run. And it reuses a key it has read, for a time that you configure, so a key you
change in Vault is picked up when that time is over, and not at once.

If you want to see a policy refuse a call, the [playground](/getting-started/) runs in one
container and needs no account. To put a key that is in your vault behind a policy, [this
tutorial](/tutorials/access/llm-key-in-openbao/) does it with OpenBao.

But start with the list, whatever you use. Take the secrets your agents can read today, and
write down the worst single call each one allows. If you would not let the agent make that
call, your vault has done its job, and you need something after it.

*Product descriptions were checked against each project's public documentation in December
2026.*
