<p align="center">
  <img src="./warden.png" alt="Warden" width="200" />
  <br/>
  <a href="https://openbao.org/ecosystem/integrators/">
    <img src="https://img.shields.io/badge/OpenBao-Integrator-purple" alt="OpenBao Integrator" />
  </a>
  <a href="https://github.com/stephnangue/warden/actions/workflows/ci.yml">
    <img src="https://github.com/stephnangue/warden/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" />
  </a>
  <a href="https://github.com/stephnangue/warden/releases/latest">
    <img src="https://img.shields.io/github/v/release/stephnangue/warden" alt="Latest Release" />
  </a>
  <a href="https://pkg.go.dev/github.com/stephnangue/warden">
    <img src="https://pkg.go.dev/badge/github.com/stephnangue/warden.svg" alt="Go Reference" />
  </a>
  <a href="https://codecov.io/gh/stephnangue/warden">
    <img src="https://codecov.io/gh/stephnangue/warden/branch/main/graph/badge.svg" alt="codecov" />
  </a>
  <a href="https://github.com/stephnangue/warden/blob/main/LICENSE">
    <img src="https://img.shields.io/github/license/stephnangue/warden" alt="License" />
  </a>
  <a href="https://img.shields.io/github/go-mod/go-version/stephnangue/warden">
    <img src="https://img.shields.io/github/go-mod/go-version/stephnangue/warden" alt="Go Version" />
  </a>
</p>

# Warden

**The enforcement point for AI agents. Warden authorizes every request, governs every agent, and never hands them a credential.**

Agents discover what they're allowed to access. Warden brokers every connection. Operators get one control plane for identity, policy, and audit — across every MCP server, cloud, code-host, observability stack, database, and SaaS the agent reaches.

## Try it in five minutes

The playground is Warden with everything it protects already in place: its own identity provider, and a small bank to govern. Start it:

```bash
docker run --rm --name warden-playground -p 127.0.0.1:8400:8400 \
  ghcr.io/stephnangue/warden:latest -dev-playground
```

Then open **[Getting started](https://wardengateway.com/getting-started/)** and pick your agent — Claude Code, Codex, Cursor, Gemini CLI, opencode, VS Code, or any MCP client. The tour is written out for each. In nine short scenarios your agent holds no secret while Warden brings the bank's credential, policy decides its tools and then its arguments, it acts for a person, a prompt-injected memo fails to move the money, every call is audited, the agent finds its own roles — and the last scenario puts your own GitHub behind Warden. There's no identity provider to set up and no API key to find.

---

## The problem

Agents are useful only when they reach real systems: cloud accounts, code repositories, observability stacks, databases, ITSM, secrets backends. Today, pointing an agent at production means handing it over-scoped, long-lived credentials, with no per-request policy and no identity-tied audit. Each new system is another credential in the agent's environment, governed by nothing in the request path.

The control gap, not the credential, is the headline. MCP servers make it acute — every server wraps one upstream API and holds one credential in process env, so an agent with a dozen tools has a dozen static secrets scattered across a dozen processes, none of them rotating, none of them governed.

## How Warden works

Warden sits in the request path between an agent and the systems it needs. The agent presents its own identity — a JWT, TLS client certificate, SPIFFE SVID, or Kubernetes service-account token — and points at Warden as if it were the upstream.

```
┌──────────────┐                      ┌──────────────┐                      ┌──────────────┐
│              │    identity only     │              │   real credentials   │ MCP servers  │
│   AI Agent   │ ───────────────────▶ │    Warden    │ ───────────────────▶ │ Cloud · LLMs │
│              │ ◀─────────────────── │              │ ◀─────────────────── │ Code · SaaS  │
│              │       response       │              │       response       │ ...          │
└──────────────┘                      └──────────────┘                      └──────────────┘
                                      • Identity ✓
                                      • Policy ✓
                                      • Audit ✓
```

For each request, Warden authenticates the identity, evaluates the call against policy at request time, injects the real upstream credential, and proxies it — streaming the response back unchanged. The agent holds no secrets, gets exactly the access its policy permits — no more — and every call is tied to its identity in the audit log.

Warden **need not hold a standing secret at all**. Rather than storing an upstream's key, it can prove *who the caller is* to the upstream and let the upstream mint the credential itself — or fetch a needed secret from an external vault per request and forget it — so there is no secret trove at the gateway to breach. And a request can carry a second identity: the person the agent is acting for. Warden verifies both, so the upstream can authorize the real human, not just the agent — even for systems that have no built-in way to act on someone's behalf.

Agents don't need that access wired in ahead of time. They can ask Warden which roles and systems are open to them and read a per-system recipe at runtime, then connect — so a newly mounted system is reachable without redistributing config or rebuilding an SDK. See [the agent flow](https://wardengateway.com/agent-flow/) for the full loop.

## Use cases

Warden does three things on every call an agent makes, and they work together: when a prompt-injected agent tries something it shouldn't, it holds no key to leak, policy refuses the call, and the log names the agent and the team that answers for it.

- **Policy enforcement** — every call is authorized the moment it happens, against the role a group grants the agent for that request, and nothing is allowed unless a rule allows it. Policy reaches past the system into the action: for MCP traffic, which tools an agent may call and which arguments it may pass, within limits such as a maximum amount; for every call, the caller's address, the time of day, and on whose behalf the agent is acting, read from the verified attributes its identity carries. The agent gets the narrowest fit for each step, not one grant for everything it might do.
- **Agent governance** — register every agent, name the team that answers for it, and refuse the ones nobody claimed. A credential proves which workload is calling, not who is accountable for it, so Warden keeps each agent with the team that sponsors it. A registered agent holds only the roles granted to it by name, and only while its team stands behind it; suspend it and it loses them on its next call, everywhere. Start by watching — Warden records which callers it would refuse — then turn refusal on. One identity, one policy and one audit log cover every system the agent reaches, namespaces keep teams apart on shared infrastructure, and every request is logged with the agent and the person it acted for, secrets never in the clear.
- **Credential brokering** — the agent presents only its own identity — a JWT, a TLS client certificate, or a SPIFFE SVID — and Warden brings the upstream credential into each request, so the agent never holds a key. Warden need not hold one either: it can prove the caller's identity so the upstream issues the credential itself, or fetch the secret from your own store on each request, which is how to run in production; keeping the secret and rotating it on a schedule is the fallback. When the agent acts for a person, the upstream sees that person, with their own scope, even where it has no built-in way to act on someone's behalf — and one policy covers every user.

See [the use-case guides](https://wardengateway.com/use-cases/) for the full write-ups.

## Supported systems

Warden fronts systems across MCP servers, LLMs, cloud, code-hosting, observability, ITSM, Kubernetes, secrets, and databases. Follow any link below to configure your first endpoint, or see [docs/provider-backends/README.md](https://wardengateway.com/provider-backends/) for the full list.

| Category | Providers | Warden does |
|---|---|---|
| MCP servers | [Generic](https://wardengateway.com/provider-backends/mcp/) — GitHub, Google Cloud, Slack, Cloudflare, …; [AWS](https://wardengateway.com/provider-backends/mcp_aws/) (SigV4) | Proxies tool calls — injects credentials, enforces tool-level policy |
| LLM APIs | [Anthropic](https://wardengateway.com/provider-backends/anthropic/), [OpenAI](https://wardengateway.com/provider-backends/openai/), [Mistral](https://wardengateway.com/provider-backends/mistral/), [Cohere](https://wardengateway.com/provider-backends/cohere/), [Amazon Bedrock](https://wardengateway.com/federation/keyless-model-access/) | Injects a short-lived token (keyless) or API key |
| Cloud infrastructure | [AWS](https://wardengateway.com/provider-backends/aws/), [Azure](https://wardengateway.com/provider-backends/azure/), [GCP](https://wardengateway.com/provider-backends/gcp/), [Alicloud](https://wardengateway.com/provider-backends/alicloud/), [IBM Cloud](https://wardengateway.com/provider-backends/ibmcloud/), [OVH](https://wardengateway.com/provider-backends/ovh/), [Scaleway](https://wardengateway.com/provider-backends/scaleway/), [Cloudflare](https://wardengateway.com/provider-backends/cloudflare/) | Temporary credentials / Bearer tokens |
| Code hosting & CI/CD | [GitHub](https://wardengateway.com/provider-backends/github/), [GitLab](https://wardengateway.com/provider-backends/gitlab/), [Atlassian](https://wardengateway.com/provider-backends/atlassian/), [Ansible Tower](https://wardengateway.com/provider-backends/ansible_tower/), [Terraform Enterprise](https://wardengateway.com/provider-backends/tfe/) | Injects App token, PAT, or Bearer token |
| Observability | [Datadog](https://wardengateway.com/provider-backends/datadog/), [Dynatrace](https://wardengateway.com/provider-backends/dynatrace/), [Elastic](https://wardengateway.com/provider-backends/elastic/), [Grafana](https://wardengateway.com/provider-backends/grafana/), [Honeycomb](https://wardengateway.com/provider-backends/honeycomb/), [New Relic](https://wardengateway.com/provider-backends/newrelic/), [Prometheus](https://wardengateway.com/provider-backends/prometheus/), [Sentry](https://wardengateway.com/provider-backends/sentry/), [Splunk](https://wardengateway.com/provider-backends/splunk/) | Injects API key / proxies metrics |
| Microsoft 365 | [Microsoft Graph](https://wardengateway.com/provider-backends/msgraph/) — mail, calendar, Teams, SharePoint, OneDrive, Entra ID | Calls Graph as the signed-in person the agent acts for, or as the app |
| Google Workspace | [Google Workspace](https://wardengateway.com/provider-backends/gws/) — Gmail, Drive, Calendar, Docs, Sheets, Chat, Admin SDK | Calls Google as the signed-in person the agent acts for, with no service account key |
| Incident & ITSM | [PagerDuty](https://wardengateway.com/provider-backends/pagerduty/), [ServiceNow](https://wardengateway.com/provider-backends/servicenow/), [Slack](https://wardengateway.com/provider-backends/slack/) | Injects Bearer token |
| Kubernetes | [Kubernetes](https://wardengateway.com/provider-backends/kubernetes/) | Injects service account token |
| Secrets backend | [HashiCorp Vault / OpenBao](https://wardengateway.com/provider-backends/vault/) | Mints short-lived tokens |
| Databases | [AWS RDS / Aurora](https://wardengateway.com/provider-backends/rds/), [AWS Redshift](https://wardengateway.com/provider-backends/redshift/) | Issues IAM database auth token |

## Authentication methods

Agents prove who they are with the methods below; none binds a role at login, since groups grant roles on every request. People sign in with their company login.

| Method | Identity Source | How the agent presents the credential to its SDK |
|--------|----------------|----|
| **JWT** | Signed JWT token | The **same JWT** goes in whichever credential slot the upstream SDK natively expects (`AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `X-Vault-Token`, `Authorization: Bearer`, …). Warden detects it, validates the identity, and swaps in the real upstream credential. Existing SDK code keeps working — only the base URL changes. |
| **TLS Certificate** | X.509 client certificate | Identity is proven at the TLS handshake (or forwarded by a TLS-terminating proxy via `X-SSL-Client-Cert`). The SDK's credential slot is filled with any placeholder value — Warden ignores it once cert auth has proven the identity. Role selection follows the same per-provider conventions as JWT mode. |
| **SPIFFE** | SPIFFE X.509-SVID or JWT-SVID | First-class SPIFFE identity on a single mount: a workload presents an X.509-SVID at the TLS handshake (or forwarded by a TLS-terminating proxy) or a JWT-SVID as a bearer token, and Warden verifies it against the trust domain's bundle — with federation across trust domains and periodic refresh. It relies on short-lived SVIDs and bundle rotation rather than revocation lists, so it suits workloads already issued identities by a SPIFFE provider such as SPIRE. |
| **Kubernetes** | Kubernetes ServiceAccount token (projected SA JWT) | The pod's ServiceAccount token goes in the SDK's credential slot exactly as in JWT mode. Warden validates it with the issuing cluster itself — no public keys to distribute — and groups grant roles by the ServiceAccount's namespace and name. |
| **OIDC** (people) | Your company login: Microsoft Entra ID or any OpenID Connect provider | Operators sign in from the command line through their browser. The identity provider's groups decide which roles they hold, so access is managed where the rest of the company's is. |

## Tutorials

Once the playground has shown you the ideas, take them further.

**Governing an agent.** In the same playground: register one of the
tour's agents, have its team sponsor it, grant its roles by name, and
then refuse the agents nobody claimed. See
[the tutorial](https://wardengateway.com/tutorials/identity/govern-an-agent/).

## Install

Warden is a single static binary — the same one is both the command-line client and the server — and a container image built from it.

```bash
docker pull ghcr.io/stephnangue/warden:latest
# or, on macOS and Linux:
curl -sL https://wardengateway.com/install.sh | bash
```

Windows archives and the Helm chart are published on every release too; see [the install guide](https://wardengateway.com/install/) for those. To go from a one-command dev server to a real deployment, see [Set up your first server](https://wardengateway.com/deploy/).

## Architecture

See [the architecture overview](https://wardengateway.com/architecture/) for Warden's design decisions, high availability model, and deployment configuration.

## Kubernetes

A first-party Helm chart deploys Warden as a 3-replica HA cluster on any Kubernetes 1.27+ cluster — bring your own Postgres, your own TLS certificate, and either a Vault Transit endpoint for auto-unseal or a static seal key for development. The chart ships production-leaning defaults; a dev values file shrinks the install to a single replica for kind or minikube, and a single pod can keep its data on a volume, with no database.

See [the chart reference](https://wardengateway.com/deploy/kubernetes/helm/) for the values it exposes, and [the Kubernetes guide](https://wardengateway.com/deploy/kubernetes/) for the full deployment walkthrough.

## Contributing

We welcome contributions! See the [contributing guide](CONTRIBUTING.md) for setup instructions, build commands, testing conventions, and submission guidelines.

## License

[MPL-2.0](LICENSE)
