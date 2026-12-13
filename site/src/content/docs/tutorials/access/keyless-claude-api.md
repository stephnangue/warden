---
title: "Keyless Access to the Claude API"
description: "Run Claude Code with no Anthropic API key, on the agent or in Warden, and see who refuses what it may not do."
sidebar:
  label: "Keyless Claude API access"
---

**Goal:** run Claude Code with no Anthropic API key: none on the agent, and none in Warden. Claude
Code sends its model calls to Warden with the agent's own identity. Warden trades it for an
Anthropic token that lasts 15 minutes, for one workspace, and good for inference only. Then you try
three things the agent may not do, and see who refuses each one.

Terraform sets up both sides, Anthropic and Warden.

| You run Claude Code | What happens | Who decides |
|---|---|---|
| as `coding-agent`, with Sonnet | it works | |
| as `coding-agent`, with Opus | refused, and Anthropic never sees the request | Warden's policy |
| as `other-agent`, which nobody registered | refused | Warden's groups |
| as `review-agent`, registered in Warden only | refused | Anthropic's federation rule |

---

## The problem

An agent that calls Claude usually holds an API key. The key works from anywhere, for anyone who
copies it, with any model, until somebody revokes it. Moving the key into a gateway helps the
agent, but now the gateway holds it.

## The solution

The agent has one thing: its identity, a JWT. It sends it to Warden in place of an API key.

Warden checks the JWT and the request, then signs a short statement saying which agent this is and
in which Warden role. Anthropic checks the signature against a federation rule and answers with a
token that lasts 15 minutes. Warden calls Claude with it. The agent never sees it. This is
[keyless federation](/federation/keyless-credentials/).

```
 Claude Code ──the request, with its JWT──► Warden ──signed statement────► Anthropic token endpoint
                                              │   ◄──15-minute token─────────┘
                                              └──the request, with the token──► Claude API
```

Anthropic needs Warden's public keys to check the signature. Terraform reads them from Warden and
stores them in the federation issuer, so Anthropic never has to reach Warden: it can stay on your
laptop.

## Prerequisites

- **An Anthropic organization for testing**, in which you have the **admin** role. An individual
  Console account isn't enough: Anthropic gives it no Admin API, and Terraform needs it. Set one up
  under [Settings → Organization](https://platform.claude.com/settings/organization).
- The **[`ant` CLI](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart)**, to
  sign Terraform in:
  ```bash
  brew install anthropics/tap/ant      # other systems: see the link
  ```
- **[Terraform](https://developer.hashicorp.com/terraform/install)** or
  **[OpenTofu](https://opentofu.org/docs/intro/install/)**, 1.11 or later. With OpenTofu, type
  `tofu` wherever you see `terraform`.
- **[Claude Code](https://docs.claude.com/en/docs/claude-code)**
- `openssl` and `jq`
- **Warden v0.23.0 or later**, the [binary](/install/binary/):
  ```bash
  curl -sL https://wardengateway.com/install.sh | bash
  warden --version
  ```

The cost is a few cents of Sonnet and Haiku tokens, billed to your organization.

### Get the files

Everything this tutorial runs is in the
[**warden-tuto**](https://github.com/stephnangue/warden-tuto) repository:

```bash
git clone https://github.com/stephnangue/warden-tuto.git
cd warden-tuto/anthropic/keyless-inference
```

## Step 1: start Warden

In a **first terminal**:

```bash
warden server -dev
```

The [dev server](/concepts/dev-server/) keeps everything in memory, and lets anyone who can reach
it sign in as an administrator. It listens on your machine only.

## Step 2: set up Anthropic and Warden

In a **second terminal**, sign in to Anthropic as an organization admin. This opens a browser:

```bash
ant auth login --profile admin --scope org:admin
ant auth status                      # shows your organization's ID
export TF_VAR_anthropic_organization_id=<your organization ID>
```

Then sign in to Warden, and apply:

```bash
export WARDEN_ADDR=http://127.0.0.1:8400
warden login -role=warden-admin      # no browser: the dev server signs you in

./agent-jwt.sh key                   # the key that signs the agents' identity
terraform init
terraform apply
```

`terraform apply` lists 17 resources. Type `yes`. It also prints warnings that `coding-agent` and
`review-agent` are now claimed: that is expected.

In Anthropic, it creates:

| What | Why |
|---|---|
| a workspace, `warden-keyless-<suffix>` | where the agent's tokens act, and where its usage is billed |
| a service account, `warden-keyless-<suffix>-coding-agent` | the identity Anthropic sees: no key, no login |
| a federation issuer | Warden's public keys, so Anthropic can check what Warden signs |
| a federation rule | for `coding-agent` in the Warden role `claude-coder`, a token for the service account, for inference only |

## Step 3: become the agent

Open a **third terminal**, in the same folder. It plays `coding-agent`:

```bash
export ANTHROPIC_BASE_URL=$(terraform output -raw base_url)
export ANTHROPIC_AUTH_TOKEN=$(./agent-jwt.sh coding-agent)   # the agent's identity

# keep your own Anthropic access out of this terminal
unset ANTHROPIC_API_KEY CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX CLAUDE_CODE_USE_FOUNDRY
```

`ANTHROPIC_AUTH_TOKEN` holds the agent's JWT, not an Anthropic token: Warden is the only one who
reads it. `ANTHROPIC_BASE_URL` points at Warden, in the role `claude-coder`:

```
http://127.0.0.1:8400/v1/anthropic/role/claude-coder/gateway
```

`agent-jwt.sh` stands in for the platform that would give the agent its identity, such as
Kubernetes or GitHub Actions.

## Step 4: run Claude Code

```bash
cd workspace
claude
```

Accept the prompt to trust the folder. Its `.claude/settings.json` starts Claude Code with Sonnet,
and keeps it away from your Warden and Anthropic sessions.

If you are signed in to claude.ai, Claude Code warns that the claude.ai connectors are disabled.
That is expected: the token in `ANTHROPIC_AUTH_TOKEN` takes precedence over your login. `/status`
shows the base URL and the token it uses.

**1. Ask: "Write a haiku about a key nobody holds."**

Claude answers. Your Claude Code holds no key, and neither does Warden: Warden got a token from
Anthropic for this call, and keeps it for the next ones until shortly before it expires.

**2. Switch to Opus with `/model opus`, and ask again.**

```
API Error: 403 Warden: permission denied
```

The role's policy allows Sonnet and Haiku. Warden reads the model in the request and refuses it
before it reaches Anthropic. Claude Code may put `Failed to authenticate` in front: it says so for
any 403. The message after `API Error: 403` is the reason, and `Warden:` says who gave it.

Switch back with `/model sonnet`.

## Step 5: try as other agents

Leave Claude Code with `/exit`. In the same terminal, take the identity of an agent nobody
registered:

```bash
export ANTHROPIC_AUTH_TOKEN=$(../agent-jwt.sh other-agent)
claude
```

Say hello:

```
API Error: 403 Warden: role "claude-coder" is not assumable through auth/agents/: no group grants it to this caller
```

The JWT is valid, but no group gives this agent the role.

Now `review-agent`. Warden knows it, and gives it the same role as `coding-agent`. Leave Claude Code
and try:

```bash
export ANTHROPIC_AUTH_TOKEN=$(../agent-jwt.sh review-agent)
claude
```

```
API Error: 403 Warden: failed to issue credential: failed to fetch credential: anthropic token exchange:
status 401: {"type":"error","error":{"type":"authentication_error","message":"Authentication failed"},...}
```

This time Warden lets the request through and asks Anthropic for a token. Anthropic refuses: its
federation rule names `coding-agent`, and Warden's statement names `review-agent`. Anthropic never
says why in its answer. In the Claude Console, the issuer's authentication history does.

Go back to `coding-agent` before you leave this terminal:

```bash
export ANTHROPIC_AUTH_TOKEN=$(../agent-jwt.sh coding-agent)
```

## Step 6: read the record

Warden wrote down every call. In the second terminal:

```bash
jq -c 'select(.type == "response" and (.request.path | contains("/gateway/")))
  | {agent: .auth.alias_name,
     model: .auth.policy_results.condition.inputs["request.data.model"],
     status: .response.status_code, refused: (.error // "" | .[0:60])}' audit.log
```

```json
{"agent":"coding-agent","model":"claude-sonnet-5-5","status":200,"refused":""}
{"agent":"coding-agent","model":"claude-opus-5-5","status":403,"refused":"permission denied"}
{"agent":"coding-agent","model":"claude-opus-5-5","status":403,"refused":"permission denied"}
{"agent":"coding-agent","model":"claude-sonnet-5-5","status":200,"refused":""}
{"agent":"other-agent","model":null,"status":403,"refused":"role \"claude-coder\" is not assumable through auth/agents/: n"}
{"agent":"other-agent","model":null,"status":403,"refused":"role \"claude-coder\" is not assumable through auth/agents/: n"}
{"agent":"review-agent","model":"claude-sonnet-5-5","status":403,"refused":"failed to issue credential: failed to fetch credential: anth"}
{"agent":"review-agent","model":"claude-sonnet-5-5","status":403,"refused":"failed to issue credential: failed to fetch credential: anth"}
```

Claude Code sends each refused call twice. `model` is the one Warden read in the request: there is
none for `other-agent`, which Warden refused before it looked at the request.

And look at what Warden stores to reach Anthropic:

```bash
warden cred source read anthropic
```

```json
{
  "config": {
    "audience": "https://api.anthropic.com",
    "auth_method": "oidc_federation",
    "organization_id": "..."
  },
  "name": "anthropic",
  "type": "anthropic"
}
```

No key.

---

## What just happened

**Anthropic trusts Warden's signature for one agent acting in one Warden role.**
[`anthropic.tf`][anthropic-tf] writes the federation rule. It matches the
[claims](/federation/assertion-claims/) Warden signs: the agent's entity, and its role.

```hcl
resource "anthropic_federation_rule" "coding_agent" {
  match = {
    audience       = "https://api.anthropic.com"
    subject_prefix = "wfe:root:${warden_entity.agent["coding-agent"].id}"
    claims         = { warden_role = "root/claude-coder" }
  }

  oauth_scope            = "workspace:inference"
  token_lifetime_seconds = 900
  workspace_id           = anthropic_workspace.this.id
  target = {
    service_account = { service_account_id = anthropic_service_account.agent.id }
  }
}
```

`sub` is `wfe:<namespace ID>:<entity ID>`: the [entity](/identity/entities/) the agent is
registered as. `warden_role` is `<namespace ID>/<role>`. The token Anthropic gives back acts as the
service account, in one workspace, for inference only.

**Warden registers the two agents, and gives their role Sonnet and Haiku.**
[`warden.tf`][warden-tf] holds a source that signs in to Anthropic with no key, and a spec that
names the federation rule and the service account:

```hcl
resource "warden_credential_source" "anthropic" {
  name = "anthropic"
  type = "anthropic"
  config = {
    auth_method     = "oidc_federation"
    organization_id = var.anthropic_organization_id
    audience        = "https://api.anthropic.com"
  }
}

resource "warden_credential_spec" "coder" {
  name   = "claude-coder"
  source = warden_credential_source.anthropic.name
  config = {
    subject_token_source = "warden_entity"
    federation_rule_id   = anthropic_federation_rule.coding_agent.id
    service_account_id   = anthropic_service_account.agent.id
  }
}
```

The role's policy reads the model in each request:

```hcl
path "anthropic/role/+/gateway/v1/messages*" {
  capabilities = ["create"]
  condition    = <<-CEL
    has(request.data.model) &&
    (request.data.model.startsWith("claude-sonnet-") ||
     request.data.model.startsWith("claude-haiku-"))
  CEL
}
```

A static group grants the role to both agents. The [Anthropic driver](/credential-drivers/anthropic/)
lists every setting of the source and the spec.

**Claude Code needed two settings**, the base URL and the token. Any client of the Claude API that
lets you change both works the same way, such as the Anthropic SDKs:
[Using the Anthropic SDK](/provider-backends/anthropic/#using-the-anthropic-sdk).

The two limits do different jobs. Warden sees each request, so its policy says *which models*.
Anthropic sees which agent Warden vouches for, so its rule says *which agents*, and the service
account and the scope say *where* and *what for*.

:::caution[Guardrails for a demo, not isolation]
Claude Code runs as you, on your machine. The settings in `workspace/` keep it away from your
Warden and Anthropic sessions, but a dev server trusts anyone who can reach it. In production, the
agent runs on its own machine or pod, with its own identity only.
:::

## The same calls without Claude Code

In the third terminal, after step 3:

```bash
ask() {
  curl -s "$ANTHROPIC_BASE_URL/v1/messages" \
    -H "Authorization: Bearer $ANTHROPIC_AUTH_TOKEN" -H 'content-type: application/json' \
    -d '{"model": "'"$1"'", "max_tokens": 100,
         "messages": [{"role": "user", "content": "Write a haiku about a key nobody holds."}]}' | jq
}

ask claude-sonnet-5-5      # works
ask claude-opus-5-5        # refused by Warden
```

For step 5, set `ANTHROPIC_AUTH_TOKEN` with `./agent-jwt.sh` instead of `../agent-jwt.sh`, and run
`ask claude-sonnet-5-5`.

## If something stops working

- **You restarted Warden.** Its memory is gone, signing keys and agents included. In the second
  terminal, run `warden login -role=warden-admin`, then `terraform apply`: it gives Anthropic the
  new keys and the agent's new ID.
- **`401` with a message that starts with `Warden:`.** The agent's JWT lasts an hour. Leave Claude
  Code, run `export ANTHROPIC_AUTH_TOKEN=$(../agent-jwt.sh coding-agent)`, and start it again.
- **`401 Warden: auth method "jwt" at "auth/agents/" requires a JWT bearer token`.** The token is
  empty: `agent-jwt.sh` wasn't found where you ran it, and the `export` went on without it. In
  `workspace/` it is `../agent-jwt.sh`; in the tutorial's folder, `./agent-jwt.sh`. Check with
  `echo ${#ANTHROPIC_AUTH_TOKEN}`, which prints 0 when it's empty.
- **`coding-agent` gets `Authentication failed` from Anthropic.** Wait a minute after
  `terraform apply` and try again. If it persists, the Console's authentication history for the
  issuer says which check failed.
- **Terraform says your Anthropic session has expired.** Run
  `ant auth login --profile admin --scope org:admin` again.

## In production

- **Public keys:** Anthropic doesn't refresh keys given inline. Serve Warden's keys at an `https`
  URL Anthropic can reach, with one of Warden's [publishers](/federation/publishers/), and point the
  issuer at it, so Anthropic gets each new key when Warden changes its signing key.
- **Signing key:** keep it in a KMS, with a [signer](/configuration/signer/).
- **Agent identity:** use the JWT your platform already issues, instead of `agent-jwt.sh`.
- **Spend:** give each team its own workspace and service account, so usage and limits follow them.
- **Terraform itself:** run it [from a pipeline](/configuration/terraform/pipeline/), with no
  stored secret.

## Clean up

Do this **before** you stop Warden, in the second terminal:

```bash
terraform destroy
rm -f agent.key agent.pub.pem audit.log
```

Anthropic archives the workspace, the service account, the issuer and the rule: the Console still
lists them as archived, and none of them works any more.

Then stop Warden with Ctrl-C. If you stopped it first, start it again, run
`warden login -role=warden-admin`, then `terraform destroy`.

If you use another `ant` profile day to day, switch back to it with `ant profile activate <name>`.

[anthropic-tf]: https://github.com/stephnangue/warden-tuto/blob/main/anthropic/keyless-inference/anthropic.tf
[warden-tf]: https://github.com/stephnangue/warden-tuto/blob/main/anthropic/keyless-inference/warden.tf
