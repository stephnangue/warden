---
title: "A Key in OpenBao for an LLM Platform Without Federation"
description: "Run Claude Code on DeepSeek with no key on the agent: Warden reads the key of the calling agent, or of its team, from OpenBao, which decides who may read which key."
sidebar:
  label: "LLM keys in OpenBao"
---

**Goal:** run Claude Code on DeepSeek, with no DeepSeek key on the agent. DeepSeek knows nothing of
workload identity federation: it takes an API key, and nothing else. So the key lives in
[OpenBao](https://openbao.org/), at a path that belongs to one agent or to one team. Warden signs
in to OpenBao with no credential of its own, reads the key for the agent that is calling, and adds it
to the request. Then you try what the agent may not do, and see who refuses each thing.

DeepSeek is the example. **The same setup works for any LLM platform that only takes a key**: Mistral
and Cohere, which Warden has providers for, and the others it reaches with its generic `rest`
provider (Groq, Together AI, Fireworks AI, xAI, Perplexity, OpenRouter…).
[Other platforms](#other-platforms) says what changes.

Terraform sets up both sides, OpenBao and Warden.

| You run Claude Code | What happens | Who decides |
|---|---|---|
| as `coding-agent`, with its own key, with `deepseek-flash` | it works | |
| as `coding-agent`, with Opus | refused, and DeepSeek never sees the request | Warden's policy |
| as `other-agent`, which nobody registered | refused | Warden's groups |
| as `review-agent`, with the key of its team, `platform` | it works | |
| as `data-agent`, with the key of its team, `data` | it works | |
| as `review-agent`, with Warden told to read another agent's path | refused | OpenBao's policy |

---

## The problem

An agent that calls DeepSeek holds an API key. The key works from anywhere, for anyone who copies it,
until somebody revokes it. DeepSeek offers nothing better: no short-lived token, no way to say "this
workload, and no other". Moving the key into a gateway helps the agent, but now the gateway holds a
key that every agent shares.

## The solution

The agent has one thing: its identity, a JWT. It sends it to Warden in place of an API key.

Warden checks the JWT and the request. Then it signs a short statement saying which agent this is,
and gives it to OpenBao, which checks the signature and answers with a token that lasts five minutes
and can read **one path**: the one that belongs to this agent, or to its team. Warden reads the key
there, adds it to the request, and calls DeepSeek. This is
[credential chaining](/federation/credential-chaining/), with no credential for OpenBao either.

```
 Claude Code ──the request, with its JWT──► Warden ──signed statement────► OpenBao
                                              │   ◄──the key, from the agent's path──┘
                                              └──the request, with the key──► DeepSeek
```

What this buys, against a key in the agent or in Warden:

- **No agent holds a key**, and Warden holds none: it reads one for each request, and caches it.
- **The path says who may use which key**, and OpenBao enforces it, not Warden: the policy gives an
  agent the path that carries its own name, or its team's.
- **DeepSeek still sees only a key.** It can't tell agents apart, so give each agent or team a key of
  its own in DeepSeek: then its usage is yours to read, and revoking one key stops one agent or team.

Two ways to name the path:

| | The path | The agent's JWT carries |
|---|---|---|
| **Per agent** | `secret/llm/deepseek/agents/<the agent's ID in Warden>` | the agent's name |
| **Per team** | `secret/llm/deepseek/teams/<its team>` | the agent's name and its team |

## Prerequisites

- **A DeepSeek account** and an API key, from
  [platform.deepseek.com](https://platform.deepseek.com/api_keys). The cost is a few cents of tokens.
- **[Docker](https://docs.docker.com/get-docker/)** with Compose, for OpenBao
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

### Get the files

Everything this tutorial runs is in the
[**warden-tuto**](https://github.com/stephnangue/warden-tuto) repository:

```bash
git clone https://github.com/stephnangue/warden-tuto.git
cd warden-tuto/llm/key-in-openbao
```

## Step 1: start Warden and OpenBao

In a **first terminal**:

```bash
warden server -dev
```

The [dev server](/concepts/dev-server/) keeps everything in memory, and lets anyone who can reach
it sign in as an administrator. It listens on your machine only.

In a **second terminal**, start OpenBao, in dev mode too:

```bash
docker compose up -d --wait
```

## Step 2: set up OpenBao and Warden

In the second terminal:

```bash
export WARDEN_ADDR=http://127.0.0.1:8400
warden login -role=warden-admin      # no browser: the dev server signs you in

./agent-jwt.sh key                   # the key that signs the agents' identity
terraform init
terraform apply
```

`terraform apply` lists 20 resources. Type `yes`. It also prints warnings that the three agents are
now claimed: that is expected.

In OpenBao, it creates:

| What | Why |
|---|---|
| a `jwt` auth method, with Warden's public keys | so OpenBao can check what Warden signs, with no secret to share |
| a role and a policy, `llm-per-agent` | whoever Warden signs for as an agent may read `llm/deepseek/agents/<that agent>`, and nothing else |
| a role and a policy, `llm-per-team` | whoever Warden signs for with a team may read `llm/deepseek/teams/<that team>`, and nothing else |

In Warden, it creates the three agents (`coding-agent` and `review-agent` of the team `platform`,
`data-agent` of the team `data`), a source for each OpenBao role, a spec for each, and a `rest`
mount in front of DeepSeek, with two roles: `llm-per-agent` and `llm-per-team`.

## Step 3: store a key

You are the operator: the key goes into OpenBao, and nowhere else. `put-key.sh` asks for it without
showing it, and writes it at the path Terraform prints:

```bash
./put-key.sh agent coding-agent
```

```
API key:
stored the key at secret/llm/deepseek/agents/wfe:root:cf270cf7-a52e-e763-a219-b230208c50c1
```

The path ends with the agent's ID in Warden, which Warden names to OpenBao in the statement it signs.
`review-agent` and `data-agent` get no key of their own: they use their team's, in step 7. With one
DeepSeek account you can reuse the same key for every path in this tutorial; in production, each path
gets a key of its own.

## Step 4: become the agent

Open a **third terminal**, in the same folder. It plays `coding-agent`:

```bash
export ANTHROPIC_BASE_URL=$(terraform output -raw base_url_per_agent)
export ANTHROPIC_AUTH_TOKEN=$(./agent-jwt.sh coding-agent)   # the agent's identity

# keep your own Anthropic access out of this terminal
unset ANTHROPIC_API_KEY CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX CLAUDE_CODE_USE_FOUNDRY
```

`ANTHROPIC_AUTH_TOKEN` holds the agent's JWT, not a DeepSeek key: Warden is the only one who reads
it. `ANTHROPIC_BASE_URL` points at Warden, in the role `llm-per-agent`:

```
http://127.0.0.1:8400/v1/deepseek/role/llm-per-agent/gateway
```

Claude Code speaks the Anthropic API, and
[DeepSeek serves it](https://api-docs.deepseek.com/guides/anthropic_api) at
`https://api.deepseek.com/anthropic`: that is the address Warden's mount forwards to.

`agent-jwt.sh` stands in for the platform that would give the agent its identity, such as
Kubernetes or GitHub Actions.

## Step 5: run Claude Code

```bash
cd workspace
claude
```

Accept the prompt to trust the folder. Its [`.claude/settings.json`][settings] starts Claude Code
with `deepseek-flash`, and keeps it away from your Warden session and from the scripts of the
tutorial.

Claude Code may print two warnings, and both are expected:

- **The claude.ai connectors are disabled**, if you are signed in to claude.ai: the token in
  `ANTHROPIC_AUTH_TOKEN` takes precedence over your login.
- **It doesn't recognize the model `deepseek-flash`**, so it assumes a context window of 1M tokens,
  which is the window DeepSeek gives that model.

**1. Ask: "Write a haiku about a key nobody holds."**

DeepSeek answers. Your Claude Code holds no key. Warden got one from OpenBao for this call, and keeps
it for the next ones.

**2. Switch to Opus with `/model opus`, and ask again.**

```
Failed to authenticate. API Error: 403 {"errors":["permission denied"]}
```

Claude Code says `Failed to authenticate` for any 403: the reason comes after. An answer of the form
`{"errors":[...]}` comes from Warden. DeepSeek's own errors look like `{"type":"error","error":{...}}`.

DeepSeek serves `claude-opus` names with its pricier model. The role's policy allows `deepseek-flash`
and the Sonnet and Haiku names, which DeepSeek serves with it. Warden reads the model in the request
and refuses it before it reaches DeepSeek, and before it reads a key.

Switch back with `/model deepseek-flash`.

## Step 6: try as an agent nobody registered

Leave Claude Code with `/exit`. In the same terminal, take the identity of an agent nobody
registered:

```bash
export ANTHROPIC_AUTH_TOKEN=$(../agent-jwt.sh other-agent)
claude
```

Say hello:

```
Failed to authenticate. API Error: 403 {"errors":["role \"llm-per-agent\" is not assumable through auth/agents/: no group grants it to this caller"]}
```

The JWT is valid, but no group gives this agent the role.

## Step 7: share a key per team

Leave Claude Code. In the **second terminal**, store a key for each team:

```bash
./put-key.sh team platform
./put-key.sh team data
```

Back in the third terminal, take the identity of `review-agent`, and go through the other role,
`llm-per-team`:

```bash
export ANTHROPIC_BASE_URL=$(terraform output -raw base_url_per_team)
export ANTHROPIC_AUTH_TOKEN=$(../agent-jwt.sh review-agent)
claude
```

It works, though nobody stored a key for `review-agent` itself: it is in `platform`, and Warden's
statement says so. Its JWT carries a `team` claim, which [`warden.tf`][warden-tf] publishes as a
[fact](/identity/authentication/#facts) of the sign-in, and which the credential spec asks Warden to
put in the statement. OpenBao copies it to the agent, and its policy gives the agent
`secret/llm/deepseek/teams/platform`.

Now `data-agent`, of the other team:

```bash
export ANTHROPIC_AUTH_TOKEN=$(../agent-jwt.sh data-agent)
claude
```

It works too, with the key of `data`, which `platform`'s agents can't read: the same policy gives each
agent the path of its own team.

## Step 8: let OpenBao refuse

So far Warden asked for the right path each time. Make the path wrong. In the second terminal, tell
Warden to read `coding-agent`'s key for everyone of the role `llm-per-agent`: copy the path
`put-key.sh` printed in step 3.

```bash
warden cred spec update llm-per-agent \
  -config=secret_path=llm/deepseek/agents/wfe:root:<the ID in the path of coding-agent>
```

In the third terminal, as `review-agent` again, on `base_url_per_agent`:

```bash
export ANTHROPIC_BASE_URL=$(terraform output -raw base_url_per_agent)
export ANTHROPIC_AUTH_TOKEN=$(../agent-jwt.sh review-agent)
claude
```

```
Failed to authenticate. API Error: 403 {"errors":["failed to issue credential: failed to fetch credential: failed to read KV secret:
error encountered while reading secret at secret/data/llm/deepseek/agents/wfe:root:13accdcc-...: ... Code: 403. Errors: ... permission denied ..."]}
```

The key exists, and Warden asks for it. **OpenBao refuses**: its policy gives `review-agent` the path
that carries its own name, and a mistake in Warden's configuration can't widen that.

Put the spec back, in the second terminal: `terraform apply` shows the difference and fixes it.

## Step 9: read the record

Warden wrote down every call. In the second terminal:

```bash
jq -c 'select(.type == "response" and (.request.path | contains("/gateway/")))
  | {agent: .auth.alias_name, role: (.request.path | capture("role/(?<r>[^/]+)").r),
     model: .auth.policy_results.condition.inputs["request.data.model"],
     status: .response.status_code, refused: (.error // "" | .[0:50])}' audit.log
```

```json
{"agent":"coding-agent","role":"llm-per-agent","model":"deepseek-flash","status":200,"refused":""}
{"agent":"coding-agent","role":"llm-per-agent","model":"claude-opus-5-5","status":403,"refused":"permission denied"}
{"agent":"other-agent","role":"llm-per-agent","model":null,"status":403,"refused":"role \"llm-per-agent\" is not assumable through"}
{"agent":"review-agent","role":"llm-per-team","model":"deepseek-flash","status":200,"refused":""}
{"agent":"data-agent","role":"llm-per-team","model":"deepseek-flash","status":200,"refused":""}
{"agent":"review-agent","role":"llm-per-agent","model":"deepseek-flash","status":403,"refused":"failed to issue credential: failed to fetch creden"}
```

`model` is the one Warden read in the request: there is none for `other-agent`, which Warden refused
before it looked at the request.

And look at what Warden stores to reach OpenBao:

```bash
warden cred source read openbao-per-agent
```

```json
{
  "config": {
    "audience": "openbao",
    "auth_method": "oidc_federation",
    "jwt_mount": "jwt",
    "jwt_role": "llm-per-agent",
    "tls_skip_verify": "true",
    "vault_address": "http://127.0.0.1:8200"
  },
  "name": "openbao-per-agent",
  "type": "hvault"
}
```

No token, and no DeepSeek key: Warden gets into OpenBao by what it signs, and the key is read when a
request needs it.

---

## What just happened

**OpenBao trusts Warden's signature, and gives each agent one path.** [`openbao.tf`][openbao-tf]
points a `jwt` auth method at Warden's public keys, and gives each role a policy templated by the
caller. For one key per agent, Warden signs for the agent's [entity](/identity/entities/): the
subject is `wfe:root:<entity ID>`, OpenBao names the agent after it, and the policy reads that name:

```hcl
resource "vault_policy" "per_agent" {
  name   = "llm-per-agent"
  policy = <<-EOT
    path "secret/data/llm/deepseek/agents/{{identity.entity.aliases.${vault_jwt_auth_backend.warden.accessor}.name}}" {
      capabilities = ["read"]
    }
  EOT
}
```

For one key per team, Warden signs for the sign-in, and adds the team under `warden_metadata`. The
OpenBao role copies it onto the agent, and the policy reads it:

```hcl
resource "vault_jwt_auth_backend_role" "per_team" {
  role_name         = "llm-per-team"
  bound_claims      = { sub = "wid:root:*" }
  bound_claims_type = "glob"
  bound_audiences   = [var.openbao_audience]
  claim_mappings    = { "/warden_metadata/team" = "team" }
  token_policies    = [vault_policy.per_team.name]
  token_ttl         = 300
  # ...
}

# path "secret/data/llm/deepseek/teams/{{identity.entity.aliases.<accessor>.metadata.team}}"
```

[Assertion claims](/federation/assertion-claims/) lists what Warden signs for each subject.

**Warden reads the key, and serves it as it is.** [`warden.tf`][warden-tf] holds one source per
OpenBao role, each signing in with no credential, and a spec for each that names the path:

```hcl
resource "warden_credential_source" "openbao_per_team" {
  name = "openbao-per-team"
  type = "hvault"
  config = {
    vault_address   = var.openbao_address
    tls_skip_verify = "true" # a local OpenBao, over http
    auth_method     = "oidc_federation"
    jwt_mount       = vault_jwt_auth_backend.warden.path
    jwt_role        = vault_jwt_auth_backend_role.per_team.role_name
    audience        = var.openbao_audience
  }
}

resource "warden_credential_spec" "per_team" {
  name   = "llm-per-team"
  source = warden_credential_source.openbao_per_team.name
  config = {
    mint_method               = "static_apikey"
    subject_token_source      = "warden_identity"
    assertion_metadata_claims = "team"
    kv2_mount                 = "secret"
    secret_path               = "llm/deepseek/teams/{{agent.team}}"
  }
}
```

The per-agent spec is the same with `subject_token_source = "warden_entity"`, no metadata, and
`secret_path = "llm/deepseek/agents/wfe:root:{{agent.entity_id}}"`. `static_apikey` serves the key
as it is: nothing is minted, because DeepSeek mints nothing. The
[HashiCorp Vault driver](/credential-drivers/vault/) lists every setting of the source and the spec,
and [`assertion_metadata_claims`](/federation/assertion-claims/#agent-metadata--assertion_metadata_claims)
says which facts may go in the statement.

**The `rest` mount fronts DeepSeek**, because Warden has no provider of its own for it. It adds the
key as `Authorization: Bearer <key>`, which DeepSeek accepts, and gives model calls 120 seconds. The
roles' policy reads the model in each request:

```hcl
path "deepseek/role/+/gateway/v1/messages*" {
  capabilities = ["create"]
  condition    = <<-CEL
    has(request.data.model) &&
    (request.data.model.startsWith("deepseek-flash") ||
     request.data.model.startsWith("claude-sonnet-") ||
     request.data.model.startsWith("claude-haiku-"))
  CEL
}
```

A static group grants both roles to the three agents.

**Claude Code needed two settings**, the base URL and the token. Any client of the Anthropic API that
lets you change both works the same way.

The limits do different jobs. Warden sees each request, so its policy says *which models*, and its
groups say *which agents*. OpenBao sees which agent Warden vouches for, so its policy says *which key*.
DeepSeek sees a key, and its console says how much that key spent.

:::caution[Guardrails for a demo, not isolation]
Claude Code runs as you, on your machine. The settings in `workspace/` keep it away from your Warden
session, but a dev server trusts anyone who can reach it. In production, the agent runs on its own
machine or pod, with its own identity only.
:::

## Other platforms

Nothing above is about DeepSeek except the mount, the model names in the policy, and the `deepseek`
segment of the paths in OpenBao.

| The platform | The mount | The spec |
|---|---|---|
| **Mistral** | `type = "mistral"`: its [provider](/provider-backends/mistral/) knows the address and the header | the same, with a path such as `llm/mistral/teams/{{agent.team}}` |
| **Cohere** | `type = "cohere"`: its [provider](/provider-backends/cohere/) too | the same, with `llm/cohere/…` |
| **Groq, Together AI, Fireworks AI, xAI, Perplexity, OpenRouter, …** | `type = "rest"`, with their `base_url`: see the [recipes](/provider-backends/rest/#llm-apis) | the same |

To move to another platform, replace `warden_provider_mount.deepseek` and the model names in the
policy, and change `deepseek` in the `secret_path` of the specs and in the policies of
[`openbao.tf`][openbao-tf]; the agents, the roles and the group stay as they are. To front several
platforms at once, give each its own mount, with its own roles and specs (`llm-mistral-per-agent`, for
example) and its own paths in OpenBao: role names are shared by the whole Warden, so two platforms
can't both use `llm-per-agent`.

A platform that can federate Warden's identity, as Anthropic and AWS can, doesn't need this: no key
exists at all. See [Keyless Claude API access](/tutorials/access/keyless-claude-api/) and
[Keyless Bedrock access](/tutorials/access/keyless-bedrock/).

## The same calls without Claude Code

In the third terminal, after step 4:

```bash
ask() {
  curl -s "$ANTHROPIC_BASE_URL/v1/messages" \
    -H "Authorization: Bearer $ANTHROPIC_AUTH_TOKEN" -H 'content-type: application/json' \
    -d '{"model": "'"$1"'", "max_tokens": 100,
         "messages": [{"role": "user", "content": "Write a haiku about a key nobody holds."}]}' | jq
}

ask deepseek-flash         # works
ask claude-opus-5-5        # refused by Warden
```

For step 6, set `ANTHROPIC_AUTH_TOKEN` with `./agent-jwt.sh` instead of `../agent-jwt.sh`, and run
`ask deepseek-flash`.

## If something stops working

- **You restarted Warden.** Its memory is gone, signing keys and agents included. In the second
  terminal, run `warden login -role=warden-admin`, then `terraform apply`: it registers the agents
  again, with new IDs. The keys of the per-agent paths are under the old IDs: store them again with
  `put-key.sh`.
- **You restarted OpenBao.** Dev mode keeps nothing: run `terraform apply`, then `put-key.sh` again.
- **`401 {"errors":["authentication failed"]}`.** That is Warden. The agent's JWT lasts an hour.
  Leave Claude Code, run `export ANTHROPIC_AUTH_TOKEN=$(../agent-jwt.sh coding-agent)`, and start it
  again.
- **`401 {"errors":["auth method \"jwt\" at \"auth/agents/\" requires a JWT bearer token"]}`.** The
  token is empty: `agent-jwt.sh` wasn't found where you ran it. In `workspace/` it is
  `../agent-jwt.sh`; in the tutorial's folder, `./agent-jwt.sh`.
- **`401` with `Authentication Fails`.** That is DeepSeek. Warden and OpenBao did their part, and
  DeepSeek doesn't accept the key that was stored. Store it again with `put-key.sh`.
- **A `connection refused` from OpenBao to Warden, on Linux.** OpenBao fetches Warden's keys at
  `host.docker.internal`, which on Linux reaches your machine's network, not its loopback. Start
  Warden with `warden server -dev -dev-listen-address=0.0.0.0:8400`, and keep the machine off any
  network you don't trust while you try.

## In production

- **A key for each agent or team in DeepSeek**, not one key under many paths: DeepSeek is the one that
  can say what each spent, and stop one without the others.
- **Rotate them**: write a new version of the secret in OpenBao, and the next request reads it.
  Nothing in Warden or in the agents changes.
- **OpenBao:** a real one, with its own storage and unseal, and Warden's keys served at an `https` URL
  it can reach, with one of Warden's [publishers](/federation/publishers/).
- **Signing key:** keep it in a KMS, with a [signer](/configuration/signer/).
- **Agent identity:** use the JWT your platform already issues, instead of `agent-jwt.sh`, and let it
  carry the team claim.
- **Terraform itself:** run it [from a pipeline](/configuration/terraform/pipeline/), with no
  stored secret.

## Clean up

Do this **before** you stop Warden, in the second terminal:

```bash
terraform destroy
docker compose down -v
rm -f agent.key agent.pub.pem audit.log
```

Then stop Warden with Ctrl-C. If you stopped it first, start it again, run
`warden login -role=warden-admin`, then `terraform destroy`.

The keys stored in OpenBao went with `docker compose down -v`. Your DeepSeek key is still valid:
revoke it in DeepSeek's console if you don't need it.

[openbao-tf]: https://github.com/stephnangue/warden-tuto/blob/main/llm/key-in-openbao/openbao.tf
[warden-tf]: https://github.com/stephnangue/warden-tuto/blob/main/llm/key-in-openbao/warden.tf
[settings]: https://github.com/stephnangue/warden-tuto/blob/main/llm/key-in-openbao/workspace/.claude/settings.json
