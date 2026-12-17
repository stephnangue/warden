---
title: "Generic LLM"
description: "Put Warden in front of a model API it has no provider for, such as Gemini, Groq, DeepSeek, OpenRouter or your own vLLM server, with Terraform: the agent holds no key, and policy decides which models it may ask for."
---

Warden has providers of its own for Anthropic, OpenAI, Mistral and Cohere. Any other model API
that takes an API key or a bearer token goes through the generic [`rest`](/provider-backends/rest/)
provider: Gemini, Groq, DeepSeek, OpenRouter, a vLLM server you run, and many more. The agent
points its SDK at Warden instead of the platform, and signs in with its own identity. Warden
checks which model it asks for, adds the platform's key, and streams the answer back. The agent
never holds the key.

This page sets it up with the [Warden Terraform provider](/configuration/terraform/), which
works with Terraform and OpenTofu alike. It covers what is particular to model APIs: the settings
for each platform, the timeout, a policy on the model, and how clients connect. Every way of
supplying the key, and what each one is worth, is on the [REST](/provider-backends/rest/) page.

## Which page to use

| The model API | Where to start |
|---|---|
| Anthropic, OpenAI, Mistral, Cohere | Its own provider: [Anthropic](/provider-backends/anthropic/), [OpenAI](/provider-backends/openai/), [Mistral](/provider-backends/mistral/), [Cohere](/provider-backends/cohere/) |
| Amazon Bedrock, Vertex AI, Azure OpenAI without a key | The cloud's provider: [Keyless model access](/federation/keyless-model-access/) |
| Any other API that takes a key or a bearer token | This page |

Bedrock and Vertex AI belong on their cloud's provider, [`aws`](/provider-backends/aws/) or
[`gcp`](/provider-backends/gcp/), which can run with no key at all. Both clouds also issue API
keys for their model APIs now, but a key is what the cloud providers spare you. Gemini through
`generativelanguage.googleapis.com` is a different API from Vertex AI: it takes a plain key, and
belongs here.

Use the dedicated provider when there is one. It already knows the platform's address, header
and timeout. The Anthropic and OpenAI providers can also run with no key at all, because Warden
trades its own identity for a short-lived token, and they answer Warden's refusals in the error shape
that platform's SDK reads. A `rest` mount answers them in Warden's own shape.

## How a request flows

1. The agent calls `$WARDEN_ADDR/v1/<mount>/role/<role>/gateway/<api-path>` with its Warden JWT
   as the bearer token. In an OpenAI SDK, the JWT goes where the API key would.
2. Warden signs the agent in through the mount's `auto_auth_path`, and a
   [group](/identity/groups/) grants it the role.
3. The role's policy decides. It can read the request body, so it can allow some models and
   refuse the others.
4. Warden gets the platform key that the role's credential spec names: read from OpenBao or
   Vault, or stored in Warden.
5. Warden removes the agent's JWT, puts the key in the header the platform expects, and forwards
   the request to the mount's `base_url`. Everything after `/gateway` (path, query and body) is
   sent as it is.
6. The answer comes back as it is. A streamed answer is passed on piece by piece, as it arrives.

The key is cached, so step 4 does not run on every call.

## Platforms

Each row is one mount, and its settings go in the mount's `config`. `token_header` and
`token_prefix` default to `Authorization` and `Bearer `, so most platforms need only a
`base_url`.

| Platform | `base_url` | Header settings | The model is named in |
|---|---|---|---|
| Google Gemini, native API | `https://generativelanguage.googleapis.com` | `token_header = "x-goog-api-key"`, `token_prefix = ""` | the path |
| Google Gemini, OpenAI-compatible API | `https://generativelanguage.googleapis.com/v1beta/openai` | default | the body |
| Groq | `https://api.groq.com/openai/v1` | default | the body |
| Together AI | `https://api.together.ai/v1` | default | the body |
| Fireworks AI | `https://api.fireworks.ai/inference/v1` | default | the body |
| Cerebras | `https://api.cerebras.ai/v1` | default | the body |
| xAI | `https://api.x.ai/v1` | default | the body |
| DeepSeek, OpenAI-compatible API | `https://api.deepseek.com` | default | the body |
| DeepSeek, Anthropic-compatible API | `https://api.deepseek.com/anthropic` | default | the body |
| OpenRouter | `https://openrouter.ai/api/v1` | default; `headers` may add `HTTP-Referer` and `X-OpenRouter-Title` for OpenRouter's app rankings | the body |
| Hugging Face Inference Providers | `https://router.huggingface.co/v1` | default | the body |
| Azure OpenAI, with a stored key | `https://<resource>.openai.azure.com` | `token_header = "api-key"`, `token_prefix = ""` | the path in the `/openai/deployments/<deployment>/` form, the body otherwise |
| vLLM, or another OpenAI-compatible server you run | `https://<host>:8000/v1` | default; start vLLM with `--api-key`, and with `--ssl-certfile` and `--ssl-keyfile` for `https://` | the body |

The addresses were checked against each platform's documentation in December 2026. Platforms
move them, so check before you mount one.

A client's base URL is the Warden gateway URL, plus any part of the platform's base URL that
`base_url` leaves out. With the addresses above it is the gateway URL itself: an OpenAI SDK adds
`/chat/completions` to it, and Warden adds that to `base_url`.

## Before you start

- Terraform or OpenTofu 1.11 or later, and a `warden login` session, as in
  [Manage Warden with Terraform](/configuration/terraform/).
- An identity provider that issues your agents' JWTs.
- An API key for the platform.

The configuration below fronts Groq. For another platform, change the mount's path,
`base_url`, the header settings from the table, and the model names in the policy. It starts
with the provider:

```hcl
terraform {
  required_providers {
    warden = {
      source  = "wardengateway/warden"
      version = "~> 0.1"
    }
  }
}

variable "warden_address" {
  description = "Warden's address, such as https://warden.example.com"
  type        = string
}

provider "warden" {
  address = var.warden_address
}
```

Each step below adds to the same configuration. Run `terraform apply`, or `tofu apply`, once at
the end.

## Step 1: Admit the agents

An auth mount that checks your agents' JWTs. The provider mount names it as its
`auto_auth_path`, and the group in Step 5 trusts it:

```hcl
resource "warden_auth_jwt" "agents" {
  path            = "agents"
  jwks_url        = "https://idp.example.com/.well-known/jwks.json"
  bound_issuer    = "https://idp.example.com"
  bound_audiences = ["warden"]
}
```

Agents that sign in another way, such as with a Kubernetes service account or a SPIFFE ID, use
the matching mount: see [Auth methods](/auth-methods/).

## Step 2: Mount the provider

Give the mount a description that names the platform and its API, so operators can tell mounts
apart:

```hcl
resource "warden_provider_mount" "groq" {
  path        = "groq"
  type        = "rest"
  description = "Groq: OpenAI-compatible chat completions (api.groq.com)"

  # Each value is a string.
  config = {
    auto_auth_path = warden_auth_jwt.agents.mount_path
    base_url       = "https://api.groq.com/openai/v1"
    timeout        = "300s" # model calls outlast the 30s default
  }
}
```

A platform with other header settings sets them here too. Gemini's native API, for example:

```hcl
  config = {
    auto_auth_path = warden_auth_jwt.agents.mount_path
    base_url       = "https://generativelanguage.googleapis.com"
    token_header   = "x-goog-api-key"
    token_prefix   = "" # the key alone, with no "Bearer "
    timeout        = "300s"
  }
```

Static headers are a map, written with `jsonencode`, as for OpenRouter:

```hcl
    headers = jsonencode({
      "HTTP-Referer"       = "https://app.example.com"
      "X-OpenRouter-Title" = "Example app"
    })
```

A new `rest` mount reads JSON request bodies before policy runs (`parse_request_body` is on),
which is what lets the policy in Step 4 see the model. [Provider configuration](/provider-backends/configuration/)
lists the settings every mount shares.

## Step 3: Supply the key

**In production, keep the key in OpenBao or Vault**, where it is managed, and let Warden read it.
Warden signs in to the store with an identity assertion its own OIDC issuer signs, so no
credential for the store is kept in Warden either:

```hcl
# Warden's OIDC issuer: one per server, managed from the root. Leave this
# resource out if another configuration manages it.
resource "warden_oidc_issuer" "this" {
  issuer_url = var.warden_address
}

resource "warden_credential_source" "openbao" {
  name = "openbao-llm"
  type = "hvault"

  config = {
    vault_address = "https://openbao.example.com"
    auth_method   = "oidc_federation"
    jwt_mount     = "jwt"
    jwt_role      = "warden-llm"
    audience      = "https://openbao.example.com"
  }

  depends_on = [warden_oidc_issuer.this]
}

# The key, in the KV v2 secret secret/llm/groq, under the field api_key.
resource "warden_credential_spec" "groq" {
  name    = "groq-key"
  source  = warden_credential_source.openbao.name
  max_ttl = "1h" # read it again every hour, so a new key is picked up

  config = {
    mint_method          = "static_apikey"
    subject_token_source = "warden_identity"
    kv2_mount            = "secret"
    secret_path          = "llm/groq"
  }
}
```

Warden checks an `hvault` source against OpenBao when it is written, so OpenBao must already
trust Warden's issuer: its JWT auth, the role `warden-llm`, and a policy that lets that role read
the secret. The issuer has to exist before OpenBao can trust it, so one apply can't do all of it
from this configuration alone. Manage OpenBao's side in the same configuration with the `vault`
provider, with `depends_on` putting it between the issuer and the source, as
[LLM keys in OpenBao](/tutorials/access/llm-key-in-openbao/) does. Or apply
`warden_oidc_issuer` first, set OpenBao up, then apply the rest.

To give each team its own key, put the team in the path, `llm/groq/teams/{{agent.team}}`, and
add `assertion_metadata_claims = "team"` to the spec's `config`. The team comes from the agent's
JWT: add `facts = { team = "team" }` to the auth mount of Step 1 to publish its `team` claim.
The tutorial runs this too, along with a key for each agent.

**To try it out**, store the key in Warden instead. Every caller then shares one key that never
expires. The key is write-only, so it is never in the plan or the state:

```hcl
variable "groq_api_key" {
  description = "Groq's API key"
  type        = string
  sensitive   = true
  ephemeral   = true
}

resource "warden_credential_spec" "groq" {
  name              = "groq-key"
  source            = "local" # every namespace's built-in source
  type              = "api_key"
  config_wo         = { api_key = var.groq_api_key }
  config_wo_version = 1 # change it to send a new key
}
```

Use one `warden_credential_spec.groq` or the other, not both. With the stored key, the apply
warns that the spec stores a secret in Warden. A server whose `keyless_enforcement_level` is
`enforce` refuses it instead: see [Keyless enforcement](/federation/keyless-credentials/#keyless-enforcement).

## Step 4: Allow only some models

Each rule names a path the client calls, after `/gateway`, and checks the model in the body as
`request.data.model`:

```hcl
resource "warden_policy" "groq" {
  name   = "groq-access"
  policy = <<-EOT
    path "groq/role/+/gateway/chat/completions" {
      capabilities = ["create"]
      condition    = <<-CEL
        has(request.data.model) &&
        request.data.model in ["openai/gpt-oss-20b", "openai/gpt-oss-120b"]
      CEL
    }

    path "groq/role/+/gateway/models" {
      capabilities = ["read"]
    }
  EOT
}
```

`has(request.data.model)` makes the rule fail closed. A body Warden could not read adds none of
its fields to `request.data`, so a rule that let a missing model through would let that body
through too.
A JSON body that is not valid is refused with `400` before policy runs.

Where the model is named in the path, as in Gemini's native API, the rule names it there instead:

```hcl
    path "gemini/role/+/gateway/v1beta/models/<model-id>:*" {
      capabilities = ["create"]
    }
```

The `*` covers `:generateContent` and `:streamGenerateContent`, and also the model's other
calls, such as `:countTokens` and `:embedContent`: name each call in a rule of its own to allow
fewer.
[CEL conditions](/identity/cel-conditions/) adds time of day, the caller's network, and the
agent's own facts to a rule.

## Step 5: Grant agents the role

The role binds the key and the policy to the mount, and a group grants it. Agents see the role's
description when they list their roles, and the `rest` skill tells them to learn the platform
from it, so name the platform and its API there:

```hcl
resource "warden_role" "groq_user" {
  name           = "groq-user"
  description    = "Chat completions on Groq through its OpenAI-compatible API; gpt-oss models only"
  policies       = [warden_policy.groq.name]
  cred_spec_name = warden_credential_spec.groq.name
  provider_path  = warden_provider_mount.groq.mount_path
}

resource "warden_group" "groq_agents" {
  name  = "groq-agents"
  type  = "virtual"
  roles = [warden_role.groq_user.name]
  rules = [
    { mount = [warden_auth_jwt.agents.mount_path] },
  ]
}

output "groq_url" {
  description = "The base URL an agent's client uses"
  value       = "${var.warden_address}${warden_provider_mount.groq.mount_url}role/${warden_role.groq_user.name}/gateway"
}
```

:::caution[In production, register the agent]
The group above grants the role to every agent the mount admits: fine for trying the provider, not for production. In production, register each agent: create an [entity](/identity/entities/) for it, have its team [sponsor](/identity/sponsors/) it, and grant the role through a [static group](/identity/groups/) that lists the entity. Mark the role `governed_only` so no virtual group can grant it. Claim the agent's native identity last ([Rolling out](/identity/entities/#rolling-out)); [Governing an agent](/tutorials/identity/govern-an-agent/) walks through it.
:::

Now apply the configuration:

```bash
terraform apply
```

With the stored key, Terraform asks for `groq_api_key`. Set `TF_VAR_groq_api_key` to give it
without a prompt.

## Step 6: Call the model

Get a JWT for the agent from your identity provider, export it as `$JWT_TOKEN`, and take the
base URL from Terraform:

```bash
export GROQ="$(terraform output -raw groq_url)"

curl -s "${GROQ}/chat/completions" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"model": "openai/gpt-oss-20b", "messages": [{"role": "user", "content": "Say hello."}]}'
```

Add `"stream": true` to the body, and `-N` to curl, to see the answer arrive in pieces.

With the OpenAI SDK, the gateway URL is the base URL and the JWT is the API key:

```python
import os
from openai import OpenAI

client = OpenAI(
    base_url=os.environ["GROQ"],
    api_key=os.environ["JWT_TOKEN"],  # the agent's Warden JWT, not a Groq key
)

reply = client.chat.completions.create(
    model="openai/gpt-oss-20b",
    messages=[{"role": "user", "content": "Say hello."}],
)
print(reply.choices[0].message.content)
```

A model the policy does not allow is refused with `403`, and the platform never sees the request.

### Clients of the Anthropic API

For an Anthropic-compatible API, such as DeepSeek's, send the JWT as a bearer token. In
Claude Code, set `ANTHROPIC_BASE_URL` to the gateway URL and `ANTHROPIC_AUTH_TOKEN` to the JWT,
not `ANTHROPIC_API_KEY`: that one goes in the `x-api-key` header, where a `rest` mount does not
look for the agent's token, so the call is refused as unauthenticated. In the Anthropic SDK,
pass the JWT as `auth_token`, which is always sent as a bearer token; older releases send
`api_key` in `x-api-key` too.

### Gemini's native API

The native API names the model in the path, and streams with `?alt=sse`:

```bash
curl -s "${GEMINI}/v1beta/models/<model-id>:generateContent" \
  -H "Authorization: Bearer ${JWT_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"contents": [{"parts": [{"text": "Say hello."}]}]}'
```

Here `$GEMINI` is the Gemini mount's gateway URL, built as `groq_url` is. Google's own SDKs send
their key in `x-goog-api-key`, where Warden does not look for the agent's token. With an SDK,
use Gemini's OpenAI-compatible API and an OpenAI SDK instead.

## Quirks

- **`timeout` bounds the whole call.** It bounds the wait for the response headers, and a call
  that is not streamed sends its headers only when generation ends. It also bounds a streamed
  call from start to end. The `rest` default is 30 seconds, and the dedicated model providers'
  is 120; set `300s` or more on a model mount. A call still waiting for its answer when the
  time runs out is answered `504`; a stream already under way is cut off.
- **`max_body_size` for large prompts.** The default is 10 MB and the limit is 100 MB. A request
  with images, documents or a long context can need more, and a JSON or form body over the limit
  is refused with `413`. Set it in bytes, as a string: `max_body_size = "52428800"`.
- **Uploads carry no fields for policy.** Multipart bodies, such as an audio file to transcribe,
  are forwarded unread, so `request.data.model` is missing and a rule that requires it refuses
  them. Give such paths a rule of their own, or leave them out of the policy.
- **High availability.** A call that reaches a standby node is forwarded to the active node,
  bounded by `forwarding_timeout` (default `1m`). Set it to at least the model mount's
  `timeout`; see [High-availability tuning](/configuration/#high-availability-tuning).
- **A server that takes no key still needs a credential.** A `rest` mount adds a key to every
  request, and a call under a role with no credential spec is refused with `400`. For a server
  with no key check, give the role a stored-key spec with any value.
- **`http://` only with `tls_skip_verify`.** `base_url` must use `https://`, unless the mount's
  `config` sets `tls_skip_verify = "true"`. vLLM serves plain `http://` unless it is given a
  certificate. For a server inside your network with its own certificate authority, keep
  `https://` and give the CA in `ca_data`. When Warden runs in Docker, `localhost` is Warden's
  own container, not the machine that runs it.
- **A key removed from `config` keeps its value.** A mount's config can't unset a key, so taking
  `token_prefix = ""` out of the configuration leaves the mount sending the key alone. To go back
  to a default, declare it: `token_prefix = "Bearer "`.
- **Warden's refusals are in Warden's shape.** A refusal from Warden carries Warden's JSON
  `errors` list, or plain text when the platform could not be reached or did not answer in
  time, never the platform's error shape. An SDK may fail to parse it, but the status code is
  right.

## See also

- [Manage Warden with Terraform](/configuration/terraform/): installing the provider, signing
  in, and importing what already exists. The
  [provider's documentation](https://registry.terraform.io/providers/wardengateway/warden/latest/docs)
  lists every resource.
- [REST](/provider-backends/rest/): every credential mode, request bodies and policy, and the
  header recipes for APIs that are not model APIs.
- [Keyless model access](/federation/keyless-model-access/): Bedrock, Vertex AI and Azure
  OpenAI with no key stored anywhere.
- [LLM keys in OpenBao](/tutorials/access/llm-key-in-openbao/): Claude Code on DeepSeek, with a
  key per agent or per team read from OpenBao, all in Terraform.
- [Policies](/identity/policies/) and [CEL conditions](/identity/cel-conditions/).
