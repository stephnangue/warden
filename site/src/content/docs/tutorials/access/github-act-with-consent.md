---
title: "Act for a Person in GitHub, with Their Consent"
description: "Let Claude work in GitHub for the person who uses it, with the access they granted once to a GitHub App: their grant stays in OpenBao, and neither Claude nor Warden holds a GitHub token."
sidebar:
  label: "Act for a person in GitHub"
---

**Goal:** let Claude work in GitHub for the person who uses it, with the access that person granted.
GitHub has no way for an administrator to act as someone else: a person has to consent. They do it
once, by authorizing a GitHub App, and can take it back whenever they want. Their grant lives in
[OpenBao](https://openbao.org/), and Warden reads a short-lived token from it for each person it
acts for. Claude never holds a GitHub token, and neither does Warden.

This is [delegation](/concepts/delegation/), not impersonation: the person allows it, and GitHub
knows the GitHub App acts for them. The same setup works for any service with an OAuth sign-in and
no impersonation, such as Slack or Atlassian: [Other services](#other-services) says what changes.

Terraform sets up both sides, OpenBao and Warden. OpenBao runs in Docker.

| You ask Claude to | Signed in | What happens | Who decides |
|---|---|---|---|
| say who you are on GitHub | alice, who consented | it answers with alice's GitHub account | |
| star a repository | alice | refused: the role only reads | Warden's policy |
| say who you are on GitHub | bob, who let another agent act for him | refused | Warden's policy |
| say who you are on GitHub | carol, who never consented | refused: there is no grant of hers | OpenBao |
| say who you are on GitHub, after alice revokes the app | alice | refused | GitHub |

---

## The problem

An agent that works in GitHub for a person usually holds that person's token. A personal access
token lasts for months, reaches everything the person can, and works for anyone who copies it from
the agent. GitHub can't make one for them, either: unlike GitLab or Google Workspace, it has no
administrator token that acts as someone else.

## The solution

The person consents once: they authorize a GitHub App, and OpenBao's
[OAuth app engine](https://github.com/openbao/openbao-plugin-secrets-oauthapp) keeps the grant, under
their name. From then on, each request of the agent carries two identities: the agent's own JWT,
and the person's ID token, from their identity provider. Warden checks both. Its policy decides
whether this agent may act for this person: their identity provider says which agent they chose,
in the claim `may_act`.

If so, Warden signs a statement naming the person, with the agent beside them, and gives it to
OpenBao. OpenBao checks the signature and gives back a token of that person, from their grant, and
of nobody else:

```
 Claude ──1. which roles do I have?──────────────► Warden
 Claude ──2. the GitHub request: its JWT,
             and the person's ID token───────────► Warden ──3. signed: this person──► OpenBao
                                                      │   ◄──a token of theirs──────────┘
                                                      └──4. the request, with it─────► GitHub
```

The token lasts eight hours, and the engine refreshes it from the grant. GitHub's
[user access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/refreshing-user-access-tokens)
reach what both the person and the GitHub App may reach, and no more.

## Prerequisites

- **A GitHub account.** It plays alice, the person who consents.
- **[Docker](https://docs.docker.com/get-docker/)** with Compose, for OpenBao
- **[Terraform](https://developer.hashicorp.com/terraform/install)** or
  **[OpenTofu](https://opentofu.org/docs/intro/install/)**, 1.11 or later. With OpenTofu, type
  `tofu` wherever you see `terraform`.
- **[Claude Code](https://docs.claude.com/en/docs/claude-code)**
- `python3`, `openssl`, `curl` and `jq`
- **Warden v0.23.0 or later**, the [binary](/install/binary/):
  ```bash
  curl -sL https://wardengateway.com/install.sh | bash
  warden --version
  ```

### Create the GitHub App

On GitHub, open **Settings → Developer settings → GitHub Apps → New GitHub App**:

| Field | Value |
|---|---|
| GitHub App name | any free name, such as `warden-tuto-<your login>` |
| Homepage URL | `https://github.com/stephnangue/warden-tuto` |
| Callback URL | `http://127.0.0.1:8765/callback` |
| Expire user authorization tokens | checked |
| Webhook → Active | unchecked |
| Permissions | none |
| Where can this GitHub App be installed? | Only on this account |

Click **Create GitHub App**. On its page, note the **Client ID**, then click **Generate a new client
secret** and keep the secret for step 3. You don't install the app: a person authorizes it, and
that is enough to read their profile.

### Get the files

Everything this tutorial runs is in the
[**warden-tuto**](https://github.com/stephnangue/warden-tuto) repository:

```bash
git clone https://github.com/stephnangue/warden-tuto.git
cd warden-tuto/github/act-with-consent
```

## Step 1: start OpenBao

In a **first terminal**:

```bash
docker compose up -d --wait
```

[`docker-compose.yml`][compose] downloads the OAuth app engine into `plugins/` and checks it, then
starts OpenBao in dev mode at `http://127.0.0.1:8200`, with the root token `root`.

## Step 2: start Warden

In a **second terminal**, in the same folder:

```bash
warden server -dev
```

The [dev server](/concepts/dev-server/) keeps everything in memory, and lets anyone who can reach
it sign in as an administrator. It listens on your machine only.

## Step 3: set up OpenBao and Warden

Back in the **first terminal**:

```bash
export WARDEN_ADDR=http://127.0.0.1:8400
warden login -role=warden-admin      # no browser: the dev server signs you in

./agent-jwt.sh key                   # the key that signs the agent's identity
./sign-in.sh key                     # the key that signs the people's ID tokens
terraform init
terraform apply
```

`terraform apply` lists 17 resources. Type `yes`. It prints a warning that `dev-agent` is now
claimed: that is expected.

| File | What it sets up |
|---|---|
| [`openbao.tf`][openbao-tf] | the OAuth app engine, at `github/`; OpenBao's trust in Warden's signature; and a policy that lets a login read the grant named after the person Warden signed for, and no other |
| [`warden.tf`][warden-tf] | the agent `dev-agent`; the people, who sign in with their identity provider; the role `github-for-person` and its policy |

Then tell OpenBao which GitHub App the grants are for. You are the operator: the client secret goes
into OpenBao, and nowhere else. [`put-github-app.sh`][put-app] asks for it without showing it:

```bash
./put-github-app.sh
```

```
Client ID: Iv23li...
Client secret:
OpenBao now takes grants for the GitHub App Iv23li...
```

Keep this terminal: it plays the people who use Claude.

## Step 4: alice consents

alice lets the GitHub App act for her, once. [`enroll.py`][enroll] stands in for the page of your
app where she would connect her GitHub account:

```bash
./enroll.py alice
```

A browser opens on GitHub, which asks you to authorize the app. You play alice: click
**Authorize**.

```
alice's grant is in OpenBao, at github/creds/alice.
```

OpenBao traded the code GitHub sent back for alice's tokens, and keeps the refresh token under her
name. Warden took no part, and never sees it.

## Step 5: become the agent, for alice

alice signs in. [`sign-in.sh`][sign-in] stands in for her identity provider, and for the app she
uses Claude from:

```bash
./sign-in.sh alice
```

Open a **third terminal**, in the same folder. It plays the agent, which gets its identity and
Warden's address:

```bash
export WARDEN_ADDR=http://127.0.0.1:8400
export JWT=$(./agent-jwt.sh dev-agent)      # the agent's identity, valid 1 hour
cd workspace
claude
```

`agent-jwt.sh` stands in for the platform that would give the agent its identity, such as
Kubernetes or GitHub Actions.

Accept the prompt to trust the folder. It holds three files:

- `.mcp.json` connects Claude to **Warden's own MCP server**, as `dev-agent`. Check it with `/mcp`:
  `warden` should be connected.
- `CLAUDE.md` tells Claude to ask Warden first, how to send the person's ID token, and to make the
  call you ask for even if it expects a refusal.
- `.claude/settings.json` lets Claude ask Warden without your approval, and keeps it away from the
  keys in this folder, from Docker, and from the `warden` command.

Claude asks you before each `curl` command. Read it, then allow it: it shows how the agent presents
itself, and the person, to Warden. Claude's words will differ from the ones below.

**1. "Who am I on GitHub?"**

Claude asks Warden what it may do. `list_roles` answers with one role:

```json
{"name": "github-for-person",
 "description": "Reads GitHub as the person signed in, with the access they granted: GitHub shows them, through the GitHub App. Send their ID token with each call. Reads only.",
 "provider": "github", "skill": "skill://github/SKILL.md", "url": "/v1/github/role/github-for-person/gateway/"}
```

It reads the skill, then calls GitHub through the role, with alice's ID token, which
[`user-token.sh`][user-token] prints:

```bash
curl -s -H "Authorization: Bearer $(../user-token.sh)" -H "X-Warden-Agent-Token: $JWT" \
  "$WARDEN_ADDR/v1/github/role/github-for-person/gateway/user" | jq '{login, name}'
```

```json
{"login": "<your GitHub login>", "name": "<your name>"}
```

GitHub answered as alice, with the account that consented in step 4. Warden got a token of hers
from OpenBao for this call, and keeps it for the next ones.

**2. "Star the repository stephnangue/warden."**

```json
{"errors":["permission denied"]}
```

Warden refused, and GitHub never saw the request. alice could star it herself, but the role's
policy lets the agent read only:

```hcl
path "github/role/+/gateway/*" {
  capabilities = ["read"]
  condition    = "user.present && has(user.metadata.authorized_agent) && user.metadata.authorized_agent == agent.principal"
}
```

The person's consent doesn't widen what the agent may do: the agent gets what both its role and the
person allow.

## Step 6: bob signs in

bob's identity provider says he lets `release-agent` act for him, not `dev-agent`. In the **first
terminal**:

```bash
./sign-in.sh bob
```

In Claude: **"Who am I on GitHub?"**

```json
{"errors":["permission denied"]}
```

bob's ID token is valid, and `dev-agent` may use the role. But the policy's condition compares the
agent with the one bob chose, `may_act` in his ID token, which the `people` mount publishes as the
[fact](/identity/authentication/#facts) `authorized_agent`. They differ: Warden refused, and asked
OpenBao for nothing.

## Step 7: carol signs in

carol lets `dev-agent` act for her, but she never consented on GitHub. In the **first terminal**:

```bash
./sign-in.sh carol
```

In Claude: **"Who am I on GitHub?"**

```json
{"errors":["failed to issue credential: secret_spec \"github-grant\": failed to fetch credential: no credentials returned for 'carol' on mount 'github'"]}
```

Warden let the request through, and asked OpenBao for a token of carol's. **OpenBao has none**: she
never authorized the GitHub App. Nobody can consent for her, and OpenBao gives a login the grant of
the person Warden signed for, and no other, so alice's grant can't stand in.

## Step 8: alice takes it back

Sign alice in again, in the **first terminal**:

```bash
./sign-in.sh alice
```

On GitHub, open **Settings → Applications → Authorized GitHub Apps**, find your app, and click
**Revoke**. Then, in Claude: **"Who am I on GitHub?"**

```json
{"message": "Bad credentials", "documentation_url": "https://docs.github.com/rest", "status": "401"}
```

This time **GitHub refuses**. alice needed to ask nobody, and to change nothing in Warden or in
OpenBao. Neither of them knows yet: OpenBao keeps serving the token it holds until it expires, eight
hours after she consented, and GitHub refuses it each time. The refresh token is dead too, so once
the token expires, OpenBao has nothing left to give. To let the agent act for her again, she runs
`./enroll.py alice` once more, which replaces her grant.

## Step 9: read the record

GitHub saw only alice, through the GitHub App. Warden wrote down who did what, for whom. In the
**first terminal**:

```bash
jq -c 'select(.type == "response" and (.request.path | test("/gateway/")))
  | {status: .response.status_code, agent: .auth.principal_id, person: .auth.user.subject,
     path: (.request.path | sub(".*/gateway"; "")), refused: (.error // "" | .[0:40])}' audit.log
```

```json
{"status":200,"agent":"dev-agent","person":"alice","path":"/user","refused":""}
{"status":403,"agent":"dev-agent","person":"alice","path":"/user/starred/stephnangue/warden","refused":"permission denied"}
{"status":403,"agent":"dev-agent","person":"bob","path":"/user","refused":"permission denied"}
{"status":500,"agent":"dev-agent","person":"carol","path":"/user","refused":"failed to issue credential: secret_spec "}
{"status":401,"agent":"dev-agent","person":"alice","path":"/user","refused":""}
```

`person` is the person's ID, from their ID token: the name their grant is kept under.

---

## What just happened

**The person's consent is the grant, and OpenBao keeps it.** The GitHub App asks the person, once;
OpenBao's OAuth app engine keeps the refresh token it gets back, under their name, and gives an
access token of theirs to whoever may read that name. [`openbao.tf`][openbao-tf] lets a login read
the grant named after the person Warden signed for:

```hcl
resource "vault_policy" "person" {
  name   = "github-person"
  policy = <<-EOT
    path "${vault_mount.github.path}/creds/{{identity.entity.aliases.${vault_jwt_auth_backend.warden.accessor}.name}}" {
      capabilities = ["read"]
    }
  EOT
}
```

**Warden signs for the person, with the agent beside them.** The spec that reads the grant names the
person with `assertion_user_claims`, so the statement Warden signs has the person as its subject, and
the agent in `act`: see [an agent acting for a user](/federation/assertion-claims/#an-agent-acting-for-a-user).
Its `credential_name` is the person's ID: the name of their grant.

```hcl
resource "warden_credential_spec" "grant" {
  name   = "github-grant"
  source = warden_credential_source.openbao.name
  config = {
    mint_method           = "oauth2"
    subject_token_source  = "warden_identity"
    assertion_user_claims = "sub"
    oauth2_mount          = vault_mount.github.path
    credential_name       = "{{user.sub}}"
  }
}
```

The role's own spec [chains](/federation/credential-chaining/) its token from that one
(`secret_spec`), and the `github` mount sends it to GitHub. Warden holds no OpenBao credential, and
no GitHub one. [HashiCorp Vault driver](/credential-drivers/vault/#specs-and-mint-methods) lists every
setting of the `oauth2` spec.

**The person says which agent may act for them.** Their identity provider puts the agent they chose
in the claim `may_act`, which the `people` mount publishes as the fact `authorized_agent`, and the
policy compares it with the agent that calls. Without that condition, any agent the role is granted
to could act for anyone signed in.

**Each one decides what only it can see.**

| Who | Sees | Decides |
|---|---|---|
| Warden | the agent, the person, and the request | which agents act for whom, and what they may do |
| OpenBao | the person Warden vouches for | whose grant to give |
| GitHub | the person, through the GitHub App | what the person, and the app, may reach |
| The person | GitHub's list of the apps they authorized | whether the agent may act for them at all |

:::caution[Guardrails for a demo, not isolation]
Claude runs as you, on your machine, and `user-token.sh` gives it the ID token of whoever signed in.
The settings in `workspace/` keep it away from the keys in this folder, from Docker and from the
`warden` command, but a dev server trusts anyone who can reach it, and OpenBao's root token is
`root`. In production, the agent runs on its own machine or pod, and the person's app sends their
ID token with each request.
:::

## Other services

Nothing above is about GitHub except the mount, the engine's server, and the app the person
authorizes. The engine knows other services by name, such as `slack`, `gitlab`, `google` and
`microsoft_azure_ad`, and takes any other OAuth service by its endpoints: see its
[documentation](https://github.com/openbao/openbao-plugin-secrets-oauthapp). On the Warden side, a
service with a [provider](/provider-backends/github/) of its own takes the token from the spec that
reads the grant, and the [`rest`](/provider-backends/rest/) provider fronts the others.

## The same calls without Claude

In the third terminal, after step 5:

```bash
export WARDEN_ADDR=http://127.0.0.1:8400
export JWT=$(./agent-jwt.sh dev-agent)
GATEWAY=$WARDEN_ADDR/v1/github/role/github-for-person/gateway

ask() {
  curl -s "$@" -H "Authorization: Bearer $(./user-token.sh)" -H "X-Warden-Agent-Token: $JWT"
}

ask "$GATEWAY/user" | jq '{login}'                       # alice: works
ask -X PUT "$GATEWAY/user/starred/stephnangue/warden"    # refused by Warden's policy

# Sign in someone else in the first terminal (./sign-in.sh bob, ./sign-in.sh carol), and ask again.
```

## If something stops working

- **`Nobody is signed in`.** Run `./sign-in.sh alice` in the first terminal.
- **The agent is refused with a message about its token.** Its JWT lasts an hour. Leave Claude, run
  `export JWT=$(../agent-jwt.sh dev-agent)`, and restart Claude.
- **`enroll.py` waits, and the browser says the redirect URI is not associated with the app.** The
  GitHub App's callback URL must be exactly `http://127.0.0.1:8765/callback`.
- **`no credentials returned for 'alice'`.** alice hasn't consented, or OpenBao restarted: run
  `./enroll.py alice`.
- **You restarted Warden.** Its memory is gone. Run `warden login -role=warden-admin`, then
  `terraform apply`. The grants in OpenBao stay.
- **You restarted OpenBao.** Dev mode keeps nothing: run `terraform apply`, `./put-github-app.sh`,
  then `./enroll.py alice`.
- **A `connection refused` from OpenBao to Warden, on Linux.** OpenBao fetches Warden's keys at
  `host.docker.internal`, which on Linux reaches your machine's network, not its loopback. Start
  Warden with `warden server -dev -dev-listen-address=0.0.0.0:8400`, and keep the machine off any
  network you don't trust while you try.

## In production

- **People consent** in your app, which does what `enroll.py` does: the authorization code flow, with
  the engine.
- **When a person disconnects GitHub** in your app, it also deletes their grant
  (`bao delete github/creds/<their ID>`), so the agent stops at once, with no dead token left to try.
- **Their identity provider**, such as Okta, Entra ID or Keycloak, signs them in and says which agent
  they chose, in `may_act`. Their app sends their ID token with each request of the agent.
- **OpenBao:** a real one, with its own storage and unseal, and Warden's keys served at an `https` URL
  it can reach, with one of Warden's [publishers](/federation/publishers/).
- **Warden's signing key** goes in a KMS, with a [signer](/configuration/signer/).
- **The agent's identity** comes from your platform, instead of `agent-jwt.sh`.
- **Terraform itself** runs [from a pipeline](/configuration/terraform/pipeline/), with no stored
  secret.

## Clean up

Do this **before** you stop Warden, in the first terminal:

```bash
terraform destroy
docker compose down -v
rm -rf plugins .person agent.key agent.pub.pem person.key person.pub.pem audit.log
```

Then stop Warden with Ctrl-C. On GitHub, revoke the app under **Settings → Applications →
Authorized GitHub Apps** if you didn't in step 8, and delete it under **Settings → Developer settings
→ GitHub Apps**.

[compose]: https://github.com/stephnangue/warden-tuto/blob/main/github/act-with-consent/docker-compose.yml
[openbao-tf]: https://github.com/stephnangue/warden-tuto/blob/main/github/act-with-consent/openbao.tf
[warden-tf]: https://github.com/stephnangue/warden-tuto/blob/main/github/act-with-consent/warden.tf
[put-app]: https://github.com/stephnangue/warden-tuto/blob/main/github/act-with-consent/put-github-app.sh
[enroll]: https://github.com/stephnangue/warden-tuto/blob/main/github/act-with-consent/enroll.py
[sign-in]: https://github.com/stephnangue/warden-tuto/blob/main/github/act-with-consent/sign-in.sh
[user-token]: https://github.com/stephnangue/warden-tuto/blob/main/github/act-with-consent/user-token.sh
