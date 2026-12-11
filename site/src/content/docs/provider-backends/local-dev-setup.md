---
title: "Local dev setup"
---

Every provider guide assumes you have a local Warden environment running. This
page sets one up once — an identity provider ([Ory Hydra](https://www.ory.sh/hydra/))
to issue the JWTs used for authentication, plus a Warden server in dev mode.
Follow it before **Step 1** of any provider guide, then return to the provider
you're configuring.

:::note
Dev mode uses in-memory storage — all configuration is lost when the server
stops. It is for local evaluation only, not production.
:::

## 1. Deploy the quickstart stack

This starts Ory Hydra, which issues the JWTs the provider guides authenticate
with:

```bash
curl -fsSL -o docker-compose.quickstart.yml \
  https://raw.githubusercontent.com/stephnangue/warden/main/deploy/docker-compose.quickstart.yml
docker compose -f docker-compose.quickstart.yml up -d
```

The stack registers three OAuth2 clients, `my-agent`, `my-pipeline` and
`my-admin`. Each may ask for the `warden` audience, the one the guides' JWT
mount requires in `bound_audiences`. When a guide asks for a JWT, request one
for `my-agent` and name that audience:

```bash
export JWT_TOKEN=$(curl -s -X POST http://localhost:4444/oauth2/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=my-agent&client_secret=agent-secret&scope=api:read api:write&audience=warden" \
  | jq -r '.access_token')
```

A token without the `warden` audience is refused by the mount. See
[Obtaining a JWT](/auth-methods/jwt/#obtaining-a-jwt) for other identity
providers.

## 2. Download the latest Warden binary

On macOS and Linux:

```bash
curl -sL https://wardengateway.com/install.sh | bash
```

For Windows, a manual download or another directory, see
[Binary](/install/binary/).

## 3. Start the Warden server in dev mode

```bash
warden server -dev
```

For TLS and mTLS dev-server options (needed for the certificate auth flow), see
[Serving TLS](/concepts/dev-server/#serving-tls).

## 4. Sign in

In another terminal window:

```bash
export WARDEN_ADDR="http://127.0.0.1:8400"
export WARDEN_SESSION_DIR=$(mktemp -d)
warden login
```

No browser opens, and you are signed in as the administrator for an hour; run
`warden login` again after that. `WARDEN_SESSION_DIR` keeps the sign-in to this
terminal, so start the agents you test in another one.

If the commands that follow answer `permission denied`, check that `WARDEN_TOKEN`
isn't set in this terminal: the CLI would send it instead of your sign-in.

You now have a Warden server and an identity provider running locally. Continue
with **Step 1** of the provider guide you're following.

## Cleanup

To stop Warden and the identity provider:

```bash
# Stop Warden (Ctrl+C in the terminal where it's running)

# Stop and remove the identity provider containers
docker compose -f docker-compose.quickstart.yml down -v
```

Since dev mode uses in-memory storage, all configuration is lost when the server
stops.
