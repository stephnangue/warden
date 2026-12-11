---
title: "Dev Server"
updated: v0.23
---

The Warden dev server is a built-in, pre-configured server that is useful for
local development, testing, and exploration. With a single command you get a
running Warden that is already initialized, unsealed, and ready to accept
requests — no configuration file, no storage backend to provision, no unseal
ceremony, and no token to copy: `warden login` signs you in.

The dev server is **not** suitable for production. It runs entirely in memory,
persists nothing, signs in anyone who can reach it, and serves plain HTTP on the
loopback interface by default. Everything is lost when the process exits.
Use it to learn Warden, write integration tests, or prototype a provider — and
nothing else.

```
WARNING! dev mode is enabled! In this mode, Warden runs entirely
in-memory and starts automatically initialized and unsealed.
All data is lost on restart. Do NOT run dev mode in production!
```

## Starting the Dev Server

To start the dev server, run `warden server` with the `-dev` flag:

```bash
warden server -dev
```

That single command does all of the following for you:

- Selects **in-memory storage**, so nothing is written to disk.
- **Initializes and unseals** the server, with no unseal key to keep and no root
  token.
- Serves an **identity provider** of its own, which signs you in with no browser.
- Binds a TCP listener on **`127.0.0.1:8400`** with **TLS disabled**.
- Sets the log level to **`trace`** so you can see everything the server does.

Because all of this is fixed, the dev server rejects configuration that would
contradict it. You cannot combine `-dev` with `-config` or `-config-dir` —
dev mode always uses in-memory storage and its own built-in defaults.

## Dev Server Output

When the server starts, it prints a banner with everything you need to connect:

```
==> Warden server started in dev mode! <==

WARNING! dev mode is enabled! In this mode, Warden runs entirely
in-memory and starts automatically initialized and unsealed.
All data is lost on restart. Do NOT run dev mode in production!

Sign in: dev mode's identity provider signs you in at once, no
browser, as "dev" with the role warden-admin:

  $ export WARDEN_ADDR=http://127.0.0.1:8400
  $ warden login

For curl and other tools that can't sign proofs, a bearer session
token granted warden-viewer only:

  $ TOKEN=$(warden login -path=oidc-bearer -no-store)
  $ curl -H "X-Warden-Token: $TOKEN" -H "X-Warden-Role: warden-viewer" \
      "$WARDEN_ADDR/v1/sys/bootstrap"

Development mode should NOT be used in production installations!
```

## Signing in

The dev server listens on `127.0.0.1:8400` over plain HTTP. In another terminal,
point the CLI at it and sign in:

```bash
export WARDEN_ADDR='http://127.0.0.1:8400'
warden login
```

```
Signed in through auth/oidc/ with no browser: the identity provider needed no page.
Signed in to namespace root; session valid until 14:44 (1h0m0s).
Using role "warden-admin" for warden commands. Switch with: warden role use
```

You are now `dev`, the one person the dev server's identity provider knows, with the
[built-in role](/identity/built-in-roles/) `warden-admin`, which can do everything in
Warden. Nothing asks for a password, so the same command works in a script or a
container. Check it:

```bash
warden whoami
```

The sign-in lasts an hour. Run `warden login` again after that, or after a restart.

:::caution[Unset `WARDEN_TOKEN`]
When `WARDEN_TOKEN` is set, the CLI sends it instead of your sign-in, so a value left
over from another server makes every command fail with `permission denied`, even right
after `warden login`. Run `unset WARDEN_TOKEN`.
:::

### Keep the sign-in away from an agent

`warden login` saves the sign-in under `~/.warden`, where an agent running on the same
machine could use it. When you try an agent against the dev server, give your terminal
a sign-in of its own, and start the agent in another terminal:

```bash
export WARDEN_SESSION_DIR=$(mktemp -d)
warden login
```

### With `curl` and other tools

A sign-in is tied to a key that the CLI holds, and the CLI proves it holds that key on
every request. `curl` can't, so the dev server has a second sign-in, `oidc-bearer`,
whose token works on its own. It is granted `warden-viewer` only, which reads and
changes nothing:

```bash
TOKEN=$(warden login -path=oidc-bearer -no-store)
curl -H "X-Warden-Token: $TOKEN" -H "X-Warden-Role: warden-viewer" \
  "$WARDEN_ADDR/v1/sys/bootstrap"
```

Agents need neither sign-in: they present an identity of their own, through an
[auth method](/auth-methods/) you enable.

## The Playground

`-dev-playground` starts the dev server with everything the
[Getting started](/getting-started/) tour needs already in place:

- an **identity provider** that signs the agents' and users' JWTs, minted with
  [`warden dev jwt`](/cli/dev/#jwt), and doubles as the bank's authorization server;
- a **bank**, served as an MCP server and as an HTTP API, behind Warden mounts, roles
  and policies — including a keyless credential the bank's authorization server mints
  from Warden's own identity assertion;
- a [virtual group](/identity/groups/) per role, granting it to every agent the
  identity provider signs — a shortcut for the tour; in production, register each
  agent and grant its roles through a static group (see
  [Governing an agent](/tutorials/identity/govern-an-agent/));
- a **file audit device**, read with [`warden dev audit`](/cli/dev/#audit);
- a mount in front of **GitHub's MCP server**, waiting for the reader's PAT.

```bash
warden server -dev-playground
```

The identity provider and the bank bind loopback only, even in a container: Warden
reaches them in-process, and agents reach only Warden. Like everything in dev mode,
the playground lives in memory.

## Dev Server Options

The dev server accepts a handful of flags that tailor its behavior. All of them
require `-dev` and are rejected otherwise.

### Listening on another address

```bash
warden server -dev -dev-listen-address=127.0.0.1:9400
export WARDEN_ADDR='http://127.0.0.1:9400'
```

Over plain HTTP, the address must be on the loopback interface, or `0.0.0.0` for every
interface. The dev server refuses any other one, such as `192.168.1.10:8400`, unless
you add `-dev-tls`. Anyone who reaches the dev server can sign in as `warden-admin`, so
keep it on loopback unless you have a reason not to.

### Serving TLS

By default the dev listener serves plain HTTP, which is safe on loopback but
differs from a real deployment. To exercise the TLS path, add `-dev-tls`:

```bash
warden server -dev -dev-tls
```

Warden generates a self-signed ECDSA P-256 certificate — valid for `localhost`,
`*.localhost`, `127.0.0.1`, and `::1` — and writes it to a temporary directory.
The banner then prints the paths, and the variables that trust it before you sign in:

```
Dev TLS Certificate:  /tmp/warden-dev-tls-1234/cert.pem
Dev TLS Private Key:  /tmp/warden-dev-tls-1234/key.pem

The certificate is self-signed, clients need to trust it.

Sign in: dev mode's identity provider signs you in at once, no
browser, as "dev" with the role warden-admin:

  $ export WARDEN_CACERT=/tmp/warden-dev-tls-1234/cert.pem
  $ export WARDEN_ADDR=https://127.0.0.1:8400
  $ warden login
```

The certificate and key are removed when the dev server shuts down.

To serve TLS with your own certificate instead of a generated one, pass the cert
and key files (which implies `-dev-tls`):

```bash
warden server -dev \
  -dev-tls-cert-file=/path/to/cert.pem \
  -dev-tls-key-file=/path/to/key.pem
```

The cert and key files must be supplied together. The dev server signs you in through
its own listener, so the certificate must name the host that listener is on, and its CA
must be in the same file. The dev server refuses to start otherwise.

### Accepting client certificates (mTLS)

To try agents that authenticate with a certificate, give the dev server the CA that
signs them. `-dev-tls-cert-dir` writes the server's own certificate where you can find
it:

```bash
warden server -dev \
  -dev-tls-cert-dir=/tmp/warden-dev \
  -dev-tls-ca-cert-file=/path/to/ca.pem
```

A client may then present a certificate, and the dev server refuses one that this CA
did not sign. A client with no certificate is still let in, since that is how you sign
in yourself. Enable the [cert auth method](/auth-methods/cert/) to admit the agents.

### What dev mode can't serve

Two listeners don't work with the dev server's sign-in, and it refuses to start with
them: one that **requires** a client certificate, and one that serves a **SPIFFE**
identity. To try either on your machine, run `warden server` with a
[configuration file](/configuration/) and set it on the
[listener](/configuration/listener/).

## Flag Reference

| Flag | Default | Description |
|------|---------|-------------|
| `-dev` | `false` | Enable dev mode: in-memory storage, auto-init, auto-unseal. |
| `-dev-tls` | `false` | Serve TLS on the dev listener, auto-generating a self-signed certificate. |
| `-dev-tls-cert-file` | _(none)_ | Serve TLS using this certificate file. Implies `-dev-tls`; requires `-dev-tls-key-file`. |
| `-dev-tls-key-file` | _(none)_ | Private key matching `-dev-tls-cert-file`. |
| `-dev-tls-ca-cert-file` | _(none)_ | CA certificate used to verify client certificates. Implies `-dev-tls`. |
| `-dev-tls-cert-dir` | _(a temp dir)_ | Write the auto-generated certificate and key here, and keep them after shutdown. |
| `-dev-tls-san` | _(none)_ | Extra DNS name or IP for the auto-generated certificate. Repeatable. |
| `-dev-listen-address` | `127.0.0.1:8400` | Address the dev listener binds. Falls back to `WARDEN_DEV_LISTEN_ADDRESS`. |
| `-dev-playground` | `false` | Start the [playground](#the-playground) beside the dev server. Implies `-dev`. |
| `-dev-playground-as-addr` | `127.0.0.1:8410` | Address the playground's identity provider listens on. |
| `-dev-playground-bank-addr` | `127.0.0.1:8420` | Address the playground's bank listens on. |

## Environment Variables

The CLI and any Warden API client read their configuration from `WARDEN_`-prefixed
environment variables. The ones you need for the dev server are:

| Variable | Purpose |
|----------|---------|
| `WARDEN_ADDR` | Server address, e.g. `http://127.0.0.1:8400` (or `https://...` under `-dev-tls`). |
| `WARDEN_SESSION_DIR` | Where `warden login` keeps the sign-in of this terminal, instead of `~/.warden/sessions`. |
| `WARDEN_CACERT` | Path to a CA certificate to trust, used with `-dev-tls`. |

The server itself reads one: `WARDEN_DEV_LISTEN_ADDRESS` sets the dev listener's
address when `-dev-listen-address` is not given. The container image sets it to
`0.0.0.0:8400`, since a published port cannot reach a listener bound to the
container's loopback; outside dev mode it is ignored.

## What the Dev Server Does Not Do

The dev server is deliberately minimal. Knowing what it leaves out helps explain
behavior you might otherwise find surprising:

- **No persistence.** Storage is in memory. Every provider you enable, policy you
  write, and secret you create is gone the moment the process exits.
- **No audit devices.** The dev server ships with zero audit devices enabled. If
  your workflow depends on audit log output, enable an audit device explicitly
  after startup. (The [playground](#the-playground) enables one.)
- **Only its own sign-in.** The dev server sets up two auth mounts, `oidc/` and
  `oidc-bearer/`, and two groups, `dev-admins` and `dev-readers`, for the sign-ins
  above. It owns them, so an attempt to change or disable them is refused, and a mount
  of your own needs another path, such as `warden auth enable -path=people oidc`. It
  enables no provider and creates no role. (The [playground](#the-playground) creates
  what its tour uses.)
- **No real seal.** The barrier is auto-unsealed from an in-memory key; there is
  no KMS or recovery process to exercise.

When you are ready to move beyond experimentation, see the
[Architecture](/architecture/) overview, the [install guide](/install/) for
whichever way you want to run the server, and the
[Kubernetes guide](/deploy/kubernetes/) for storage, seal, high availability,
and audit configuration.
