---
title: "Install Warden"
description: "Install the Warden binary, run it in Docker, or deploy it to Kubernetes with the first-party Helm chart."
sidebar:
  label: Overview
  order: 1
---

Warden ships as a single static binary that is both the command-line client and
the server. Installing it is the same act either way — what differs is where you
want the server to run.

## Quick install

macOS and Linux, amd64 or arm64:

```bash
curl -sL https://wardengateway.com/install.sh | bash
```

Windows has no install script — see [Binary](/install/binary/#windows).

:::note[What the script does]
It resolves the latest release, downloads the archive for your platform, and
checks it against the release's checksums. When
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) v3 or
later is installed, it also checks the release's signature. A failed check stops
the install.

It then installs `warden` into the first of `~/.local/bin`, `/opt/homebrew/bin`,
`/usr/local/bin`, `~/bin` that exists, is writable, and is already on your
`PATH` — falling back to `~/.local/bin` when none qualifies. Override the
destination with `WARDEN_INSTALL_DIR`. Whenever the destination is not already
on your `PATH`, the script appends it to your shell profile and tells you so.

It is plain bash and short enough to read before you run it:

```bash
curl -sL https://wardengateway.com/install.sh | less
```
:::

## Verify

```bash
warden --version
warden --help
```

If `--version` prints `dev`, you are running a build made outside the release
pipeline — see [Building from source](/install/binary/#building-from-source).

## Pick your path

| Path | Choose this when |
|---|---|
| **[Binary](/install/binary/)** | You want `warden` on a laptop, a VM, or a CI runner — the client you use against every Warden, and a server for local testing. macOS, Linux, Windows. |
| **[Docker](/install/docker/)** | You want the container image: to check it, or to try a server with nothing on your `PATH`. |
| **[Your first server](/deploy/)** | You want a server that keeps its data: on your own machine, for a team, or set up by a pipeline. |
| **[Kubernetes](/deploy/kubernetes/)** | You run it in production on a cluster, with the [Helm chart](/deploy/kubernetes/helm/). |

## Dev mode or a real deployment?

**Dev mode** is one command and no configuration:

```bash
warden server -dev
```

Storage is in-memory, the server initializes and unseals itself, `warden login`
signs you in with no browser, and the listener is plain HTTP on
`127.0.0.1:8400`. Everything is lost when the process exits. That is the right
tool for a tutorial, a demo, or a local agent experiment — see
[Dev Server](/concepts/dev-server/). To see Warden govern an agent before
configuring anything, add `-dev-playground` and follow
[Getting started](/getting-started/).

**A real deployment** needs four things dev mode fakes:

- [storage](/configuration/storage/) that lasts: PostgreSQL for several nodes, or a local
  directory (PebbleDB) for one
- a TLS [listener](/configuration/listener/), so that other machines can use it
- a [seal](/configuration/seal/), so the key that protects the storage is never at rest in
  the clear
- a [`bootstrap` block](/configuration/bootstrap/), which says who may operate Warden

[Set up your first server](/deploy/) has complete configurations to start from.
Configuration is [HCL](/configuration/). Warden listens on **8400** for the API
and **8401** for inter-node forwarding between cluster members.

## Next steps

- [Getting started](/getting-started/) — tour the playground from the agent you already use
- [Set up your first server](/deploy/) — one that keeps its data, and that you sign in to
- [Manage Warden with Terraform](/configuration/terraform/) — once your server is running
- [Concepts](/concepts/) — roles, policies, credentials, delegation
- [CLI reference](/cli/)
