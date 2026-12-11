---
title: "Warden CLI"
---

The `warden` binary is both the server and the client. As a client, every
command talks to a running Warden server over its HTTP API, authenticates the
caller, and renders the response. This page covers the behaviour shared by every
command — how to reach a server, the global flags, environment variables, output
formats, and exit codes — then indexes the per-command reference pages.

For what the server *does* with these calls, see [Concepts](/concepts/).

## Connecting to a server

Two environment variables decide which server a command talks to and as whom:

| Variable | Default | Purpose |
|---|---|---|
| `WARDEN_ADDR` | `http://127.0.0.1:8400` | URL of the Warden server. May be `http://`, `https://`, or a `unix://` socket. |
| `WARDEN_TOKEN` | *(none)* | The credential presented on each request. |

```bash
export WARDEN_ADDR=https://warden.example.com:8400
export WARDEN_TOKEN=wds.xxxxxxxxxxxxxxxxxxxx
warden status
```

People don't set a token: they sign in with [`warden login`](/cli/login/). A
new server lets in the people its [`bootstrap` block](/configuration/bootstrap/)
names.

## How the CLI picks a credential

A command presents one credential, chosen in this order:

1. **`WARDEN_TOKEN`.** A [Warden token](/identity/tokens/) is sent in the
   `X-Warden-Token` header. A **JWT** (any value beginning with `eyJ`) is sent
   as `Authorization: Bearer …` instead, so the auth mount the request is
   checked against can verify it.
2. **A client certificate.** With `WARDEN_CLIENT_CERT` and `WARDEN_CLIENT_KEY`
   set, the CLI presents the certificate over mTLS and the server verifies it.
3. **A `warden login` session.** When neither is set, the CLI sends the session
   `warden login` saved for this Warden address and namespace, or the nearest
   parent namespace's (it says so on stderr: `using session from namespace …`).
   An expired session is not sent; the command runs without it, after a
   warning.

When `WARDEN_TOKEN` or `WARDEN_CLIENT_CERT` is set, no session is sent at all,
and a session's role is never sent with another credential. To see which
credential is in use, run [`warden whoami`](/cli/whoami/).

The role follows the same precedence: the `-r/--role` flag, then
`WARDEN_ROLE`, then the session's role. Change the session's role with
[`warden role use`](/cli/role/#role-use). The namespace never comes from a
session: `-n/--namespace` or `WARDEN_NAMESPACE` (root when neither is set)
decides which session is used, so sign in with `warden login -namespace acme`
and run commands with `-n acme`.
See [Authentication](/identity/authentication/) and
[Human operators](/identity/human-operators/).

Coming from v0.21.0, where a role was chosen at login? See
[Upgrading from v0.21.0](/upgrade/from-v0-21/).

## Global flags

These persistent flags are accepted by every command. Each has an environment
variable equivalent; the flag wins when both are set.

| Flag | Env | Description |
|---|---|---|
| `-n`, `--namespace` | `WARDEN_NAMESPACE` | [Namespace](/concepts/namespaces/) to scope the command to. |
| `-r`, `--role` | `WARDEN_ROLE` | [Role](/identity/roles/) to assume for the command. |
| `-o`, `--output` | `WARDEN_OUTPUT` | Output format: `table`, `json`, `ndjson`, or `text`. |
| `-F`, `--fields` | `WARDEN_FIELDS` | Comma-separated dot-paths to project from structured output. |
| `-D`, `--dry-run` | `WARDEN_DRY_RUN` | Validate the payload locally against the server schema and exit without sending. |

Single-dash long flags are accepted as well as double-dash (`-namespace` and
`--namespace` are equivalent), matching the Vault/OpenBao CLI convention used
throughout these docs.

## Environment variables

Beyond the global-flag variables above, the client reads the following. All are
optional; defaults apply when unset.

**Connection & identity**

| Variable | Default | Purpose |
|---|---|---|
| `WARDEN_ADDR` | `http://127.0.0.1:8400` | Server URL. |
| `WARDEN_TOKEN` | *(none)* | Warden token or JWT. When set, no `warden login` session is sent. |
| `WARDEN_NAMESPACE` | *(none)* | Namespace scope (`X-Warden-Namespace` header). |
| `WARDEN_ROLE` | *(none)* | Role to assume (`X-Warden-Role` header). |
| `WARDEN_AUTH_NAMESPACE` | *(none)* | Namespace that admits a JWT or a certificate and grants its role, when it is above the one you work in. `/` is root. See [A credential from a namespace above](/identity/authentication/#a-credential-from-a-namespace-above). |
| `WARDEN_SESSION_DIR` | `~/.warden/sessions` | Where [`warden login`](/cli/login/#the-session-on-your-machine) keeps sessions. |
| `WARDEN_SESSION_KEYSTORE` | *(none)* | `file` keeps a session's key in its file instead of the operating system's keystore. |

**TLS**

| Variable | Default | Purpose |
|---|---|---|
| `WARDEN_CACERT` | *(none)* | Path to a PEM CA certificate to verify the server. |
| `WARDEN_CACERT_BYTES` | *(none)* | PEM CA certificate as an inline string. |
| `WARDEN_CAPATH` | *(none)* | Path to a directory of PEM CA certificates. |
| `WARDEN_CLIENT_CERT` | *(none)* | Path to a client certificate for mTLS. When set, no `warden login` session is sent. |
| `WARDEN_CLIENT_KEY` | *(none)* | Path to the client private key for mTLS. |
| `WARDEN_SKIP_VERIFY` | `false` | Disable TLS verification (insecure; testing only). |
| `WARDEN_TLS_SERVER_NAME` | *(none)* | SNI server name for the TLS handshake. |

**Networking**

| Variable | Default | Purpose |
|---|---|---|
| `WARDEN_CLIENT_TIMEOUT` | `60s` | Per-request timeout. |
| `WARDEN_MAX_RETRIES` | `0` on the CLI | Retries on 5xx / 429 / 412. The CLI disables retries unless this is set. |
| `WARDEN_SRV_LOOKUP` | `false` | Resolve the server address via DNS SRV records. |
| `WARDEN_HTTP_PROXY` | *(none)* | HTTP(S) proxy URL. |
| `WARDEN_PROXY_ADDR` | *(none)* | Proxy URL; supersedes `WARDEN_HTTP_PROXY`. |
| `WARDEN_RATE_LIMIT` | *(none)* | Client-side rate limit, `rate[:burst]` (e.g. `10.5:20`). |

## Output formats

Structured commands render in one of four formats:

| Format | Shape |
|---|---|
| `table` | Human-readable table. **Default when stdout is a terminal.** |
| `json` | Pretty-printed JSON. **Default when stdout is not a terminal** (pipes, files). |
| `ndjson` | One JSON record per line — stream-friendly for `jq` and agents. |
| `text` | Logfmt-style `key=value` lines. |

Resolution order: the `-o/--output` flag, then `WARDEN_OUTPUT`, then TTY
autodetect. Because non-TTY defaults to `json`, piping any command already yields
machine-readable output without a flag:

```bash
warden auth list                  # table on your terminal
warden auth list | jq '.[].type'  # json when piped
warden status -o json
```

## Field projection

`-F/--fields` (or `WARDEN_FIELDS`) narrows structured output to a comma-separated
list of dot-paths. `*` is a wildcard over every key of a map or element of a list.
Paths that don't match are silently omitted.

```bash
warden status -o json -F sealed,is_leader,leader_address
warden read aws/config -o json -F proxy_domains,timeout
warden auth list -o json -F '*.type'
```

Projection applies to `json`, `ndjson`, and `text`. In `table` mode it falls back
to a generic key/value layout and prints a hint to use `-o json` for the
structured form.

## Dry run

`-D/--dry-run` (or `WARDEN_DRY_RUN`) validates a mutating command's payload
against the server's published schema (`/v1/sys/schema`) and exits **without
sending the request**. It catches unknown or mistyped parameters before they hit
the wire — useful in CI and for agents composing requests. Supported by the
write/create/enable/tune family and by `delete` (which also skips its confirmation
prompt under dry-run).

```bash
warden provider enable aws -D
warden write aws/config token_ttl=1h -D
```

## Warnings

A server response can carry warnings: a configuration read that names a stored
setting Warden ignores, a write that refers to a policy that does not exist
yet, a delete that leaves groups naming what it removed. The CLI prints each one
on stderr as `warning: …`, so stdout stays clean for pipes. Commands that
print the server's response, such as `read`, `auth read`, `auth disable` and
the role writes, also keep them under `warnings` in `json` output;
`role list` leaves them out so its output stays a plain list. A warning never
changes the exit code.

```bash
warden read auth/jwt/config -o json 2>/dev/null | jq .warnings
```

## Exit codes

Every invocation exits with a stable, category-based code. Agents and scripts can
branch on these without parsing stderr; in `json`/`ndjson` mode failures also emit
a `{"error":{"code":…,"message":…,"hint":…}}` envelope on stderr.

| Code | Name | Meaning |
|---|---|---|
| 0 | OK | Success. |
| 1 | Unknown | Uncategorised error. |
| 2 | Usage | CLI usage error (unknown flag, bad arg count). |
| 3 | InvalidInput | Validation error / unprocessable 4xx. |
| 4 | Auth | Authentication required (HTTP 401). |
| 5 | Forbidden | Access denied (HTTP 403). |
| 6 | NotFound | Resource not found (HTTP 404). |
| 7 | Network | Transport error (DNS, refused, timeout, TLS). |
| 8 | Server | Server error (HTTP 5xx). |
| 9 | Conflict | Resource conflict (HTTP 409). |
| 10 | Sealed | Warden is sealed or uninitialized. |
| 11 | Gone | The path was removed (HTTP 410). The same request will never succeed; the message names what replaced it. |

## Command index

### Server & operations

| Command | Description |
|---|---|
| [`server`](/cli/server/) | Start a Warden server. |
| [`status`](/cli/status/) | Show initialization, seal, and HA state. |
| [`dev`](/cli/dev/) | Mint playground identities, read its audit log, and print its tour. |
| [`operator`](/cli/operator/) | Check or revoke the root token; initialize a server by hand (deprecated). |

### Auth, audit & policy

| Command | Description |
|---|---|
| [`login`](/cli/login/) | Sign a person in through an `oidc` auth mount; also `logout` and `print token`. |
| [`whoami`](/cli/whoami/) | Show who Warden says you are, and whether you hold a role. |
| [`auth`](/cli/auth/) | Manage auth methods (enable, disable, list, read, tune). |
| [`audit`](/cli/audit/) | Manage audit devices (enable, disable, list, read). |
| [`policy`](/cli/policy/) | Manage capability-based policies. |

### Providers & credentials

| Command | Description |
|---|---|
| [`provider`](/cli/provider/) | Manage providers (enable, disable, list, read, tune). |
| [`cred`](/cli/cred/) | Manage credential specs and sources. |

### Namespaces, identity & roles

| Command | Description |
|---|---|
| [`namespace`](/cli/namespace/) | Manage namespaces. |
| [`identity`](/cli/identity/) | Manage the identity store: entities, native identities, groups and sponsors. |
| [`role`](/cli/role/) | Manage roles, list the ones granted to you, and choose a session's role. |

### Skills & schema

| Command | Description |
|---|---|
| [`skill`](/cli/skill/) | Manage the agent skills Warden serves. |
| [`schema`](/cli/schema/) | Inspect the server's OpenAPI schema. |

### Generic data access

| Command | Description |
|---|---|
| [`read`](/cli/read/) | Read data from a path. |
| [`write`](/cli/write/) | Write data to a path. |
| [`list`](/cli/list/) | List data at a path. |
| [`delete`](/cli/delete/) | Delete data at a path. |
| [`path-help`](/cli/path-help/) | Show backend-provided help for a path. |

## See Also

- [Concepts](/concepts/) — how Warden works, end to end.
- [Auth Methods](/auth-methods/) — per-method setup guides.
- [Provider Backends](/provider-backends/) — per-provider setup guides.
- [Audit Devices](/audit-devices/) — audit logging configuration.
