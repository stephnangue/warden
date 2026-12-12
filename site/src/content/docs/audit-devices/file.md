---
title: "File Audit Device"
updated: v0.23
---

The **file** device writes the audit log to a local file, one JSON object per line.
Writes are buffered for throughput and flushed on an interval, and the file rotates
by size, by day, or both, with old files pruned automatically. It is the device you
reach for when you want a durable on-disk trail you can tail during an incident,
rotate with your usual tooling, and ship to a SIEM or log collector.

This page is the operational guide: how to enable the device, every configuration
key it accepts, how rotation and retention behave, and how to troubleshoot it. For
*what* ends up in each entry — the request/response fields, HMAC salting of
secrets, and the fail-open→fail-closed guarantee — see the
[Audit](/concepts/audit/) concept page.

Audit devices are a **root-namespace, operator-level** concern: they are global,
and every namespace's traffic is logged to the same set of devices.

## Enable it

A device is identified by its **mount path** (where it lives in `sys/audit/`) and
configured with the keys in the [reference](#configuration-reference) below. The
only required key for the file device is `file_path` — the location of the log file
on disk. Note that the *mount path* and the *file path* are two different things:
the mount path names the device, the file path is where it writes.

There are three ways to enable a device. The CLI and HTTP API create devices at
runtime; HCL declares them in server config and registers them at startup.

### CLI

Enable a file device with the typed flags:

```bash
# Mount path defaults to the type ("file"); -file-path is the log location.
warden audit enable -file-path=/var/log/warden/audit.log file

# A custom mount path, so you can run more than one file device.
warden audit enable -path=prod-audit -file-path=/var/log/warden/audit.log file
```

The `enable` flags are `-file-path`, `-description`, `-format`, `-path`, and
`-json`. For richer configuration (rotation, buffering, salting), pass a full JSON
payload instead of the typed flags — `-json` is mutually exclusive with
`-description` / `-file-path` / `-format`:

```bash
warden audit enable file -json @audit-file.json
cat audit-file.json | warden audit enable file -json -
```

Add `-dry-run` to validate a payload locally without enabling anything. Inspect and
remove devices with:

```bash
warden audit list            # all enabled devices
warden audit read   file/    # one device's config (hmac_key is masked)
warden audit disable file/   # remove a device by mount path
```

### Declarative (HCL)

Declare devices in the server config with the two-label `audit "TYPE" "NAME"`
syntax. The labels are the device type and the mount name:

```hcl
audit "file" "default" {
  description = "primary file audit"
  options = {
    file_path = "/var/log/warden/audit.log"
  }
}
```

A few things specific to declared devices:

- **They register when the server unseals, before it serves requests.** If Warden
  can't create or open the file, the server **stays sealed** and its log says why. It
  tries again every few seconds, so it unseals once the path works.
- **They are immutable from the API.** A device declared in HCL cannot be modified
  or deleted via `sys/audit/`; edit the file and restart instead. Declared and
  API-enabled devices coexist at their own mount paths.
- **All `options` values are strings.** Non-string knobs such as `rotate_size` and
  `rotate_daily` are best tuned through the HTTP API (below) for now.
- **Declare at least two devices in production**, on different disks. A request is
  served when one of them records it, so one that fails doesn't stop the service. With a
  single device, its failure refuses every request. (With none, the server serves
  unaudited, so that a fresh one can enable its first.)

### HTTP API

The CLI is a thin wrapper over the `sys/audit/` endpoints, which you can call
directly:

```bash
# Enable (returns the device accessor); config carries the keys below.
curl -X POST "$WARDEN_ADDR/v1/sys/audit/file" \
  -H "X-Warden-Token: $WARDEN_TOKEN" \
  -d '{"type":"file","config":{"file_path":"/var/log/warden/audit.log"}}'

curl "$WARDEN_ADDR/v1/sys/audit/"        # list devices
curl -X DELETE "$WARDEN_ADDR/v1/sys/audit/file"   # disable a device
```

To check whether a known plaintext appears in the log, hash it with a device's salt
via `sys/audit-hash/<path>` and compare against the `hmac-sha256:…` values in the
log:

```bash
warden write sys/audit-hash/file input="AKIA...EXAMPLE"
```

## Configuration reference

These keys go in the CLI `-json` payload, the HTTP `config` object, or — as strings
— an HCL `options` block. Defaults are what the device applies when you omit a key.

| Key | Default | Purpose |
|-----|---------|---------|
| `file_path` | `warden_audit.log` | File to write to. Required. Its directory is created if it is missing, and must be writable: rotation renames the file there. |
| `file_mode` | `0600` | Octal permissions on the log file. |
| `format` | `json` | Serialization format. Only `json` is supported. |
| `rotate_size` | `104857600` (100 MB) | Rotate when the file reaches this many bytes. `0` disables size-based rotation. |
| `rotate_daily` | `true` | Also rotate each day, at the first write after midnight, in the server's time zone. |
| `max_backups` | `5` | Number of rotated files to keep; older ones are pruned. |
| `buffer_size` | `100` | Entries buffered before a flush. See [Buffering, and a file that fails](#buffering-and-a-file-that-fails). |
| `flush_period` | `5s` | Maximum time between flushes. |
| `hmac_key` | _(auto-generated)_ | The salt key for hashing sensitive fields. Generated if you don't supply one, or supply an empty one; masked on read. The mask sent back as a key is refused. |
| `salt_fields` | _(none)_ | Dot-paths to HMAC instead of logging in clear, added to `response.credential.data`, which every device salts. |
| `omit_fields` | _(none)_ | Dot-paths to drop entirely. |
| `prefix` | _(none)_ | Optional string prefixed to each log line. |
| `enabled` | `true` | Only `true` is accepted. To stop a device, disable it. |
| `skip_test` | `false` | Skip the write-test performed when the device is created. |

Validation bounds (a value outside these is rejected at enable time):

- `buffer_size`: 1 – 100000
- `flush_period`: 100ms – 1h
- `rotate_size`: 0 – 100 GB (`0` means no size-based rotation)
- `max_backups`: 1 – 1000

## Rotation and retention

The file device rotates on two independent triggers:

- **Size** — when the active file reaches `rotate_size` bytes (default 100 MB). The size
  is checked before each flush, so a file can pass it by one buffer. Set `rotate_size` to
  `0` to turn this off.
- **Daily** — when `rotate_daily` is `true` (the default), the file also rotates at the
  first write after midnight, in the server's time zone, regardless of size.

On each rotation the active file is renamed with the time, as in
`audit.log.20261217-000004`, and a fresh file is opened. Warden keeps the most recent
`max_backups` files (default 5) and prunes the rest. If you ship logs off-box with an
external collector, size the backups so a collector hiccup doesn't lose entries before
they're forwarded.

A rotation that fails is tried again at the next write. Until it works, the device counts as
failing.

## Buffering, and a file that fails

Entries are buffered, then written together when `buffer_size` is reached or every
`flush_period`, whichever comes first. A seal or a clean stop writes out what is left. A
crash loses what was in the buffer.

When the file can't be written, because its disk is full for example, the device keeps
entries to write them later, up to **twice `buffer_size`**. Past that, it drops what it is
given. What happens to the requests depends on the other devices:

- **Another device records the request:** it is served.
- **No other device does:** it is refused with a `500`.

The device writes again as soon as the file does, with no restart. The server's own log
tells you when to look:

| Message | Meaning |
|---|---|
| `audit device is failing` | The device started to refuse entries. Logged once, with the device's name and the cause, not for each request. |
| `audit buffer is full: entries are dropped until its sink recovers` | It holds all it can. From here on, its file misses entries. |
| `periodic flush error` | It tried to write what it holds, and couldn't. Logged at each `flush_period`. |
| `audit sink recovered: the entries dropped while it failed are not in the log` | Its file works again. `entries_dropped` counts the entries it misses. |
| `audit device recovered` | It takes entries again. `writes_refused` counts the ones it refused: it kept some of them, and has written those. |
| `failed to audit request` | No device recorded the request, so it was refused. Logged for each one. |

A write that the disk cut short leaves one line that isn't valid JSON. The entry is written
again, whole, on the next line, so have your log parser skip a line it can't read.

## Salting and omission

Two knobs control which fields are protected. See
[Audit → Secrets Are Never Logged in Clear](/concepts/audit/#secrets-are-never-logged-in-clear)
for the reasoning; the operational summary:

- **`salt_fields`** — dot-paths whose values are replaced with
  `hmac-sha256:<hex>` instead of plaintext. Every device salts
  `response.credential.data`, every secret Warden injects (access keys, tokens,
  passwords), whatever this list says: your paths are added to it and never
  replace it. Add paths to hash more, e.g. `auth.token_id`, `auth.principal_id`,
  `auth.alias_name`, or the inputs a policy `condition` referenced — a whole map
  (`auth.policy_results.condition.inputs`) or a single key
  (`auth.policy_results.condition.inputs.request.data.model`). A value that several
  paths reach is hashed once.
- **`omit_fields`** — dot-paths dropped from the entry entirely, e.g.
  `response.upstream_url` or `auth.policy_results.mcp_decision`. Nothing is
  omitted by default.

Request and response headers and bodies are never fields of an entry, so there is
nothing to salt or omit there. A policy `condition` that reads a body field records
the value under `auth.policy_results.condition.inputs`, where you can salt it.

```bash
warden audit enable file -path=siem -json '{
    "type": "file",
    "config": {
        "file_path": "/var/log/warden/siem.log",
        "salt_fields": [
            "auth.token_id",
            "auth.principal_id"
        ],
        "omit_fields": [
            "response.upstream_url",
            "auth.policy_results.mcp_decision"
        ]
    }
}'
```

Two checks protect a configuration:

- **A path that matches no audit field is refused** when you enable the device,
  with a `400` that names the path. A device already stored with one still loads
  at unseal, without that path, and the server logs a warning naming the device.
- **A device without an HMAC key omits its salt paths** instead of writing them in
  clear, and the server logs a warning. Warden generates a key for every device it
  enables.

The hash is deterministic under a given device's key, so the same value always
produces the same hash and you can correlate occurrences without the log revealing
the plaintext. A device's salt is **not preserved across disable→enable** — a
re-enabled device gets a fresh key, so hashes from before no longer correlate.

## Troubleshooting

- **The server stays sealed after adding an HCL `audit` block.** The server log has
  `failed to create audit backend`, with the cause. Check that the Warden process can
  create `file_path`'s directory or write to it, and that `file_mode` is a valid octal
  string.
- **`enable` returns a write or permission error.** A device created through the API or
  the CLI meets the same problems, and answers with the error. Fix the path or the
  permissions and retry.
- **Every request gets a `500`.** Look for `failed to audit request` in the server's own
  log: no device can write. Make room on the disk or fix the permissions, and requests are
  served again. Then add a second device, on another disk.
- **Nothing is audited after you disabled a device.** Warden lets you disable the last one,
  and then serves requests unaudited. To replace a device, enable the new one first.
- **`hmac_key` reads back masked.** Expected — the salt is never returned. Use
  `sys/audit-hash/<path>` to hash a known value under the device's key.
- **`enable` refuses an `hmac_key` that "is what a read shows in place of the key".** The
  payload comes from a read of the device, with the mask in it. Leave `hmac_key` out to have
  a key generated, or send the key itself.
- **`enable` refuses `"enabled": false`.** Such a device would record nothing. One stored
  that way by an earlier version now loads enabled, and the server log says so.
- **`enable` returns `invalid audit device configuration` for a path.** A `salt_fields` or
  `omit_fields` path names nothing the device can act on, and the error names it:
  - `matches no audit field` — a misspelt name, or a `salt_fields` path under
    `auth.policy_results.mcp_decision`;
  - `request and response headers and bodies are not fields of an audit entry` — a
    header or body path in `salt_fields` (in `omit_fields` it is accepted and does
    nothing);
  - `names a group of fields: salt the fields inside it` — a group such as
    `auth.policy_results`, which can be omitted but not salted.
- **The server log warns `audit device configuration changed to keep it safe`.**
  A stored device was loaded without a path that matches no field, or without an
  HMAC key, so its salt paths are omitted. The warning names the device and what
  changed. Correct the device's configuration so the warning stops.
- **`only 'json' format is supported`.** `format` must be `json`; no other format
  exists yet.

## See Also

- [Audit](/concepts/audit/) — the recording model, HMAC salting, and fail-open/closed.
- [Audit Devices](/audit-devices/) — the section overview.
- [Policies](/identity/policies/) — the authorization decisions recorded in each entry.
- [Credentials](/concepts/credentials/) — what "credential issued" in the log refers to.
- [High Availability](/concepts/high-availability/) — audit continuity across leader failover.
