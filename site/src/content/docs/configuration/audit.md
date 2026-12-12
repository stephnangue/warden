---
title: "Audit"
---

> Server config stanza: `audit "<type>" "<path>"`

An `audit` stanza declares an audit device that is registered **at startup**,
before the API listener accepts traffic. The stanza takes two labels — the device
`type` and a `path` that names it — and may be repeated. See
[Audit](/concepts/audit/) for the audit log model.

```hcl
audit "file" "default" {
  description = "primary file audit"
  options = {
    file_path = "/var/log/warden/audit.log"
  }
}
```

The only device type is `file`.

## Parameters

| Key | Default | Description |
|-----|---------|-------------|
| `description` | *(none)* | Human-readable description of the device. |
| `options` | `{}` | Device-specific settings (see below). |

The `path` label must not contain slashes or spaces, and each `(type, path)` pair
must be unique.

## File device options

Set inside `options = { ... }`:

| Option | Default | Description |
|--------|---------|-------------|
| `file_path` | `warden_audit.log` | Path to the audit log file. |
| `format` | `json` | Log entry format. |
| `prefix` | *(none)* | String prepended to every line. |
| `file_mode` | `0600` | File permission mode. |
| `hmac_key` | *(generated)* | Key used to HMAC sensitive fields. |

Because HCL `options` values are **strings only** in this version, numeric and
boolean knobs — rotation size, daily rotation, backup count, buffer size — cannot
be set here. Tune those through the `sys/audit/{path}` API after startup.

## Startup semantics

- A device declared here is registered when the server unseals, **before** it serves
  requests. If Warden can't create or open the file, the server **stays sealed** and its
  log says why. It tries again every few seconds, so it unseals once the path works.
- Config-declared devices **cannot** be modified or deleted through the API — edit
  the file and restart instead. They coexist at different paths with devices
  enabled at runtime via `sys/audit/{path}`.
- With **zero** audit devices the broker fail-opens, so a fresh cluster can serve
  `sys/audit/{path}` long enough to bootstrap one. In production, declare **two or
  more** devices, on different disks: a request is served when one of them records it, so
  a single one that fails cannot lock the cluster out. See
  [Buffering, and a file that fails](/audit-devices/file/#buffering-and-a-file-that-fails).

## See Also

- [Audit](/concepts/audit/) — the audit log model and HMAC of sensitive fields.
- [File audit device](/audit-devices/file/) — the runtime-managed counterpart.
