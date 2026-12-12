## Warden v0.23.0

v0.23.0 is the **no root token** release. A new cluster initializes itself from a **`bootstrap` block** in its server config, and you sign in as yourself. A root token minted by hand can now be revoked, and dev mode no longer mints one.

**Three breaking changes: read "Breaking changes", "Behavior changes" and "Before you upgrade" first.** The policy change can make a policy allow more than it did.

### Try it

```bash
docker run --rm --name warden-playground -p 127.0.0.1:8400:8400 \
  ghcr.io/stephnangue/warden:latest -dev-playground
```

Then sign in with `warden login`. Dev mode serves its own identity provider and signs you in without a browser. `-dev-root-token` is gone.

On Kubernetes, the Helm chart is `0.4.0`:

```bash
helm install warden oci://ghcr.io/stephnangue/charts/warden -f values.yaml
```

### What's new

**No root token**

- **The `bootstrap` block.** The server config declares the auth mounts and groups a cluster starts with. The active node applies the block every time it takes over, and a new cluster initializes itself with no root token. `warden operator init` is no longer needed.
- **Revoke the root token.** Sign in through a group that grants `warden-admin` or `warden-root`, then run `warden operator root-token revoke`. `warden operator root-token status` tells you whether one is left.
- **The `warden-root` role**, for emergencies. Only a group the bootstrap block declares can grant it, for seven days at most.

**Signing in**

- **Tickets bound to a key.** `warden login` keeps a key for each sign-in and signs every request with it (DPoP), so a copied ticket is refused without its key. A role can be set to `key_proof_only`, so it is granted only to a credential that proves its key.
- **MFA for people.** `mfa_options` on the `oidc` auth method sets how people must sign in, and how recently.

**Providers and credentials**

- **Google Workspace**: the new `gws` provider reaches Gmail, Drive, Calendar and the rest as the verified user, through domain-wide delegation and with no service account key.
- **GitLab fine-grained personal access tokens**, also minted for the verified user of a request. The gateway now keeps `team%2Fproject` paths and rewrites paging links, which began as the first contribution from outside the project. Thank you, [superbiche](https://github.com/superbiche).
- **`warden_entity`**: an agent is one subject upstream, whichever of its native identities it presents.
- **`grant=id_jag`** follows the current draft, and can redeem at a server that knows Warden as a public client, such as the AWS MCP Server.

**Running Warden**

- **PebbleDB storage** for a single node, with no database server, and a Helm chart that installs one pod on it.
- **Faster audit**: recording a gateway request takes about 2.3 µs, down from 12.5 µs, and one failing device no longer refuses requests that another recorded.
- **The Go client is a module of its own**: `github.com/stephnangue/warden/api@v0.23.0`. Responses carry the warnings a request raised. The [Terraform provider](https://github.com/WardenGateway/terraform-provider-warden) is built on it; its version 0.1.0 follows this release. Until then, its release candidate needs an exact `version = "0.1.0-rc.1"`.
- **Signed releases**, with SBOMs and build provenance. See "Verify this release".

### Deprecated

The next release, v0.24.0, removes both.

- **Manual init and the root token it mints.** To leave it behind: declare a `bootstrap` block, sign in through it, then run `warden operator root-token revoke`.
- **The Shamir seal**, which a server uses when its config has no `seal` block. A Shamir cluster never unseals: Warden has no unseal call. Declare an auto-unseal `seal` (`static`, `transit` or a cloud KMS) on a new cluster. Changing the seal of an existing cluster is not supported.

### Breaking changes

- **Policies:** a deny applies on every path it matches, and beats a more specific grant. A condition gates only its own stanza. An MCP `denied` list can't be re-allowed by another contract. **Two shapes now allow more than before**:
  - A deny with a `condition` refuses only when the condition holds. Before, the condition was ignored and the deny always applied.
  - An MCP stanza with only `denied` lists refuses only what it names when a broader contract covers its path. Before, it refused every call there.
- **`warden_role`** in the assertions Warden signs is now `<namespace ID>/<role>`. Update the AWS, GCP, Vault and Kubernetes rules that read it.
- **Every `oidc` mount binds its tickets to a key**, the mounts you already have included. Sign in with a v0.23.0 CLI: an older one offers no key, and its login is refused. A client that sends a ticket itself, such as an MCP client with a `wdt.` header or a script using `warden print token`, needs a mount of its own with `dpop_enabled=false`.

### Behavior changes

- **The operator roles** `warden-admin`, `warden-provider-admin` and `warden-security-admin` need a key proof (DPoP) when granted to a ticket, so keep `dpop_enabled` on for the mount your operators sign in through.
- **A namespace's `auto_auth_path`** moves from its `custom_metadata` to `sys/identity/config`. A value that names a valid auth mount is moved for you at unseal. Set it in the new place from now on: a namespace write that still sets it in `custom_metadata` is refused.
- New auth mounts' accessors are `auth_<type>_<hex>`; existing ones are kept.
- `role`, `gateway`, `auth` and `sys` are reserved in new namespace paths, and `role` and `gateway` as names of new roles.
- A JSON body that repeats a key is refused, and so is a forwarded request that carries one field in both its URL and its body.
- Every provider strips the method override headers.
- Creating a namespace that exists answers `409`; updating one that doesn't exist answers `404`.

### Before you upgrade

Work through [Upgrading from v0.22.0](https://wardengateway.com/upgrade/from-v0-22/) before rolling out the binary. The points that can hurt most:

**Postgres now reads `ha_table`**, which was ignored: every cluster locked in `warden_ha_locks`. If your config sets `ha_table` to another name, remove it before you upgrade, or stop every node and then upgrade. During a rolling upgrade, old and new nodes would lock in different tables, and two nodes would be active at once.

**Check every deny that has a `condition`.** v0.22.0 gave no warning when that condition didn't compile. After the upgrade, every request under such a policy is answered `500` until you fix it.

**Upgrade every standby before the active node steps down.** The `auto_auth_path` move happens once, when the first upgraded node takes over, and a node on the old version can't read the new place.

**Upgrade the CLI, then sign in again with `warden login -force`.** A ticket from before the upgrade stays valid until it expires, so plain `warden login` keeps it, but the operator roles refuse it.

**Give the `bootstrap` block a mount path of its own** on an existing cluster. It never takes over a mount made through the API: it reports a conflict and applies nothing that depends on that mount.

The [changelog](https://github.com/stephnangue/warden/blob/v0.23.0/CHANGELOG.md) has every change and its pull requests.

### Verify this release

The checksums, images and chart are signed with keyless cosign (v3.1.6 or later) and carry build provenance:

```bash
ID=https://github.com/stephnangue/warden/.github/workflows/release.yml@refs/tags/v0.23.0
ISS=https://token.actions.githubusercontent.com

cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISS"
shasum -a 256 -c checksums.txt --ignore-missing

cosign verify ghcr.io/stephnangue/warden:v0.23.0 \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISS"
gh attestation verify oci://ghcr.io/stephnangue/warden:v0.23.0 -R stephnangue/warden

cosign verify ghcr.io/stephnangue/charts/warden:0.4.0 \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISS"
```
