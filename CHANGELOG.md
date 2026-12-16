# Changelog

All notable changes to Warden are documented in this file.

## [Unreleased]

### Fixed

- **A gateway request whose KV secret is missing answers `403` instead of `500`**, for a spec that reads a path or a revision that holds nothing, so clients no longer retry it. It keeps being refused until the secret is stored.
- **A gateway request whose OAuth grant or dynamic role is missing answers `403` instead of `500`**, for an `hvault` spec with `mint_method` `oauth2`, `dynamic_aws`, `dynamic_gcp` or `dynamic_ibm` whose read returns nothing, such as a person who never connected their account. It keeps being refused until the grant is stored or the role is created.
- **Git no longer causes an `implicit authentication failed` warning on every clone, fetch and push.** Git first signs in with an empty password, before it asks its credential helper. That refusal is now logged at debug level. The answer is the same `401` with a Basic challenge, and every other failed sign-in is still a warning.
- **A refused agent credential says what was wrong.** The `401` no longer says `requires a JWT bearer token` to a client that sent the token another way, such as git's Basic password. It now says whether the request carried no JWT or carried a token that isn't one, and the same for SPIFFE and certificate mounts. It no longer names the auth mount: the warning in the log does, in its `auth_path` and `auth_method` fields. Update any script or alert that matches the old text.
- **Nodes started together on a new PostgreSQL database all start.** They used to race to create the tables, and a node could fail with `relation already exists` or `type already exists`. They now create them one at a time.

## [v0.23.0] — 2026-12-12

### Breaking Changes

- **Policies: a deny is final, and a condition gates only its own stanza.** Review your policies: the first and the last point below **can allow more than before**. (#897, #898, #899, #900)
  - **A deny applies on every path it matches.** It beats a more specific grant, so a tree can no longer be denied and one leaf granted back: move the exception into the deny, as a `condition`. A deny's `condition`, which was dropped when the policy was stored, now counts: the deny refuses when its condition holds or errors, where it used to refuse always. v0.22.0 also stored a deny whose condition doesn't compile, with no warning. Every request under such a policy now answers `500` until it is rewritten, so check every deny that has a `condition`. Audit names the policy that refused in `denying_policy`.
  - **A condition gates only its own stanza.** A stanza with no condition used to lift the condition of another stanza on the same path, for every capability. Each capability now answers to the stanzas that grant it, and `sudo` to its own. This only narrows access. Review paths where a conditional stanza sits beside an unconditional one.
  - **An MCP `denied` list is final.** What one contract denies, no other contract on the request allows again, and list responses hide it. A stanza with only `denied` lists is no longer a contract, so a call it doesn't name is decided by the broader contract, where it used to be refused. Alone on a path, such a stanza refuses everything, the handshake included. Review every stanza that holds only `denied` lists.
- **`warden_role` names its namespace.** In the assertions Warden signs, and in the AWS session tag, it is now `<namespace ID>/<role>`. Rewrite every upstream rule that reads it: AWS `aws:RequestTag/warden_role` and `aws:PrincipalTag/warden_role`, GCP `attribute.warden_role` and `principalSet`, Vault `bound_claims`, Kubernetes mappings. `warden cred source keyless-plan <source>` prints the namespace ID. (#942)
- **`oidc` mounts bind their tickets to a key by default**, the mounts you already have included. A binding mount refuses a sign-in that offers no key, so people need the v0.23.0 CLI. A client that presents a ticket itself, such as an MCP client with a `wdt.` header or a script using `warden print token`, needs a mount of its own with `dpop_enabled=false`. (#888)

### Behavior Changes

- **`warden-admin`, `warden-provider-admin` and `warden-security-admin` need a key proof from a ticket.** A ticket that is bound to no key is refused these roles: one issued before the upgrade, by a mount with `dpop_enabled=false`, or by `warden login -no-store`. `warden-viewer` needs none, and a workload's own token or certificate holds them as before. Keep `dpop_enabled` on for the mount operators sign in through; turning it off while a group grants such a role through the mount needs `force`. (#963, #980)
- **A namespace's `auto_auth_path` is set in `sys/identity/config`**, from inside the namespace, root included: `warden identity config write -auto-auth-path=auth/ci/`. A namespace write whose `custom_metadata` sets it is refused with `400`. At unseal, the active node moves a stored value that names a valid auth mount; any other is left, and the namespace's read says why. The setting follows the mount and not its path, so set it again after a mount is disabled and enabled. (#964, #965, #966, #967, #969)
- **`auth` and `sys` are reserved in new namespace paths**, with `role` and `gateway`, and `tune` can't end a new auth mount's path. Existing ones still load, but replace a namespace or role named exactly `gateway`: its gateway paths never routed correctly. (#916, #980, #1014)
- **Creating a namespace takes the `create` capability and updating one takes `update`.** A policy that grants one no longer does both, and `warden write sys/namespaces/<path>`, an update, no longer creates. (#1020)
- **Status codes and bodies**: a response with warnings is `{"data", "warnings"}` and never `204`, and the codes listed under Fixed changed, with the CLI's exit codes. `warden namespace delete` prints the server's message. Check the scripts that read them. (#1012, #1025, #1026, #1036)
- **Method override headers are stripped by every provider**, so a client that relies on one has to send the method itself. An empty `Content-Type` with a body is refused. (#914, #1056)
- **`auth_time` is recorded only when the ID token carries it.** It used to fall back to the token's issue time. (#952)
- **An audit file may pass `rotate_size`** by one batch of entries. (#931)

### Security

- **A request body is read one way.** A JSON body that repeats a key, a repeated or malformed `Content-Type`, and a forwarded request with the same field in its URL and its body are refused with `400`. (#914, #1038)
- **The gateway is matched as a whole path segment**, and `role` and `gateway` are reserved as namespace and role names, as they were for mounts. (#916)
- **Every provider strips the method override headers**, so the method policy checked is the one the upstream runs. (#1056)
- **The GitLab gateway refuses requests that rotate or revoke the token it injects, or add a credential for its user**, and `/api/glql`. (#1055)
- **`grant=id_jag` requires client authentication at the IdP.** A source with `client_auth=none` is refused on a write, and a stored one can't mint. (#920)
- **A condition input listed for salting is always salted**, also when its name begins with another listed input's. (#936)
- **A request under way when the server seals is refused once the audit devices are closed.** (#940)
- **A delete under `sys/providers` removes only a provider, and one under `sys/auth` only an auth method.** (#962)
- **`role=` is a filter on paths that declare a `role` field**, `sys/identity/group` and `sys/dev/audit`, and selects no role there. (#986)
- **The mask a read shows is never stored as a secret.** A write that sends it back keeps the stored value, and one with nothing stored behind it is refused; the same holds for an audit device's `hmac_key`. An update naming another `type` or `source` is refused instead of ignored. (#1010, #1013)
- **The API client fails closed.** A request it can't sign is not sent, and a redirect is an error. (#1002)
- **Deleting a credential source revokes what it issued**, for up to 5 seconds, and the answer says how many credentials could not be revoked. (#1061)
- **Revoking the root token removes every root token from storage**, and a storage error is returned. (#1068)
- **Releases are signed.** The checksums, the images and the Helm chart carry keyless cosign signatures and build provenance, and the archives and images an SBOM. `install.sh` checks the checksums, and the signature when cosign v3 or later is installed. A release waits for a reviewer's approval, only the release environment can push images, and an hourly check compares `latest` and `debug` with the newest release. [SECURITY.md](SECURITY.md) says how to verify a release and how to report a vulnerability. (#956, #957, #958, #1076, #1080, #1081, #1082)

### Deprecated

The next release, v0.24.0, removes both.

- **Manual initialization, and the root token it mints.** `warden operator init` still works and warns. Declare a `bootstrap` block, sign in through it, then run `warden operator root-token revoke`. (#1071)
- **The Shamir seal**, which a server uses when its config has no `seal` block. The start and `-validate-config` warn. Declare an auto-unseal `seal` on a new cluster; the seal of an existing cluster can't be changed. (#1071)

### New Features

**No root token**

- **The `bootstrap` block.** The server config declares root's `auto_auth_path`, auth mounts and groups. The active node applies the block each time it takes over, owns what it declares, and takes back what the block drops. The API refuses to change an owned object, or to create one under a declared name. The block is checked before the server starts, and by `warden server -config=… -validate-config`, which reports every finding with its position. (#970, #972, #973, #974, #976, #980, #997)
- **A server with a `bootstrap` block initializes itself**, with no root token and no recovery key, and `sys/init` answers `400` on it. The nodes of a cluster can start together, before the identity provider or the seal is up. (#978, #979)
- **`sys/bootstrap` shows what each declared object came to**, and `sys/bootstrap/apply` runs the block again. Claiming a native identity that a declared group relies on needs `force`. (#975, #977)
- **The `warden-root` role** skips every policy check, for emergencies. Only a group the block declares can grant it, for seven days at most, and only to a credential that proves its key. (#963, #972, #973)
- **`warden operator root-token status` and `revoke`.** Revoking needs `warden-admin` or `warden-root`, so whoever drops the token has shown that another way in works. (#1069)
- **Dev mode mints no root token.** It serves its own identity provider and `warden login` signs you in with no browser, in a container or a script too. `-dev-root-token`, `-dev-tls-spiffe` and `-dev-tls-require-client-cert` are refused. (#987, #988, #991, #992, #993, #994, #995)
- **`warden login` tries a silent sign-in first**, and opens a browser only when the identity provider needs a page. `WARDEN_SESSION_DIR` gives a shell, and what it starts, sign-ins of its own. (#989, #990)
- **A workload registered in a namespace can act in the ones below it.** `X-Warden-Auth-Namespace`, or `WARDEN_AUTH_NAMESPACE` in the CLI, names the ancestor that admits its credential and grants its role. (#968, #969)
- **`file://` and `env://` references** in the `bootstrap` block, the Postgres `connection_url`, and the seals' and the signer's credentials, read and trimmed by Warden. (#970, #985)
- **The Helm chart takes the block** in `bootstrap.hcl` and mounts the files it reads from `bootstrap.files`. The dev profile signs in with a client certificate. (#983, #996)

**Signing in**

- **Tickets bound to a key.** `warden login` makes a key for each sign-in, keeps it in the OS keystore, or in a file with `WARDEN_SESSION_KEYSTORE=file`, and signs every request with it (DPoP, RFC 9449). Audit records `dpop_jkt` and `proof_id`. (#885, #886, #887, #888, #889)
- **`key_proof_only` roles** are granted only to a credential that proves its key: a bound ticket, or a certificate from a TLS handshake with Warden itself. A certificate a proxy passes on, a bearer token and a service token are refused, and discovery doesn't list the role to them. (#892, #893, #894, #895, #980)
- **`mfa_options` on the `oidc` auth method.** `require` holds every sign-in to facts the identity provider verified, such as its `acr`, and `reauthenticate_after` bounds its age. Warden asks the identity provider for both, checks the answer, and checks tickets already issued from the next request. (#951, #952, #953)
- **Refusals say what to do.** The server's log names the check a ticket failed, and the CLI says when to sign in again, and when `-force` is needed. (#954, #1084)
- **`warden whoami`**, and `sys/introspect/self` behind it, tells a caller who it is, which namespace it belongs to, and whether it holds a role. (#1005)

**Policies**

- **Conditions cost less.** CEL moves to `cel.dev/cel-go` v0.33, and a condition does its constant work once, when it is built: an `in` over a constant list is a set lookup, and a constant `matches` pattern is compiled once. (#905, #906)

**Entities upstream**

- **`warden_entity`** as a `subject_token_source` or `actor_token_source`: Warden asserts the entity that claims the caller's native identity, as `wfe:<namespace ID>:<entity ID>`. An agent is one subject upstream, whichever of its identities it presents. (#944, #945)
- **`{{agent.entity_id}}`** in credential templates, and cached credentials kept apart by entity. (#943)
- **An auth mount's accessor says it is one**: `auth_<type>_<hex>` for new mounts. Existing accessors are kept. (#948)

**Providers and credentials**

- **Google Workspace: the `gws` provider.** Gmail, Drive, Calendar, Docs, Sheets, Chat, the Admin SDK and more, as the verified user, through domain-wide delegation with no service account key: `mint_method=delegated_access_token` on a federated `gcp` source. (#909, #910, #911, #912, #913)
- **Fine-grained GitLab tokens.** `mint_method=personal_access_token` creates a token for the source's own user with only the permissions, projects and groups the spec names. `user_personal_access_token` and `impersonation_token` create one for the verified user of the request. (#1062, #1063, #1064, #1065)
- **The GitLab gateway forwards `team%2Fproject` as sent** (`preserve_escaped_path`, on for new mounts), rewrites paging links onto itself (`rewrite_links`), and takes one GraphQL request shape, so a policy can allow named queries. This began as the first contribution from outside the project, by [superbiche](https://github.com/superbiche). (#1037)
- **`grant=id_jag` follows draft -06.** The scope and resources go to the IdP, every retry redeems a new ID-JAG, and the subject is sent as an ID token unless the spec names another type. The resource server can have a client of its own (`resource_client_auth` and the `resource_client_*` keys), a public one included, which the AWS MCP Server needs. Audit names the scope and the ID-JAG. (#918, #919, #921, #922, #923, #925, #1019)
- **Audit says which mount verified a user** (`auth.user.mount_accessor`), and names the GitLab user a token acts for. (#1066)

**Storage**

- **`storage "pebbledb"`** keeps a single node's data in a local directory, with no database server and no HA. The Helm chart installs one pod on it with `storage.type: pebbledb`. (#1045, #1049, #1053)
- **Every storage passes the same tests**: the SDK's suites, and random operations and transactions compared across storages, through core's own layers. (#1044, #1046, #1047, #1048, #1050)

**API, CLI and the Go client**

- **The Go client is a module of its own**, `github.com/stephnangue/warden/api`, with the DPoP code and the CLI's saved sign-ins, and can be built from its `Config` alone. It gains typed calls for skills, the OIDC issuer, protected-resource metadata and check-and-set policy writes. (#1000, #1001, #1003, #1004, #1016, #1018, #1027)
- **Responses carry warnings.** A field an endpoint ignored is named in the answer, and the CLI prints it on stderr. (#1012, #1021)
- **`warden auth tune`** changes an auth mount's description in place. (#1014)
- **Reads say more.** A source or spec names the keys its rotation rewrites (`rotation_managed`), a trust domain the digests of the bundles written, and enabling a mount or a device returns its accessor. `warden cred source types` and `warden cred spec types` show which config keys a read masks. (#1015, #1022, #1028, #1031)

**Performance**

- **Auditing a gateway request takes about 2.3 µs and no allocation**, down from 12.5 µs and 46: entries are encoded without reflection, redacted as they are written, salted with a pooled hash, and flushed in one write outside the lock that accepts them. What a device writes is unchanged. (#926, #928, #930, #931, #932, #934, #935)
- **A namespace costs about 14 KB of memory**, down from 87 to 133 KB: all of them share one system backend. (#949)
- **A ticket sign-in registers no expiry timer.** (#1035)

### Fixed

- **One failing audit device no longer refuses requests that another recorded.** The server log says when a device starts to fail and when it recovers. (#929)
- **Audit devices close, rotate and fail cleanly.** A seal writes out what they hold, a failed rotation no longer stops a file device for good, a file that can't be written no longer takes unbounded memory, and a device is never left half enabled. A device enabled with `"enabled": false`, which locked the server out, is refused, and a stored one is loaded enabled. (#927, #933, #937, #938, #939)
- **The server log says when a file audit device drops entries**, because its file can't be written, and how many are missing once the file works again. (#933, #1094)
- **Disabling an audit device no longer fails a request under way.** (#1079)
- **Two nodes can't initialize one storage at the same time**, and a node no longer unseals while another is still initializing. (#980)
- **Stored keys are re-encrypted after the seal's key changes**, also on a cluster with no recovery key. (#984)
- **The Postgres backend reads `ha_table`**, and names its constraints after their table, so two can share a schema. (#961)
- **Postgres storage**: a list takes its prefix literally and reports a failure partway, a refused commit is rolled back, and `ha_enabled` takes any boolean. (#1042, #1043)
- **`storage "inmem_ha"` starts**, and a new namespace's mounts are stored together or not at all. (#1040, #1041)
- **GitLab**: an `access_level` given as a word is honored, where it always minted `developer`; a token create is not sent twice; and a rotated source token outlasts the next rotation. (#1054, #1057, #1058)
- **Numbers in a JSON config keep their digits**: a `project_id` of `1000000` was stored as `1e+06`. (#1059)
- **An identity provider that can't be reached answers `502`** on an `oidc` or `jwt` config write, and `sys/auth` reads mask a mount's secrets. (#971)
- **Namespace and mount writes answer what happened.** Creating a namespace that exists is `409` and no longer clears its metadata, updating one that doesn't exist is `404`, bad requests are `4xx` instead of `500`, a delete says whether there was anything to delete, and a request inside a namespace being created or deleted is `409`. (#1020, #1025, #1026, #1036)
- **A skill update can clear a field**, and two updates at once no longer lose one. (#1023)
- **Reads return public certificates** instead of a mask: `ca_data`, and a cert mount's `trusted_ca_pem`. (#971, #1029)
- **A trust domain's refresh no longer undoes a write or delete** made while it fetched. (#1030)
- **`warden write` uses its arguments before stdin**, so it no longer hangs in a script, and `-json` enables take the type from `TYPE`. (#903, #1024)
- **A seal or step-down waits for a namespace deletion under way.** (#902)
- **Two data races**, in protected-resource metadata and in rotation. (#1009, #1011)
- **`install.sh` finds the latest version without GitHub's rate-limited API.** (#1085)
- **The playground bank's refusals keep their text.** (#1073)

### Dependencies

- **Go** 1.26.7 → 1.27.3, **cel-go** 0.30.0 → 0.33.4 under its new path, `cel.dev/cel-go`, **OpenBao SDK** 2.6.2 → 2.7.1, **go-kms-wrapping** 2.8.0 → 2.9.0, **MCP go-sdk** 1.8.0 → 1.9.0, **go-jose** 4.1.6 → 4.1.9, with v3 gone from `go.mod`, **pgx** 5.10.0 → 5.13.0, and grouped minor and patch bumps. (#891, #905, #908, #917, #947, #982, #1075, #1077)
- **Site**: Astro 7 and Starlight 0.41, which need Node 22.23.4 or later, and fast-xml-parser 5.12.1. (#514, #1008)
- **Docs, site and test tooling.** (#876, #877, #878, #879, #880, #881, #882, #904, #950, #960, #1032, #1052, #1083)

### Upgrade notes

- **Check `ha_table` before a rolling upgrade on Postgres.** It was ignored, and every cluster locked in `warden_ha_locks`. If your config sets another name, remove it first, or stop every node before starting any on v0.23.0: old and new nodes would lock in different tables, and two would be active. (#961)
- **Check `ha_enabled`.** A value such as `"1"` or `"True"` used to leave HA off and now turns it on, and one that isn't a boolean stops the start. (#1042)
- **Upgrade every standby before the active node steps down.** `auto_auth_path` moves once, when the first upgraded node takes over, and a v0.22.0 node can't read it in its new place. To go back to v0.22.0, write it into each namespace's `custom_metadata` again. (#966)
- **Finish the rollout before you set `mfa_options` or `key_proof_only`.** A v0.22.0 node drops them when it writes the mount or the role. (#893, #952)
- **Upgrade the CLI first**, since it can sign in to a v0.22.0 server. After the upgrade, operators run `warden login -force` once: plain `warden login` keeps a ticket from before, which the operator roles refuse. (#888, #963, #1084)
- **Change policies after the upgrade, not before.** v0.22.0 drops a deny's condition, so a deny written with its exception refuses everything there. (#898)
- **On an existing cluster, give the `bootstrap` block a mount path of its own.** It never takes over a mount made through the API: it reports a conflict, and applies nothing that depends on that mount. Sign in there with `warden login -path=<mount>`, then revoke the root token. (#974, #1069)
- **A cluster on the Shamir seal needs a new cluster**, with an auto-unseal `seal`, before v0.24.0. (#1071)
- **Seal credentials are read more strictly.** For the fields Warden resolves, a relative `file://` path, an empty variable and an empty file stop the start. (#985)
- **`grant=id_jag` sources**: set a client authentication, and a resource client where the IdP client uses a secret. An `agent_identity` subject goes out as an ID token, so the IdP must accept it as one. (#920, #921, #922)
- **GitLab**: a spec that names its `access_level` by word gets that level from its next mint on. A rotated source token now always expires. On every mount, `/api/graphql` takes only a JSON `POST` with a string `query`, and a `POST` body needs a `Content-Type`. Existing mounts forward decoded paths until you set `preserve_escaped_path`; check their policies first, since a project is then reachable by path as well as by ID. (#1037, #1054, #1056, #1058)
- **A number stored as `1e+06` stays so** until its source, spec or namespace is written again. (#1059)
- **`warden whoami` is refused in existing namespaces** until you grant read on `sys/introspect/self` in `default-cbp`. (#1005)
- **Seeded skills are not refreshed on existing clusters.** Update one with `warden skill update <name> -body-file <file>`.
- **A policy written on v0.23.0 may not load on v0.22.0**, which accepts fewer conditions. (#905)
- **The Helm chart is 0.4.0.** It reads the Postgres URL and the transit token through `file://` references, so it needs a v0.23.0 image. (#983)
- **In the Go client**, `Sys().ClaimAlias` takes `force`, and an empty `UpdateNamespaceInput.CustomMetadata` clears the metadata. (#980, #1021)
- Work through [Upgrading from v0.22.0](https://wardengateway.com/upgrade/from-v0-22/) before rolling out the binary.

## [v0.22.0] — 2026-11-06

### Breaking Changes

- **Auth roles are removed; roles are granted per request by groups.** A role lives in the namespace at `sys/roles/<name>`, and a group at `sys/identity/group/<name>` grants it to the callers whose verified facts match its rules. A login admits a credential and takes no `role`. Every operation under `auth/<mount>/role/` answers `410 Gone`, and the CLI exits 11. An auth mount write carrying `default_role`, `groups_claim`, `group_policy_prefix`, `metadata_claims`, `metadata_mappings` or `token_type` is refused, and a stored one is ignored with a warning; the provider key `user_auth_role` is removed. A request that selects no role gets `400`, and one with no credential `401`. Export your auth roles before upgrading, and recreate each as a namespace role and a virtual group with one rule per mount it was bound to, naming the claims it matched as mount `facts`. (#795, #796, #797, #798, #799, #800, #801, #802, #803, #804, #805, #810)
- **Agent jwt and spiffe mounts require `bound_audiences`, and `max_age` is a mount setting.** Credential age is bounded per mount on jwt, kubernetes and spiffe (JWT-SVIDs only), no longer per role. A spiffe mount without `bound_audiences` refuses every JWT-SVID while still admitting X.509-SVIDs, and any config write to an agent mount must set them. A human mount is refused on the agent leg. The user leg's audience is bound by the user mount's `bound_audiences`, else by the protected resource's identifier, else refused. Set `bound_audiences`, and `max_age` where a role carried one, on each mount. (#797, #800, #805)
- **Token types are named by what they carry.** `identity_token` (IDs `wdi_`) replaces `jwt_role`, `cert_role`, `kubernetes_role`, `spiffe_role` and the `transparent` display name, and `service_token` (values `wds.`, IDs `wds_`) replaces `warden_token`, in audit and in CEL `agent.token_type`. A `cws.` token no auth mount issued, such as the root token, resolves until it expires or is revoked. Any token a v0.21.0 auth mount issued is refused, so agents log in again. The `api/auth/jwt` and `api/auth/cert` client packages are removed, and a login's audit result no longer carries `role_name` or `credential_spec`. Update audit queries and CEL conditions that name the old types. (#810)
- **Reserved names.** `default` and every `default-*` name are reserved in both policy types, and role names starting `warden-`, in any case. A policy an earlier release stored under a reserved name can still be read and deleted, but is given to no request. Rename such policies, and give any auth role starting `warden-` another name when you convert it. (#818, #870)
- **Discovery runs through the request path.** `/v1/sys/mcp` and `sys/introspect/roles` are authorized by the namespace's built-in policies and audited. Every `sys/mcp` call except the session lifecycle, `tools/list`, `resources/templates/list`, `logging/setLevel` and `subscriptions/listen` needs a credential: with none admitted the answer is HTTP `401`, or `503` when none was admitted and a mount could not decide, which replaces the `200` with warnings. A batch of more than 50 messages is refused, and discovery streams end after one minute. Present the agent's credential on every discovery call, and keep `default-cbp` and `default-mcp` granting the discovery paths if you edit them. (#810, #819, #820)
- **The MCP `resources` family covers `skills/get` and `resources/directory/read`.** Both are gated by URI as `resources/read` is, and `skills/list` and directory listings are pruned to what the caller could fetch. A contract with `methods { allowed = ["*"] }` and no `resources` block now refuses them; add a `resources` grant such as `["skill://*"]`. An `Mcp-Name` header that disagrees with the body is a `header_mismatch` on every method that names something. (#774, #775)
- **gcp and azure forward only to `allowed_host_suffixes`, and azure refuses Graph `$batch`.** A host outside the mount's list gets `403` before a token is attached; the defaults are `.googleapis.com` and the public Azure endpoints Warden fronts. A Graph `$batch` through the azure provider gets `400`. Add sovereign clouds, Azure Monitor, Azure DevOps or custom domains to `allowed_host_suffixes`, and send batched Graph calls one by one or move them to the msgraph provider. (#754, #761)
- **Policy names and request paths have one spelling.** A policy name that is not canonical, such as `Admin`, gets `400` on the policy endpoints. A percent-encoded `.`, `..` or empty path segment gets `400`, and `X-Warden-Role` must be a valid role name. The upstream receives exactly the path the request was authorized on, so a double-encoded `%252F` no longer reaches it as `%2F`. Write policy names in lowercase and send paths unencoded. (#812, #813, #814)
- **Credential sources are held to their own config.** An `hvault` source's client is built from its config alone: an edit must set `auth_method`, and an `http://` `vault_address` needs `tls_skip_verify`. A user principal beginning `wid:` is refused with `403`. Providers strip Kubernetes `Impersonate-*`, Elastic `es-security-runas-user` and Warden routing headers before forwarding. A spec or source edit reaches live sessions on their next request, and an edit that would break a `secret_spec` reference is refused, naming the consumer. Set `auth_method` on every `hvault` source before its next edit. (#777, #778, #779, #790, #791)
- **Audit has a floor.** Request headers and bodies are no longer fields of an audit entry. An operator's `salt_fields` extends the default salting instead of replacing it, so a custom `omit_fields` can no longer expose headers or bodies, a device without an HMAC key omits its salt paths, and `response.upstream_url` query values read `[redacted]`. A salt or omit path that matches no field is refused at enable; a stored device loads without it, with a warning. Remove unknown paths from audit device configs. (#824)
- **Nested namespaces written through an ancestor were misplaced.** Before this release, creating, updating or deleting `acme/dev` from root stored its record in root's view, and a reload could then fail or bring a deleted namespace back. No repair ships: recreate the namespaces created, updated or deleted that way. A namespace path with an empty, `.` or `..` segment gets `400`, and one whose parent does not exist `400` instead of `500`. (#864)
- **Mixed-version clusters and cache capacity.** A v0.21.0 node cannot decode a `PS256` signing capability a v0.22.0 node minted, and knows nothing of namespace roles, groups or entities, so finish upgrading every node before writing them. At the default 100 MiB the token cache holds about 113,000 service tokens, against about 409,000 at the old flat cost that undercounted them; raise `token_cache_megabytes` on busy nodes. (#766, #851, #853)

### Security

- **Policy names and request paths are canonical**, which closes two inherited upstream policy advisories: a policy is stored, cached and attached under one spelling, and a gateway forwards exactly the path it authorized. (#812, #813, #814)
- **The SigV4 gateways keep the upstream on an AWS host**, whatever region, service or access-point ARN the client signs. (#753)
- **gcp and azure carry a token only to allowed hosts.** (#754)
- **Graph `$batch` is refused** on the azure and msgraph providers, since path policy never sees the requests inside it. (#760, #761)
- **Every stored secret is masked** on a spec or source read, list and keyless plan, including an inline AWS secret key. (#755)
- **An `hvault` source never inherits the server process's environment**, so no source can send the server's own token or TLS settings to an address its writer chose. (#778)
- **`sys/step-down` requires root or sudo**, is audited, and is refused in namespaces. It was served to any caller. (#816)
- **No credential reaches an audit entry or log in clear.** Headers and bodies are out of audit entries, issued credentials are always salted, and a failed token generation no longer logs the login credential. (#780, #824)
- **The `wid:` subject prefix is reserved for agents.** (#777)
- **Kubernetes impersonation, Elastic run-as and Warden routing headers are stripped** before an upstream sees them. (#779)
- **Discovery is authorized and audited**, and a test fails the build if a `/v1/` route bypasses the request path. (#819, #820, #821)
- **Skills on MCP gateways are gated by URI.** (#774, #775)

### New Features

**Agent identity and governance**

- **Native identities.** Every admission carries the native identity its mount verified — a JWT `sub`, a certificate name, a service account, a SPIFFE ID — chosen per mount with `alias_name_source`. Audit records it with the admitting mount (`mount_accessor`, `alias_name`, `entity_kind`). (#829)
- **Entities in the identity store.** An entity claims an agent's native identities across mounts, and carries a description, a profile and a state (`active`, `suspended`, `retired`). `warden identity entity` and `warden identity alias` manage them, `entity lookup` finds the entity behind a native identity, and `entity list -ungoverned` shows the agents nobody answers for. Entities are optional. (#830, #831, #832, #833)
- **Sponsors.** An entity's sponsor is a virtual group of humans who accepted it, and an entity with an accepted sponsor and a description is governed. Sponsor members read, suspend and hand over their agents with `warden identity sponsor`, holding no Warden role, through the built-in `default-sponsor` policy; audit records `sponsored_by`. (#855, #856, #857)
- **Observe, then deny.** `sys/identity/config` sets `unknown_aliases`. Under the default, `observe`, every agent request records in `auth.identity_status` why `deny` would refuse it. `deny` refuses unclaimed and ungoverned agents, except on `exempt_mounts`. A suspended or retired entity is refused in every mode. A write that would lock its writer out needs `force`. CEL reads `agent.entity.*` and `agent.alias`, and audit records `entity_id`, `entity_name` and `governed_by`. (#859)
- **Static groups.** A static group lists entities, each with an optional `until`. Once an entity claims a native identity, that caller holds only the roles its entity's static groups grant, and only while the entity is governed and active. (#860)
- **`governed_only` roles** are granted only through a static group listing a governed, active entity, never by a virtual group. (#861, #862)

**Roles granted per request**

- **Namespace roles and virtual groups.** `warden role create|read|update|delete|list` manage roles at `sys/roles/<name>`. `warden identity group` manages virtual groups, whose rules match a mount's verified facts with `*` and `**` globs and an optional `valid_until`, and `warden identity usage` shows the caps. A role or group edit applies to the next request. (#801, #802, #803, #804, #805)
- **Mounts name the facts they verify.** jwt, kubernetes, cert and spiffe mounts take `entity_kind` and `facts`, a claim or JSON pointer mapped to a fact name. (#795, #796, #797, #798, #799, #800)
- **Group writes name their type**, `virtual` or `static`, so one condition on `request.data.type` separates who manages each. (#827, #828)
- **Audit records the grant** (`role_granted_by`, `role_group_type`, `role_denied_reason`, `groups`), and CEL reads `agent.groups`. (#803, #860)

**Human operators**

- **The `oidc` auth method** signs people in with the authorization code flow and PKCE, authenticating to the IdP with a client secret, none, or `private_key_jwt`. Sessions last `session_ttl`, 1 hour by default and 8 at most. (#842)
- **Ticket tokens** (`wdt.`) carry the verified identity and its facts, sealed and never stored, with no role: the role is chosen per request and granted by groups over the IdP's claims. A ticket cannot be revoked before it expires; disabling its mount ends it. People are not entities. (#840, #841)
- **`warden login`, `warden role use`, `warden logout` and `warden print token`.** The CLI keeps one session per address and namespace, and a child namespace falls back to its parent's. (#843, #844)

**Built-in operator roles**

- **`warden-admin`, `warden-provider-admin`, `warden-security-admin` and `warden-viewer`**, defined in code and granted by groups. Each is compiled in the token's namespace, so it reaches that namespace and those below it, and none ever reaches a data plane. Role reads, `warden role list -all` and discovery show them. (#865, #868, #870, #871, #872)
- **`enable_builtin_roles`.** Root always has the built-in roles; any other namespace has them when its parent turns them on. Turning them off is refused while a group grants one. (#869)
- **`request.data_plane`** in CEL tells a provider's gateway and access paths from its control paths. (#866)

**Discovery under policy**

- **Built-in `default-cbp` and `default-mcp` policies** in every namespace grant the discovery paths. They can be edited, never deleted; emptying one withdraws its grants. (#818)
- **Identity paths** authorize on the credential the caller presents, before any role. `/v1/<namespace>/sys/mcp` works by path, and audit records `auth.discovery`. (#819, #820, #821)
- **A role write warns when agents cannot find the role**: its `provider_path` leads to no auth mount through an `auto_auth_path`, and the namespace sets none. The role still works, and a person's ticket still lists it. (#874)
- **Policy compilation is about 2.7 times cheaper**, and a CEL condition converts request strings and strips its source once. (#822, #867)

**Microsoft 365 and Entra**

- **The `msgraph` provider** covers every Graph workload, acts as the user or the app, rewrites paging links back to the gateway (`rewrite_links`), and answers in Graph's error shape. (#760, #762, #763)
- **Entra on-behalf-of.** `mint_method=on_behalf_of` on `azure_bearer_token` exchanges the user's Entra token for a delegated token, keyless over a federated credential or with the source's secret. Entra's refusals the user can fix answer `401` with the challenge MSAL expects, and Entra's refresh token is discarded. (#757, #758, #759)
- **Azure certificate authentication.** `auth_method=certificate` proves the app with a PS256 assertion naming the certificate by `x5t#S256`; the key is local or held in a KMS through a `transit_signer` spec with `signing_alg=PS256`. Source reads show `certificate_info`. (#766, #767, #768, #769)

**Credentials and providers**

- **oauth2 client authentication**: `client_secret_basic`, `private_key_jwt` and `kms_private_key_jwt` beside `client_secret_post`, and `client_assertion_aud=issuer` on oauth2 and token_exchange, over one shared signing and client-authentication path. (#743, #745, #747, #748, #749)
- **Bedrock Runtime calls go through the aws gateway**, and a provider's mount `timeout`, no longer a fixed 20 or 120 seconds, bounds the wait for response headers. (#751, #752)

**Performance and sizing**

- **One pool of copy buffers** for every proxied response. (#825)
- **Caches sized by what they hold**, with `token_cache_megabytes` (default 100) and `credential_cache_megabytes` (default 64). (#850, #851, #852, #853)

### Fixed

- **The chained-secret cache holds the 10,000 secrets it documents**; it held 175. (#850)
- **An `rds_iam_token` spec refuses `role_arn`.** The mint signs with the source's own credentials and never assumed the role, though the field was described as cross-account access. A spec write naming it is refused; a stored spec mints as before, and an edit clears it with `role_arn=""`.
- **An audit entry's `error` reads as the failure's message.** A refused request recorded the text of the list it was gathered in (`1 error occurred:\n\t* permission denied\n\n`); it now records `permission denied`, several messages joined with `; `, as the HTTP response already did. Update log queries that matched the old text.
- **A transit seal configured in HCL works.** In every release up to v0.21.0 its `key_name` reached the seal under the wrong name, so it failed unless set through the environment. The same bug lost `region` (awskms, gcpckms, alicloudkms), `endpoint` (awskms, kmip), azurekeyvault's `key_name` and ocikms's `key_id`, and Azure's `resource` is now a string. (#772)
- **The `pkcs11` seal, which no release supported, is removed.** A `seal "pkcs11"` stanza fails with an error pointing to the transit seal over an HSM-backed key. (#771)
- **The root token is recognised after a restart**, so revoking or replacing it takes effect. (#794)
- **Access backends authenticate agents implicitly**, and concurrent first calls for different grants no longer mint each other's credential. (#793)
- **Credential lifetimes are bounded in one place.** `max_ttl` caps every credential, oauth2 and token_exchange take `default_token_ttl` when a response has no `expires_in`, and every lease is registered for the span it is served and revoked once. (#788, #789)
- **A create is never replayed** after an ambiguous failure, one slow upstream no longer stalls every source's mints while its driver is built, and one caller's cancellation or a driver's panic no longer fails every caller waiting on the same mint. (#782, #783, #784, #785, #848)
- **A bearer minted with a signing capability lives by its own `expires_in`**, not the capability's, and every retry signs a fresh client assertion. (#744, #746)
- **The playground tour pastes whole** and starts the agent from the playground directory. (#741, #742)
- **Docs and test tooling:** the v0.21.0 site, the httpproxy provider README, `get_leader.sh`, and core tests that release their caches. (#739, #765, #817, #846)

### Dependencies

- **go-jose** 4.1.4 → 4.1.6 (#836), **grpc** 1.83.1 → 1.83.2 (#837), **chi** 5.3.2 → 5.4.0 (#835).

### Upgrade notes

- **Export your auth roles before upgrading**, with `warden list auth/<mount>/role` and `warden read auth/<mount>/role/<name>`: after the upgrade those paths answer `410`. Each becomes a `warden role create` with its policies and credential spec, and a `warden identity group create` with one rule per mount, with the claims it matched named as that mount's `facts`. (#805, #810)
- **Agents holding v0.21.0 login tokens log in again.** (#810)
- **The seeded `troubleshooting` skill is not refreshed on existing clusters.** Foundation skills are seeded once, and deleting one does not seed it again. Update it from the shipped text with `warden skill update troubleshooting -body-file <file>`, the file holding the skill's body without its frontmatter; the same holds for provider skills seeded before the upgrade, such as `aws`. (#752)
- **Recreate nested namespaces** created, updated or deleted through an ancestor. (#864)
- **Rotate `cws.` service tokens.** They resolve until they expire or are revoked, and every new token is `wds.`. (#810)
- **On an access path whose provider has `auto_auth_path`, operators send `X-Warden-Token`**, not `Authorization: Bearer`. (#793)
- **A mount `timeout` of zero is refused on write**; a stored one keeps the default, with a warning. (#751)
- Work through [Upgrading from v0.21.0](https://wardengateway.com/upgrade/from-v0-21/) before rolling out the binary.

## [v0.21.0] — 2026-10-05

### Breaking Changes

- **The `default` assertion profile is now an RFC 8693 delegation token.** With no user disclosed, the top level is the agent: the composite `sub` is byte-identical to before, so agent trusts keep matching, alongside `warden_role` and opt-in `warden_metadata`. When a spec discloses a user, the top level becomes the **user** — the IdP's raw `sub`, `warden_namespace`, `warden_role`, `warden_metadata` — and the agent moves into `act`. `warden_sub`, `warden_auth_mount`, `warden_user` and the agent-level `warden_namespace` are gone. Rewrite any verifier that reads them (a Vault JWT role's `claim_mappings`, a GCP attribute condition, a CEL rule) and bind `warden_namespace` beside the user `sub` on delegation specs. (#693)
- **`get_skill` is removed; agents read skills with `read_skill(uri)`.** Roles on the jwt, cert, kubernetes and spiffe auth methods carry structured `skill` and `provider_path` fields, and `list_roles` returns each role's `provider`, a `skill://<name>/SKILL.md` URI and the `url` to call. The convention of writing `(skill: …, url: …)` into a role's description is retired: **backfill `provider_path` on existing roles**, or they are listed with no `url` and no `skill`. (#709)
- **Skill reads on the discovery server are identity-bound.** An agent sees only the skills reachable from the roles it can assume. The `sys/skills` API and `warden skill` are unchanged. (#710)
- **Skill names follow the Agent Skills rule** — lowercase letters, digits and single hyphens. Every stored skill whose name carries an underscore is renamed once at unseal, hyphens for underscores — the built-in `mcp_aws` and `ansible_tower` become `mcp-aws` and `ansible-tower` — and `requires` entries follow. A rename that would collide or still be invalid is left in place and logged. Provider type names are unchanged. Update anything that names a skill with `_`. (#708)
- **MCP refusals are JSON-RPC errors.** Warden answers a refused MCP call with code `-32090`, echoing the call's id, so the client's session survives it. The former top-level `error` / `error_description` move under `error.data`; the `403` and the `WWW-Authenticate` challenge are unchanged. (#722)
- **Azure `key_vault_secret` specs fail every mint.** Move them to `mint_method=secret_read`. `azure_db_iam_token`, `scopes` and non-UUID `client_id` / `tenant_id` are refused at write. (#675, #677)
- **GitHub's singular `repository` key is refused**, on write and at mint; use `repositories`. A stored `permissions` value, which was silently ignored, is now enforced. (#735)
- **New AWS federated specs default to `assertion_profile=aws`**, which carries the role and metadata as session tags and needs `sts:TagSession` in the role's trust policy; **new Azure federated specs default to `minimal`**. Existing specs keep `default`. Opt out with `assertion_profile=default`. (#657, #676)
- **AWS and Alibaba Cloud config writes merge.** A key left out of a write keeps its value; to reset one, name it. (#674)

### Security

- **Azure Key Vault URL injection closed**, and rotation no longer deletes live secrets. (#675)
- **MCP policy is enforced on every POST** to an MCP mount, whatever its `Content-Type`. A POST body that is not JSON-RPC is refused. (#721)

### New Features

**A playground to try Warden in minutes**

- **`warden server -dev-playground`** starts a dev server with its own identity provider, a protected bank with MCP and REST faces, and GitHub's MCP server waiting for a PAT — no IdP to stand up and no upstream keys to hold. (#717, #718)
- **`warden dev jwt`, `warden dev scenarios` and `warden dev audit`** mint identities, print the nine-scenario tour, and read the audit log. (#719, #725, #726, #727)
- **The tour is written out for Claude Code, Codex, Cursor, Gemini CLI, opencode, VS Code** or any MCP client, with `warden dev scenarios -client` or `WARDEN_DEV_CLIENT`, and on the new Getting started page. The agent runs in a terminal tab of its own, away from the root token. (#733)

**Discovery and skills**

- **Structured role fields** `skill` and `provider_path`, and `list_roles` with a resolved `provider`, `skill` URI and `url`. (#709)
- **The MCP Skills extension** on the discovery server: `skills/list`, `skills/get`, and `skill://` resources. (#710)
- **`read_skill` carries the SKILL.md as `markdown`** in its structured output, for clients that read only structured results. (#723)

**Keyless credentials**

- **Anthropic and OpenAI federate.** Keyless `anthropic` and `openai` sources exchange a Warden assertion for a short-lived token through workload identity federation; the providers accept the bearer. (#652, #695, #696)
- **A keyless `cloudflare` source** for `cloudflare_keys`, chained from your secret store through `secret_spec`. (#691)
- **Azure Key Vault is a chaining producer** (`mint_method=secret_read`). A chained consumer now expires with the secret it was minted from. (#677)
- **`assertion_profile`** selects the claim shape of the minted assertion per spec — `default`, `minimal` or `aws` — and **`assertion_ttl`** requests a shorter lifetime, capped by the issuer. (#656, #657, #676)
- **`keyless_enforcement_level`** (`off`, `warn`, `enforce`; default `warn`) gates writes that would leave a secret stored in Warden. Sources and specs report what they store as `stored_secrets`, and **`warden cred source|spec keyless-plan`** describes the keyless replacement for one. (#686, #687, #690)
- **`token_exchange` sources can be public clients** (`client_auth=none`). (#714)
- **GitHub App tokens can be scoped** with `repositories` and `permissions`. (#735)

**The gateway answers in the upstream's own shape**

- **Warden's own failures are rendered as the upstream would render them**: each AWS service's protocol, and OpenAI's and Anthropic's error bodies, with a `Warden:` message prefix — and, on OpenAI, `warden_`-prefixed codes. (#659, #660, #661, #699, #706, #707)
- **A mount timeout answers `504`**, not an empty `200`. (#662)

**Providers and policy**

- **Anthropic**: the workspace a credential acts in, `anthropic-version` and `anthropic-beta` governed from mount config, and attribution to the user's upstream profile. (#648, #649, #650)
- **Policy can read request bodies on `rest` mounts** (`parse_request_body`), and body parsing follows the mount's `max_body_size` and recognises every JSON media type. (#715, #716)
- **The audit log records the user's namespace, role and act chain**, and every actor's issuer. (#694)

**Docker**

- **`-dev-listen-address`, `-dev-tls-cert-dir` and `-dev-tls-san`**, and an image whose volumes need no `chown`. Dev mode in the image listens on every container interface. (#705)

### Fixed

- **A credential mint the upstream refuses answers `403`**, not `500`; an unreachable upstream answers `503`. (#667)
- **A config write takes effect only once it is saved**, across providers and auth methods; a refused write changes nothing. Vault, Azure and GCP config must carry `auto_auth_path` in the same write. (#668, #669, #670, #671)
- **Forwarding headers are trusted only from `trusted_proxies`** — `X-Forwarded-For`, `X-Real-IP` and `X-Request-Id`, not only the forwarded client certificate. (#666)
- **Rotation activations no longer revert operator edits or orphan keys**; a concurrent update answers `409`. (#688)
- **Source drivers are rebuilt after a node steps down.** (#689)
- **A forwarded request keeps its request id** on the active node. (#665)
- **Federated Anthropic and GCP tokens record who they were minted for.** (#698)
- **Each credential client gets its own pooled transport.** Deleting one source no longer drops another's connections. (#684)
- **`mcp_aws` closes the idle connections of a replaced transport**, and a SPIFFE login is judged against one snapshot of the config. (#672, #673)
- **App installation-token mints no longer wait on one another.** (#735)

### Upgrade notes

- **Behind a load balancer, list it in `trusted_proxies`**, or client IPs resolve to the balancer — which IP-bound tokens and `request.client_ip` conditions see. (#666)
- **Sources with `ca_data` or `tls_skip_verify`, and Kubernetes auth with a CA certificate, now honour `HTTPS_PROXY` / `NO_PROXY`** and may negotiate HTTP/2. Add internal hosts to `NO_PROXY`. (#684)
- **Every write that leaves a secret stored in Warden now warns**, since `keyless_enforcement_level` defaults to `warn`. (#687)
- **Dev mode in the Docker image listens on `0.0.0.0:8400`**, so other containers on its network can reach it. Publish it as `-p 127.0.0.1:8400:8400`, or opt out with `-dev-listen-address=127.0.0.1:8400`. (#705)
- **`application/jsonl` bodies are no longer parsed** for policy. (#716)

## [v0.20.0] — 2026-09-13

### Breaking Changes

- **The CEL `token` namespace is renamed to `agent`.** Policy conditions now describe two principals — `agent` (the workload) and `user` (the person it acts for) — so the namespace is named for the one it means. Six fields carry over unchanged; three take a `token_` prefix because they describe the credential rather than the principal: `token.type` → `agent.token_type`, `token.ttl_seconds` → `agent.token_ttl_seconds`, `token.expires_at` → `agent.token_expires_at`. **There is no alias.** A condition referencing `token` fails to compile with a directed error naming the replacement, both at write and at load — and because a stored policy is re-parsed on every read, a policy carrying `token.*` **cannot be read back after the upgrade**. Export your policy texts first (`warden policy list -o text`, `warden policy read -o table`). Audit `salt_fields` selectors move too, and this one is quiet: a stale selector does not error, it simply stops matching, and the value it was protecting **begins logging in clear**. (#624)

- **Dual-token extraction; `user_token_header` retired.** `Backend.ExtractToken` becomes `ExtractTokens(r, userLeg)`, and a mount with `user_auth_path` now carries two credentials. The legs are the other way round from before: `Authorization` carries the **user**, and the agent presents a client certificate or the new **`X-Warden-Agent-Token`** header. Consequences to check on upgrade: an agent that sent its own token in `Authorization` under an ambient client certificate on such a mount now resolves to the **certificate** identity; `X-Warden-Token` and `Authorization` together on a protected-resource mount is a `400`; and `user_auth_path` is read from the **mount only**, no longer from namespace metadata, so a deployment that set it at namespace level must re-set it per mount. A persisted `user_token_header` loads with a warning and is ignored. (#487)

- **MCP rules move out of capability policies into a first-class policy type.** MCP authorization lives at `sys/policies/mcp/<name>`, written with `warden policy write -type mcp`. An `mcp { }` block nested inside a capability policy's `path` stanza is **rejected at parse**, with an error naming the new location. The grammar moved from `allowed_*` / `denied_*` keys to family blocks (`methods`, `tools`, `resources`, `prompts`), each taking `allowed` / `denied`, and `allowed_params` / `denied_params` are removed — express argument constraints as a CEL `condition` over `call.args`. Effective access is the **intersection**: a request must be granted by a capability policy and permitted by every MCP policy in scope, which an MCP policy can only narrow. Policy names are unique across both types, and an MCP policy comes into scope the same way as any other — by being named in the role's `token_policies`. (#584, #585, #586)

- **MCP traffic with no MCP policy in scope is denied.** Previously it passed unrestricted; it now fails closed with `no_mcp_policy`. Any mount meant to stay open needs an explicit wildcard MCP policy. The session-lifecycle methods `initialize`, `ping`, `notifications/*` and `server/discover` stay exempt so the handshake and the 2026-07-28 revision's discovery RPC work without one. (#587, #590)

- **The `mcp` and `mcp_aws` mount `timeout` default drops from 10 minutes to 60 seconds**, and its meaning tightens: it now caps a **single call** rather than a session. Applies to newly created mounts; existing mounts keep their stored value. Long-lived streams — `subscriptions/listen` and the legacy SSE GET — answer to the new **`listen_timeout`**, which defaults to the previous 10 minutes. Set `timeout` explicitly on any mount whose individual tool calls run long. (#589)

- **IBM `iam_with_cos` is removed.** It bundled two unrelated credentials into one spec. Split it into an `iam_token` spec and an `access_keys` spec that sources the COS HMAC pair through `secret_spec` — `access_keys` **requires** the reference; there is no inline form. (#556)

- **OVH `dynamic_s3` and `oauth2_token_and_s3` are removed**, along with the source's `api_url`, `project_id` and `user_id` keys. Replace them with `access_keys`, which serves a pair held elsewhere rather than minting one, so revocation is a no-op and no leases are issued. **Drain any credentials minted by the removed methods before upgrading** — they keep their lease ids and are not cleaned up afterwards. (#549)

- **The `apikey` source key `optional_metadata` is renamed to `credential_fields`.** The old name is rejected on write with an error naming the new one; there is no alias. The mechanism also **works** now: the declared fields were discarded before reaching the provider, so a source that looked correct silently carried nothing. That is what makes Datadog's `application_key` and Atlassian's `email` reachable, and it means a spec written against the old behaviour may start behaving differently — correctly — once renamed. (#505)

### New Features

**Agent and user in the policy layer**

- **The verified user principal is visible to CEL conditions.** A `user` namespace sits beside `agent`, carrying the same fields minus `policies` — the user never authorizes, so exposing it would read like an authorization check that it is not. The user cannot widen what an agent may do, but it can be made **required**, which is what enables a binding rule: it is not enough that a user and an agent are both present, the user must be paired with *this* agent. The pairing is attested on the user's token by an RFC 8693 claim — `may_act` (§4.4) where the IdP pre-authorizes an agent, `act` (§4.1) where the credential is itself a post-exchange delegation token — and projected into metadata with an RFC 6901 pointer, so either maps the same way. (#625, #626)

- **A policy denial that a user could remedy answers `401`, not `403`.** When a condition references `user.*` and denies because no user was presented, Warden returns `401` with a `WWW-Authenticate: Bearer` challenge carrying a `resource_metadata` parameter, so the client knows to authenticate a user and retry. A retry that presents a user and still fails gets a terminal `403` — the exchange cannot loop. (#627)

- **RFC 9728 protected resource metadata.** Warden publishes a discovery document per user-auth mount at `/.well-known/oauth-protected-resource/v1/<namespace>/<mount>`, so the client receiving that challenge can find the authorization server without out-of-band configuration. Configured deployment-wide with `warden protected-resource configure`. (#488)

**MCP policies and protocol hardening**

- **Per-URI gating for `subscriptions/listen`.** Each URI a caller subscribes to is checked against the `resources` family, so a caller denied `resources/read` on a URI cannot reach the same data through update-timing signals instead. (#591)
- **MCP transport headers are validated against the body** they describe; a contradiction is denied structurally (`header_mismatch`), since no contract was consulted to reach it and none can permit it. (#592)
- **Modern-era batches are refused** (`batch_unsupported`) — batching left the MCP spec in 2025-06-18. Legacy-era batches still work, and the client's self-description is recorded. (#594)
- **Per-principal MCP responses are marked uncacheable** by shared caches. (#593)

**Credentials**

- **AWS Secrets Manager and GCP Secret Manager can produce chained secrets** via `mint_method=secret_read`, joining OpenBao/Vault's `kv2_read`. Both can be federated, which is what makes a chain keyless end to end. A keyless AWS `secret_read` assumes `role_arn` first and reads the secret as that role. (#607, #621)
- **Keyless federation for Alibaba Cloud and Kubernetes.** Alibaba Cloud exchanges an assertion via STS `AssumeRoleWithOIDC` (`oidc_provider_arn` on the source, `assume_role` only); Kubernetes presents the assertion **directly as the bearer token** to the API server with no exchange hop, so its audience must match one the cluster authenticator accepts. (#538, #530)
- **Sign a client assertion without holding the key — `client_auth=kms_private_key_jwt`.** The same RFC 7523 assertion goes on the wire as `private_key_jwt`, but the key lives in a KMS and Warden never sees it. The capability arrives by chaining and has no inline form. (#566)
- **`transit_signer` mints a scoped signing capability** rather than key material: a short-lived token that may do nothing but sign with one named transit key. Its `transit_key` accepts claim templating, so one spec can select a signing key per caller. Exchange-path-only; requires a spec-level `jwt_role`. (#565)
- **Claim templating reaches more locators.** `{{agent.<claim>}}` joins `{{user.<claim>}}`, and an AWS `secret_id` templates alongside Vault's `secret_path` and GCP's `secret_name`. Values are allow-listed, cannot span a path segment, and a `.`/`..` segment composed after substitution is rejected. (#522, #606)
- **Endpoint overrides**: AWS `sts_endpoint` / `secretsmanager_endpoint` (mutually exclusive with `rotation_period`, which manages keys those overrides do not redirect) and GCP `sts_endpoint` (keyless only — a static source exchanges the service-account key's own `token_uri` and never calls STS). (#600, #620)
- **`json_key_map` field selection and a `secret_version` pin** generalized across `static_aws`, `static_apikey` and `kv2_read`; both refused where inert. (#554)
- **The OAuth2 connect callback validates the RFC 9207 `iss` parameter** byte-exactly. (#595)
- **Nine more drivers can chain their standing secret** — elastic, gitlab, grafana, ibm, oauth2, ovh, scaleway and apikey join github, with token_exchange chaining its client credential. The `oauth2` driver chains the **whole** client credential on the source (`client_credentials` grant only); chaining a refresh token is no longer supported.
- **The `honeycomb` credential driver is removed.** The keys it minted were wrong on the wire and Honeycomb offers no way to revoke or expire them, so a leaked key stayed valid indefinitely. Hold the key in a vault and chain it through the `apikey` driver. The honeycomb **provider** is unaffected. (#581)

**Providers**

- **Prometheus `auth_type` moved to mount config**, which is what made Basic auth reachable at all — the per-spec field never reached the provider. (#504)
- **Datadog carries `DD-APPLICATION-KEY`** and **Atlassian's Basic-auth branch is reachable**, both consequences of adjunct fields now surviving the mint. (#505)

### Fixed

- **`cas_required` is enforced.** The policy write path never applied it, so a policy that set it was unguarded. A check-and-set refusal now answers `4xx` rather than `500` — a failed check-and-set is the caller's race to lose, not a server fault. (#513)
- **Denied requests are audited once**, not twice. (#627)
- **Responses longer than 10 seconds survive.** A hardcoded listener write timeout severed every response over ~10s, so no LLM provider mount could reach its 120-second budget and raising the mount `timeout` did nothing. The listener now exposes `http_read_timeout` (5s), `http_write_timeout` (10s) and `http_idle_timeout` (1m), and streaming and gateway traffic sheds them. (#589)
- **`rotation_period` is rejected wherever the credential holds no secret to rotate.** (#531)
- **A stale compiled-policy cache entry could outlive its policy.** (#491)
- **Sealed OAuth spec-config keys are enforced**, and a masked-config resend no longer clobbers the stored secret. (#512, #502)
- **Non-revocable credentials no longer take lease handles** they cannot honour. (#534)
- **Git smart-HTTP probe passthrough is restored for certificate agents**, and the AWS provider strips `X-Warden-*` headers upstream. (#490)
- **Non-object JSON request bodies are carried**, and a refusal answers `4xx` rather than `500`. (#507)
- Internal login is kept off the caller's body and query. (#506)

### Dependencies

- Go 1.26.0 → 1.26.7, plus grpc and grouped minor/patch bumps.


## [v0.19.0] — 2026-08-15

### Breaking Changes

- **RFC 8693 token exchange reshaped around the user; the `header` token source and `auth_token` value are retired.** The subject/actor model is reworked so delegation forwards the *end user's own validated credential*, and every forwarded token is now trusted at the source — there is no caller-supplied, per-request-validated token path.
  - The `subject_token_source`/`actor_token_source` value **`auth_token` is renamed to `agent_identity`** (unchanged meaning: the agent's verified inbound JWT). It is a shipped v0.18.0 value — **migrate** each spec by renaming `-config=subject_token_source=auth_token` / `-config=actor_token_source=auth_token` to `=agent_identity`.
  - The **`header` token source is removed.** Agent-acting-for-a-user delegation now uses the new **`subject_token_source=user_identity`**, which forwards the secondary *user* principal's own auth-method-validated credential as the RFC 8693 `subject_token` — replacing the old caller-supplied `X-Warden-Subject-Token` header that the driver validated per request. `user_identity` is pinned to a `token_exchange` source and fails closed when no user principal was presented (the user is authenticated by secondary transparent authentication — see the per-user credential-chaining feature). The spec keys **`subject_token_header`/`actor_token_header`** and the source trust keys **`subject_issuer`/`subject_audience`/`subject_jwks_url`/`subject_oidc_discovery_url`** are removed along with the driver's per-request `validateUntrustedToken`.
  - The delegation rule tightened: an actor is only meaningful in the delegation shape, so **`actor_token_source ≠ none` now requires `subject_token_source=user_identity`.** Previously an actor source merely required *some* subject source to be set; now any actor paired with a non-`user_identity` subject is **rejected**.
  - The internal token-**origin** concept is gone: the audit credential-metadata keys **`subject_verified`/`actor_verified` are no longer emitted** (every forwarded token is verified at the source); the `subject`/`actor` identity keys are unchanged.
  - **Migration.** A create/update whose `subject_token_source`/`actor_token_source` carries a retired value (`header` or `auth_token`) is rejected by the schema; a **persisted** spec with one fails closed **at mint** (with a message naming the retired value) rather than minting without exchange/delegation. Rename `auth_token`→`agent_identity`, and re-express a header-subject delegation as `subject_token_source=user_identity` with a provider/namespace `user_auth_path` configured. Removed source/spec keys left in config are otherwise ignored. The `X-Warden-Subject-Token`/`X-Warden-Actor-Token` request headers are no longer read (they stay on the upstream strip-lists, harmless). (#468, #469, #476)

- **GitHub credential specs select the credential with `mint_method`, not `auth_method`.** The `github` driver now reads a required spec-level `mint_method` key (`app` | `pat`) to choose what to mint, matching every other credential driver's convention (`mint_method` = which credential to mint; `auth_method` = how a *source* authenticates to its backend). The old `auth_method` key is no longer accepted on a `github_token` spec: setting it is rejected at create/update with a message pointing to `mint_method`. **Migrate** each GitHub spec by renaming `-config=auth_method=<app|pat>` to `-config=mint_method=<app|pat>`. (GitLab is unaffected — it legitimately uses both keys: `auth_method`=`pat`/`oauth2` for how it authenticates, `mint_method` for what it mints.)

- **`X-Warden-On-Behalf-Of` retired; audit/policy actors are verified-only.** The self-reported on-behalf-of request header is removed — the audit/policy actor chain now has a single source: the cryptographically-verified RFC 8693 `act` claim from the caller's JWT/SPIFFE token. Because every actor is now verified, the `verified` field is dropped from the actor shape everywhere: the audit `actors[]` objects lose the `"verified"` JSON key (`{subject, verified}` → `{subject}`), and CEL `token.actors` elements expose only `{subject}`. **A policy `condition` that references `a.verified` (e.g. `token.actors.all(a, a.verified)`) now fails closed:** `token` is a map type, so the expression still compiles but errors at evaluation ("no such key") and the request is **denied** — rewrite such conditions to `size(token.actors) > 0` (verification is now implicit). Note the rewrite also tightens the empty-chain case: a bare `token.actors.all(a, a.verified)` was vacuously **true** (allow) for a token with no actors, whereas `size(token.actors) > 0` is **false** (deny) — so a token that carries no `act` chain is now denied by such a condition; if allow-when-empty was intended, drop the condition (the old expression allowed every request). This actor-chain change is unrelated to the Entra `token_param.requested_token_use=on_behalf_of` parameter, which is unchanged. (The former `X-Warden-Subject-Token` / `X-Warden-Actor-Token` `header` token source is retired separately — see the RFC 8693 exchange reshaping above.)

### New Features

- **Warden is now an OIDC issuer — the foundation for Workload Identity Federation.** Warden can mint short-lived signed JWT *identity assertions* describing the authenticated agent (`sub = wid:{namespaceID}:{mountAccessor}:{principalID}`, plus `warden_sub`, `warden_role`, `warden_namespace`, `warden_auth_mount`) and publish the matching JWKS and OIDC discovery document, so any upstream that trusts an OIDC issuer — AWS STS, Entra, GCP STS, an OpenBao/Vault JWT auth mount, an OAuth token endpoint — can verify an agent's identity directly, regardless of how that agent authenticated to Warden. Configured with `warden oidc-issuer configure` (`issuer_url` + timings); the issuer fails closed until an active signing key is installed, and key rotation retires the prior key into the JWKS so in-flight assertions keep verifying. The auth-mount accessor is persisted on the token so a federated subject is globally unique, and the credential cache is keyed on a stable identity rather than the per-request assertion bytes. (#436, #451, #458, #466)

- **The OIDC-issuer signing key can live in an external KMS.** A `signer { }` server-config stanza binds the issuer's assertion-signing key to an external KMS so the **private key never leaves the KMS** — Warden keeps only a handle plus the cached public key and asks the KMS to sign each assertion. `type = "transit"` (OpenBao/Vault) ships today; the `oidcsign.Backend` interface is built to add more backends (cloud KMS, PKCS#11 HSM). A storage v4 key format serializes a key as either a local PKCS#8 key or a remote handle; in-process keys remain the default when no `signer` stanza is set. `warden oidc-issuer read` shows the signing-key location and a `key_rotation` status block. (#452, #453, #454, #455, #460)

- **OIDC-issuer publishers expose the public JWKS/discovery to internet-facing upstreams, with self-rotating write credentials.** A *publisher* pushes the issuer's discovery + JWKS documents to a public location (bucket/CDN) that becomes the `issuer_url` upstreams fetch from — so Warden itself need not be internet-exposed. Publisher types: `local_file`, `http_put`, `s3`, `gcs`, `azure_blob`, configured with `warden oidc-issuer set-publisher -type=<...> -config=key=value` (`-type=none` removes it). On signing-key rotation the updated JWKS is automatically re-published, gated by a propagation floor so Warden only begins signing with a key once it is live in the published document. Warden also self-rotates the publisher's own write credential on a cadence (a fresh IAM access key for `s3`, a rotated service-account/OAuth secret for `gcs`, a rotated service-principal client secret via Microsoft Graph for `azure_blob`). (#438–#446, #478)

- **Keyless credential sources — `auth_method=oidc_federation`.** A credential source can hold **no stored cloud secret**: on each request Warden mints its identity assertion for the caller and exchanges it at the cloud for a short-lived credential. `mint_method` names *what* to produce; the source's `auth_method` decides *how* Warden authenticates (stored key vs. keyless federation), and `subject_token_source` selects whether the subject is a Warden-issued assertion (`warden_identity`) or the agent's own inbound JWT (`agent_identity`). Ships for **AWS** (`sts_assume_role` via `AssumeRoleWithWebIdentity`, and keyless Secrets Manager reads), **Azure** (`bearer_token` via an Entra `client_assertion`; `key_vault_secret` is not federated and fails closed), **GCP** (Workload Identity Federation at `sts.googleapis.com`, `access_token` / `impersonated_access_token`), and **OpenBao/Vault** (per-request JWT-auth login — keyless sources need no `rotation_period`, keyless `vault_token` specs need no `token_role`). The assertion `aud` can be derived once from the source's federation trust and auto-applied per driver, and `assertion_algorithm` selects RS256 (default) or ES256. (#447–#449, #457, #458, #459, #461, #463, #464, #465, #467)

- **Chain a spec's secret from another cred spec (`secret_spec`).** A consuming source/spec that needs a standing secret does not store it: it names another cred spec via `secret_spec`, and at request time Warden mints that referenced spec **as the same caller**, extracts the material (`secret_field`), and hands it to the consuming driver — so a secret-backed provider becomes keyless at Warden. Nothing is persisted in Warden's barrier for a chained spec; the material only transits memory at mint time, and every read is a per-request, authorized, audited event attributed to the real caller. Bounded to a single hop (`MaxSecretChainDepth = 1`); a referenced spec cannot be deleted while in use (`ErrSpecInUse`). Explicitly defeats the "key-trove" class where a compromised broker leaks a pile of standing secrets. (#473, #479)

- **`kv2_read` mint method + `key_value` credential type.** A generic OpenBao/Vault KV v2 read whose payload is preserved verbatim (structure-agnostic, no forced primary field), so a referenced `secret_spec` can carry material under its natural key names and persists no secret in its own config. (#472)

- **The `token_exchange` client secret can be sourced via chaining.** A `token_exchange` source may set `secret_spec` (+ optional `secret_field`) to fetch its `client_secret` — or the `private_key` for `client_auth=private_key_jwt` — from another cred spec at mint time instead of storing it inline; `client_id` stays in config and the inline secret is omitted. This makes the exchange itself keyless at Warden, and applies to `client_secret_basic`/`_post`, `private_key_jwt`, and both legs of an ID-JAG exchange. (#481)

- **Opt-in source-scoped cache for chained secrets (`secret_cache_ttl`).** A chained consumer can cache the fetched secret material for a bounded TTL, keyed on the source rather than the consuming spec, to avoid re-fetching a shared upstream secret on every request. Off unless set. (#480)

- **Per-user `credential_name` templating for the `oauth2` mint method.** The `oauth2` mint method's `credential_name` accepts `{{user.<claim>}}` templating, so a per-user OAuth token is selected by a verified user claim (complementing the per-user `secret_path` templating on `kv2_read`). (#477)

- **Per-user credential chaining via secondary transparent authentication.** A gateway request can carry a second, per-request *user* credential (default header `X-Warden-User-Token`) alongside the agent's own; Warden authenticates it through the existing auth methods into a first-class *user* principal — identity-only, so it never authorizes the request (the agent token alone does). It is configured per provider/namespace with `user_auth_path` (+ optional `user_token_header`/`user_auth_role`), and a bearer-format auth mount is required; a missing user credential is not an error (downstream flows that need it fail closed on their own), while a present-but-invalid, cross-namespace, or agent-equal credential fails closed. A `subject_token_source=warden_identity` spec may set **`assertion_user_claims`** to disclose the user under a nested **`warden_user`** claim — the user's own `sub` (raw principal) plus allowlisted metadata, with **`warden_sub`** carrying the agent's raw principal — so a downstream templated/trust policy scopes per user; the same projection templates a per-user **`secret_path`** (`{{user.<claim>}}`, sanitized against path traversal) for a chained `kv2_read`, and the `oauth2` driver can mint from a chained (per-user) refresh token. The minted credential is cached per user and bounded by both principals' token TTLs, so revoking or expiring either the agent or the user stops new mints. The raw user credential is scrubbed from the request after capture and never audited (only the user identity is stamped for attribution). (#475)

- **`warden_identity` assertions can carry allowlisted token metadata.** A credential spec with `subject_token_source=warden_identity` may set `assertion_metadata_claims` (comma-separated) to project selected login-derived token-metadata keys into the minted assertion, so a verifier that evaluates arbitrary bound claims (an external OpenBao/Vault `jwt` auth mount, or Warden's own JWT auth method) can gate on attributes such as `team` or `env` without Warden minting a distinct upstream role per value. (AWS/Azure STS federation trust policies bind only on `sub`/`aud`, so the nested `warden_metadata` claim is informational there — the same verifier-side caveat as `warden_resource` below.) The projection is opt-in and least-disclosure: absent/empty projects nothing (unchanged behavior), only the named keys are included — never the whole metadata map — and they ride under a single nested `warden_metadata` claim so they cannot clobber a registered or `warden_*` claim. The projected set is size-capped and fails the request closed if exceeded, and it is folded into the credential-cache key so two tokens that share subject and audience but differ in projected metadata never share a cached upstream credential.
- **`warden_identity` assertions name the target resource.** A minted assertion now carries a top-level `warden_resource` claim naming the single downstream resource the credential spec targets, so a verifier that evaluates arbitrary bound claims can pin one assertion to one resource (`bound_claims = { "warden_resource": "<res>" }`) — least privilege at the token level. The value is auto-derived from the source/spec config: AWS `secrets_manager` → `aws-secretsmanager:<secret_id>`, AWS `sts_assume_role` → `aws-iam:<role_arn>`, Azure `bearer_token` → `azure:<resource_uri>`, and `token_exchange` with a single RFC 8707 resource → `oauth-resource:<uri>`; a spec with no single, statically-known resource carries no claim. Derivation is pure config reads — no live driver is built and nothing touches the network on the request path. Set `assertion_resource` to override the derived value verbatim, or `assertion_resource=none` to suppress the claim (opt-out); the key is valid only with `subject_token_source=warden_identity`. The claim value is opaque (its provider prefix is human-readable, never parsed — a resource id may itself contain `:`). **Enforcement is verifier-side and out of scope here:** AWS/Azure federation trust policies bind only on `sub`/`aud`, so there the claim is informational; it is enforced only by a verifier that checks arbitrary bound claims (an external Vault/OpenBao `jwt` auth mount configured to trust Warden's issuer, or Warden's own JWT auth method), which must be presented the assertion by out-of-band wiring. **On upgrade**, any `warden_identity` spec with a derivable resource emits an additional claim and its exchange cache key changes (a one-time re-mint); set `assertion_resource=none` to keep the prior assertion bytes. (#450)

## [v0.18.0] — 2026-07-23

### Breaking Changes

- **MCP `mcp { }` authorization is now deny-by-default.** An `mcp { }` block previously allowed anything it did not explicitly deny — an absent `allowed_methods`/`allowed_tools`/`allowed_resources`/`allowed_prompts` meant "allow all". It now **denies** anything it does not explicitly allow: an empty or absent allow-list for a family denies every method/tool/resource/prompt in it. **This silently tightens deployed policies** — e.g. `mcp { denied_tools = ["delete_*"] }` (or a block carrying only a `condition`) went from "all tools except `delete_*`" to "**deny every tool**". Before upgrading, audit every `mcp { }` block: to restore openness add `allowed_methods = ["*"]` (and `allowed_tools`/`allowed_resources`/`allowed_prompts = ["*"]` as needed), then layer `denied_*` lists and `condition`s on top. The MCP session-lifecycle methods `initialize`, `ping`, and `notifications/*` are **exempt** — they always pass without being allow-listed (a `denied_methods` entry can still block them), so the client handshake works without listing them and the previous "remember to allow-list the handshake methods" guidance no longer applies. (#381)

### New Features

- **New `token_exchange` credential source — RFC 8693 on-behalf-of token exchange.** A credential source of type `token_exchange` mints an upstream access token by exchanging a caller-presented token at an STS/IdP `token_url`, so a Warden role can broker a call *as the agent acting for the end user* rather than as a static service identity. The exchange is verified-origin: `subject_token_source` / `actor_token_source` select where the subject and actor tokens come from — `auth_token` reuses the agent's own verified inbound Warden JWT (forwarded with a `verified` origin), `header` reads `X-Warden-Subject-Token` / `X-Warden-Actor-Token` (treated as unverified), `none` omits it; the two sources cannot both be `auth_token`. Three grants are selectable via `grant`: `rfc8693` (token exchange), `jwt_bearer` (RFC 7523), and `id_jag` (the two-leg ID-JAG cross-app-access flow, which requires a `resource_token_url`). Client authentication to the token endpoint is `client_secret_basic`, `client_secret_post`, or `private_key_jwt` (an RFC 7523 `RS256` client assertion). Requested `audience`, `scope`, and RFC 8707 `resources` (resource indicators) live on the credential spec; a header-sourced subject token is verified against a configured issuer/JWKS (`subject_issuer`, `subject_jwks_url`, `subject_oidc_discovery_url`, `subject_audience`). The source issues an `oauth_bearer_token` credential, so any bearer-token provider — including the generic `mcp` provider — can carry it, and the caller-supplied `X-Warden-Subject-Token` / `X-Warden-Actor-Token` headers are stripped before the request is proxied upstream. (#405–#408, #415, #417–#422)

- **MCP discovery server at `sys/mcp`.** An always-on MCP endpoint lets an agent discover what it can do through Warden over MCP itself, replacing the retired CLI-loop discovery skills. It exposes two tools: `list_roles` returns the roles the caller's identity can assume (each role description naming the skill that drives it), and `get_skill` (argument `skill`) returns that skill as markdown; the namespace is selected with the `X-Warden-Namespace` header. (#388, #389, #390)

- **Provider skills retuned for MCP-only discovery.** The CLI-loop foundation and discovery skills are retired in favour of onboarding through the `sys/mcp` discovery server. (#391, #392)

- **MCP list responses are filtered to the callable set.** When a `tools/list`, `resources/list`, or `prompts/list` request is allowed, Warden prunes the response so it lists only the items the caller could actually use — an item survives iff a `tools/call` / `resources/read` / `prompts/get` for it would pass the policy gates (per-call CEL `condition`s are deferred to call time, so condition-gated items stay listed). Discovery now matches enforcement: an agent sees only what it can call. A batched request containing a list method is denied (`batch_list_unfilterable`), and a list response that can't be buffered within `max_body_size` fails closed rather than stream unfiltered. (#380, #382, #383, #384)

### Bug Fixes

- **Expired cached credentials are no longer served.** A credential past its expiry is re-minted instead of being handed out from the cache. (#414)

- **A wrapped error whose `Unwrap()` returns nil no longer reports HTTP 200.** The response status now reflects the error rather than defaulting to success on that path. (#412)

- **Permission denials report the correct HTTP status and quiet the audit log.** A denied request no longer logs at an alarming level or returns a misleading status. (#385)

### Documentation

- **Credential-driver documentation restructured around driver families**, with per-driver reference pages, worked examples, and configuration moved after the narrative; a new Configuration reference section; shared JWT/TLS/MCP configuration extracted from the individual provider guides; agent onboarding and the concept docs rewritten for MCP-only discovery; and roles reframed as database views. (#386, #390, #393–#395, #402, #403, #413, #423, #424)

- **New public site, `wardengateway.com`**, with the landing page's rationale rebuilt as five pillars, an MCP tool-filtering tutorial, and a one-line install script. (#396, #400, #425)

### Infrastructure

- **A single required `ci-gate` status check** now gates merges, and the documentation site is built and link-checked on `site/**` changes; site build and install-script fixes cover static-asset declaration, stale content-layer state, and installing `warden` onto the `PATH`. (#398, #399, #401, #404, #426)

### Chart

- Chart version bumped `0.3.3` → `0.3.4`. `appVersion` tracks the v0.18.0 binary; no template or values changes.

## [v0.17.0] — 2026-07-04

### Breaking Changes

- **CBP policy: the structured `conditions {}` block is removed in favour of a CEL `condition`.** The block's four predicates (`source_ip`, `time_window`, `day_of_week`, `token_metadata`) are all expressible as a single [CEL](https://cel.dev) expression, so the bespoke evaluator is gone and the parser rejects the block with a directed error naming the CEL equivalent: `source_ip` → `cidrContains("10.0.0.0/8", request.client_ip)`, `time_window` → `now.getHours(tz)` / `now.getMinutes(tz)`, `day_of_week` → `now.getDayOfWeek("UTC")` (0 = Sunday), `token_metadata` → `token.metadata.<key>`. Rewrite affected `path` rules to carry a `condition` string.

- **MCP `allowed_params` / `denied_params` are removed in favour of a per-call CEL `condition` over `call.args`.** Argument-value matching now lives in the `mcp { }` block's `condition` — e.g. `condition = "call.args.amount <= 1500 && call.args.currency in ['USD','EUR']"`. Note the deliberate semantics change: the old convention was *absent argument → passes*, whereas a `condition` is fail-closed (*absent → deny*); use the optional form `call.args.?x.orValue(d)` where "absent is OK". The parser rejects the removed keys with a directed error.

- **CBP request-body `required_parameters` / `allowed_parameters` / `denied_parameters` are removed in favour of a CEL `condition` over `request.data`.** Express body constraints directly — `has(request.data.owner)` to require a field, `request.data.tier in ['gold','silver']` to constrain a value, `!has(request.data.internal)` to forbid one. Pagination clamping (`pagination_limit`) and list-response key filtering are unchanged. The parser rejects the removed keys with a directed error.

### New Features

- **CEL policy conditions: one expressive predicate layer for CBP.** A `path` rule can carry a `condition` (evaluated once per request) and an `mcp { }` block can carry a per-call `condition` (evaluated once per tool call) — a [CEL](https://cel.dev) expression that must evaluate to `true` for the rule to apply. Expressions read a fixed namespace: `request.*` (`path`, `operation`, `client_ip`, `mount_point`/`mount_type`/`mount_class`/`mount_accessor`, `transparent`, `namespace`, `data.<key>`), `token.*` (`principal`, `role`, `type`, `namespace`, `policies`, `metadata.<key>`, `actors`, `ttl_seconds`, `expires_at`), `now`, and — inside `mcp { }` — `call.*` (`method`, `tool`, `args.<key>`, `batch_index`). Helpers: `cidrContains(cidr, ip)`, optional access (`x.?field.orValue(d)`), and timezone-aware `now.getHours(tz)` / `getDayOfWeek(tz)` / `getMinutes(tz)`. Evaluation is **fail-closed** (a `false` result or any error — missing key, type mismatch — denies) and **cost-bounded** (expressions are type-checked and cost-limited at policy-write time, and a runtime cost limit backstops size-dependent expressions). Conditions are compiled once and are identity-independent, so they ride the compiled-policy cache unchanged. A path-level condition referencing `call.*` is a compile-time error. See the new [CEL condition cookbook](docs/concepts/cel-conditions.md).

- **Login-derived token metadata across every auth method.** The `jwt`, `cert`, `kubernetes`, and `spiffe` methods can map verified identity attributes onto the issued token via a per-role `metadata_claims` (JWT / JWT-SVID claims, with JSON-Pointer support for nested claims) or `metadata_mappings` (certificate fields, TokenReview attributes, SPIFFE-ID components). The resulting `token.metadata.<key>` is consulted by CEL conditions and attributed in the audit log.

- **CEL decisions are explainable in the audit log.** When a condition decides a request, the audit record carries `auth.policy_results.condition` — the expression, the decision, a sanitized error category on a fail-closed error, and the referenced input values (`inputs`). Input values are logged in clear by default and are HMAC-salt-able per key via `salt_fields` (`auth.policy_results.condition.inputs[.<dotted-key>]`).

- **New generic `rest` provider: a REST/HTTP reverse-proxy backend.** Proxies a workload's HTTP request to a configured upstream with a Warden-injected credential, for JSON/REST APIs that don't have a dedicated provider. (#342)

### Performance

- **CBP evaluation is faster on the policy hot path.** Compiled CBP objects are cached keyed by the policy set (#353) and the policy parse is reused within `CBP()` (#352). For conditioned rules, the CEL activation is pruned to only the namespace fields the expression references, roughly halving per-request allocations on the conditioned path; condition-less rules are unchanged.

### Documentation

- **Docs tree restructure and expansion.** A new `docs/` layout with dedicated sections for concepts, use-cases, auth-methods, provider-backends, agent-identity, and audit-devices; a per-command CLI reference; the CEL condition cookbook (20 worked examples, simple → complex); documentation of path expiration; and a "Securing agents on the workstation" quickstart/tutorial series.

### Dependencies

- Bump the `go-kms-wrapping` family to v2.8.0 and refactor the seal layer onto Warden-owned Shamir/AEAD constants; grouped `go-minor-patch` and `golang.org/x/net` updates.

### Chart

- Chart version bumped `0.3.2` → `0.3.3`. `appVersion` tracks the v0.17.0 binary; no template or values changes.

## [v0.16.0] — 2026-06-15

### Breaking Changes

- **The `mcp_github` and `mcp_gcp` provider types are removed in favour of a single generic `mcp` provider.** The new `mcp` provider fronts any bearer-authenticated MCP server (GitHub, Google Cloud, Slack, Cloudflare, …); its credential extractor injects `Authorization: Bearer` for `oauth_bearer_token`, `api_key`, `github_token`, `gcp_access_token`, and `azure_bearer_token`, making it a superset of the typed bearer-token providers it replaces. The only provider-specific logic those providers carried was credential extraction, now folded into the generic switch; their curated setup guidance moves to per-upstream docs (`github.md`, `slack.md`, …) under the provider. Migration: re-mount as type `mcp` and set `mcp_url` — `https://api.githubcopilot.com/mcp` for GitHub, the operator's URL for Google Cloud. `mcp_aws` is unaffected — it signs requests with SigV4 rather than injecting a bearer token.

- **`jwt` auth method: the `bound_uri_patterns` and `uri_claim` role fields are removed.** They provided segment-aware string matching against a JWT claim as a stand-in for real SPIFFE JWT-SVID validation (shipped in v0.4.0). SPIFFE identities now belong to the new `spiffe` auth method, which verifies a JWT-SVID against a trust-domain bundle and enforces its audience rather than pattern-matching a claim. Stored roles carrying these JSON keys decode cleanly and ignore them; a role that relied on URI-pattern matching becomes more permissive — migrate it to the `spiffe` method.

### New Features

- **New `spiffe` auth method: first-class SPIFFE support for both SVID types on one mount.** Accepts a SPIFFE X.509-SVID (presented over mTLS or a trusted forwarding header) and a SPIFFE JWT-SVID (bearer) on the same mount, verifying each against the trust domain's bundle — which carries both the X.509 and JWT key sets — and issuing a single `spiffe_role` token type. When a request presents both, the explicitly-presented JWT-SVID wins over an ambient forwarded certificate. Roles bind on `trust_domain`, `allowed_spiffe_ids`, and `bound_audiences`; an audience is required for JWT-SVID logins, as SPIFFE mandates. Trust-domain bundles are managed on the mount and can be federated from upstream endpoints with periodic refresh. The method relies on short-lived SVIDs and bundle rotation rather than CRL/OCSP — there is no X.509-SVID revocation surface, and an issued token's TTL is capped by the SVID's expiry.

- **`cert` auth method consolidated to pure PKI.** The experimental SPIFFE mode (`mode=spiffe`, trust-domain configuration, bundle federation, and the `spiffe_id` value for `principal_claim`) — added on `main` after the v0.15.0 release and never shipped in a tagged version — is removed in favour of the dedicated `spiffe` auth method. The `cert` method keeps its X.509 chain-of-trust validation and URI-SAN matching (`uri_san` principal claim plus `allowed_uri_sans`), so a SPIFFE X.509-SVID can still be accepted as an ordinary client certificate bound on its URI SAN.

- **The API listener can serve its TLS certificate from the SPIFFE Workload API.** Instead of a static certificate and key on disk, the listener can fetch an X.509-SVID from a SPIFFE Workload API endpoint and rotate it automatically as the SVID is renewed, keeping the control-plane TLS identity short-lived and self-renewing. (#331)

- **Credential drivers attach non-secret subject metadata to the audit log across the AWS, GCP, Azure, Kubernetes, and Vault sources.** Each driver now populates the non-secret `Credential.Metadata` introduced in v0.15.0 when it mints — the assume-role identity on an AWS STS mint, and the token/access-token subject on the GCP, Azure, Kubernetes, and Vault mints — so an audit record shows *which* upstream identity a brokered call acted as, not merely that a call occurred. As part of this, purely descriptive (non-secret) fields are trimmed from the raw credential payload now that they travel as metadata.

### Bug Fixes

- **`httpproxy`: the gateway suffix is forwarded verbatim.** Gateway-suffix path extraction now preserves the upstream path exactly — including trailing slashes — so providers built on the shared HTTP proxy keep a byte-exact path; in particular the SigV4-signed `mcp_aws` gateway's canonical request stays valid.

### Documentation

- **Operator README for the new `spiffe` auth method**, and SPIFFE content retargeted across the `cert`, `jwt`, and Vault-provider docs to point SPIFFE workloads at the dedicated method.

- **`mcp_aws` README: a Claude Code CLI registration step** (`claude mcp add`) for pointing Claude Code at an `mcp_aws` mount.

### Chart

- Chart version bumped `0.3.1` → `0.3.2`. `appVersion` tracks the v0.16.0 binary; no template or values changes.

## [v0.15.0] — 2026-06-06

### Breaking Changes

- **Transparent-auth role resolution: the provider role-extractor now outranks `default_role`.** The chain is now `X-Warden-Role` header > role embedded in the path > the provider's `TransparentAuthRoleExtractor` hook > the mount's `default_role`. Previously `default_role` was consulted before the extractor, so on a `github` mount an operator who set `default_role = shared` saw every Git clone resolve to `shared` regardless of the Basic Auth username carrying the role. Mounts that combine an extractor with `default_role` change behaviour — `github` Git smart-HTTP (the primary motivation), AWS-with-SigV4, and Alicloud-with-ACS3/SigV4 now resolve to the extractor-derived role instead of `default_role`; mounts without an extractor (or AWS/Alicloud requests that aren't SigV4-signed) are unchanged. As part of this the SDK `TransparentAuthRoleExtractor` signature simplified from `(string, bool)` to `string` (empty means "no contribution, fall back") and `TransparentModeProvider` gained `GetDefaultAuthRole() string`. (#250)

- **`github` provider: the `git_url` config field is removed.** It was declared in the schema but never read at runtime. Operators who had it set now get a clear "unknown field" error on config write instead of a silent no-op — drop it; the Git host is derived from `github_url` as it already was (see the `provider/sdk/githttp` note under New Features). (#259)


### New Features

- **OAuth2 authorization-code flow — a Warden role can broker calls as a consenting user.** The `oauth2` credential source gained an `authorization_code` auth method alongside the existing `client_credentials` (now dispatched on a new `auth_method` field; existing sources are unchanged), so a credential spec can hold a *user's* consent rather than a service identity, with `client_id` / `client_secret` / `scopes` allowed to live on the spec. The one-time human consent runs through `warden cred spec connect <name>`: the CLI binds a loopback listener (an ephemeral `127.0.0.1` port, or the spec's pinned `redirect_uri`), generates `state` plus a PKCE verifier/challenge, opens the browser, and hands the returned code to the server, which performs the token exchange — **the client secret never reaches the operator's machine**. Connect-gating lets `cred spec create` succeed for an empty `authorization_code` spec (the validation test-mint is skipped until the spec is connected) and rejects `rotation_period` on such specs. Refresh-token rotation is handled end-to-end: when a provider rotates the single-use refresh token on a `grant_type=refresh_token` mint, the new token (and its new expiry, when the provider returns `refresh_token_expires_in`) is stripped from the credential data and written back into the spec under a per-spec, context-aware lock (keyed by namespace + spec name) that serializes the connect seal, the issuance write-back, and spec updates so concurrent mints can't clobber each other's token; an `invalid_grant` rejection reloads the spec straight from storage (bypassing the node-local cache) and retries once. `mcp_github` accepts these credentials, so a single role can act as a GitHub App, a PAT, or a consenting GitHub user. (#300, #301)

- **Audit log: drivers attach non-secret credential metadata, and OAuth2 records the acting identity.** `SourceDriver.MintCredential` now returns a second `metadata` map alongside the raw credential data; it flows through the same mint → `Parse` path into a new non-secret `Credential.Metadata` that the audit log records in clear (salt any key with `salt_fields`; secret material still belongs in `Data`, HMAC-salted by default). The OAuth2 driver populates it from the credential's identity — the fields named by a source-level `metadata_fields` (default `sub`, empty disables), read from a locally-decoded JWT access token or, for opaque tokens, an `introspection_url` userinfo/introspection endpoint. Both `introspection_url` and `metadata_fields` are source-only (under the source SSRF guard), so a spec author can't point at an arbitrary endpoint or expose arbitrary claims. An MCP-style concentrator that brokers calls under one OAuth2 spec now records *which* upstream identity acted, per call.

- **`mcp { }` policy block: body-authoritative governance of MCP (JSON-RPC) traffic.** A new `mcp { }` block inside a control-by-policy `path` rule gates MCP requests by JSON-RPC `method`, by the `name` carried in `tools/call` / `resources/read` / `prompts/get`, and by tool-call argument values — each with allow/deny symmetry (`allowed_methods`/`denied_methods`, `allowed_tools`/`denied_tools`, `allowed_resources`/`denied_resources`, `allowed_prompts`/`denied_prompts`, `allowed_params`/`denied_params`). Patterns are case-insensitive with trailing-`*` globs (a leading or internal `*` is rejected at parse time). Enforcement is **body-authoritative**: the gateway strict-parses the JSON-RPC request body and fails closed on any deviation from a well-formed 2.0 envelope (UTF-8 BOM, duplicate keys at any depth, trailing data, version mismatch, nesting beyond 32 levels, …), then evaluates against the parsed body rather than client-supplied headers. It is opt-in per provider (today `mcp_github`, `mcp_aws`, `mcp_gcp`) and method-aware — only JSON-RPC POSTs are evaluated, so MCP Streamable HTTP's GET (the SSE stream) and DELETE (session close) pass through under the ordinary capability check. `allowed_params` is conditional, matching Vault's `allowed_parameters`: a *present* argument must match, while an absent or non-scalar value is skipped — so one rule-set can govern a server whose tools don't share an argument shape. Denials return an OAuth-shaped HTTP 403 (`WWW-Authenticate: Bearer error="insufficient_permissions"` plus a matching JSON body) rather than an in-band JSON-RPC error, and the audit record carries a structured `mcp_decision` (method, name, decision, matched_rule, rule_type) with control characters stripped and denied-vs-not-allowed messages made identical so a client can't fingerprint the policy shape. (#271–#289)

- **`mcp_github` provider: transparent proxy to GitHub's hosted MCP server.** The first of a planned per-MCP-server provider family, built as a minimal `httpproxy.ProviderSpec` (opaque JSON-RPC pass-through, Bearer-prefix token injection, a 10-minute default timeout sized for SSE sessions). It reuses `credential.TypeGitHubToken`, so a credential spec bound for the `github` REST provider grants both REST and MCP reach on the same identity. (#261)

- **`mcp_aws` provider: SigV4-signed gateway to AWS's hosted MCP servers.** Proxies MCP traffic to the GA AWS MCP Server, Bedrock AgentCore, and FIPS/GovCloud/China-partition/dualstack hosts, inferring the SigV4 service and region from the endpoint (mirroring AWS's own `mcp-proxy-for-aws`) and signing each request with the broker's credentials. Gateway-suffix path extraction preserves trailing slashes verbatim so the SigV4 canonical request stays valid. Opts into `mcp { }` body-authoritative enforcement. (#291–#295)

- **`mcp_gcp` provider: bearer-token gateway to a Google Cloud MCP server.** Mints a short-lived GCP access token per request (`gcp_access_token` credential type) and injects it as `Authorization: Bearer`. GCP publishes no canonical hosted MCP endpoint, so `mcp_gcp_url` is operator-required and mounts are identified by their description; an unconfigured mount fails with a clear error instead of an opaque proxy 502. Opts into `mcp { }` enforcement. IAM-authenticated Cloud Run ingress (ID tokens) is out of scope. (#298)

- **`kubernetes` auth method: validate workload tokens via TokenReview.** The third member of the transparent-auth family (after `jwt` and `cert`) and the first cloud-native one. Rather than requiring a reachable JWKS endpoint on every spoke — awkward on hardened distros (Talos default, CIS-baseline) — it validates a workload service-account token by calling `TokenReview` on the issuing kube-apiserver, matching the `auth/kubernetes` shape Vault and OpenBao operators already know. Roles bind on `bound_service_account_names` / `bound_service_account_namespaces` (the `*`/`*` binding is refused), and the login response carries the SA UID, namespace, and name into the audit log for attribution. `token_reviewer_jwt` is masked as a secret; when it's unset the method self-reviews (the workload JWT doubles as the review bearer, which requires `system:auth-delegator`). (#265)

- **Provider `tune` endpoint: update a mount description in place.** A mount description was set only at creation time and was otherwise immutable — correcting a wrong one meant unmount + remount. `POST providers/<path>/tune` (CLI: `warden provider tune <path> -description=...`, with `-json` and `-dry-run`) now updates and persists it; omitting the field is a no-op and an empty string clears it. (#299)

- **`X-Warden-Provider` requests may now omit the `/v1/` prefix.** The HTTP layer at `wrapGenericHandler` previously rejected any path missing `/v1/` with a 404 before core could see the request, so the documented header-routed git clone form (`git -c http.extraheader="X-Warden-Provider: github" clone http://host/<owner>/<repo>.git`) failed with "repository not found". The middleware now prepends `/v1/` when the header is present and the path lacks it, matching the path-rewrite precedent in core. The canonical `/v1/`-prefixed form is unchanged (idempotent), and requests without the header still receive the existing 404. `sys/`-targeted requests with `X-Warden-Provider` are rejected up-front with 400 because the special `/v1/sys/health`-style handlers bypass core's existing sys/ rejection.

- **`github` provider now proxies Git smart-HTTP (`git clone`, `fetch`, `push`)** to `github.com` (or the corresponding host for GitHub Enterprise Server) on the same mount that already proxies the REST API to `api.github.com`. The provider dispatches per-request: paths ending in `.git/info/refs`, `.git/git-upload-pack`, or `.git/git-receive-pack` route to the Git host with HTTP Basic Auth carrying `x-access-token:<PAT>` as the credential; everything else continues to route to the REST API with `Authorization: token <PAT>` unchanged. Clone URLs carry the Warden role as the Basic Auth username and the Warden JWT as the password — `git clone https://<role>:$WARDEN_TOKEN@<warden-addr>/v1/github/gateway/<owner>/<repo>.git` — so Git's credential helpers cache cleanly per role. Cert-auth clients pass any placeholder in the password slot (the token extractor skips it when `X-SSL-Client-Cert` is set). One new config field on the mount: `git_max_body_size` (default 2 GiB, range 1 MiB to 10 GiB) caps Git request bodies separately from the existing REST `max_body_size`. The Git host is derived from `github_url` (e.g. `https://api.github.com` → `https://github.com`; for GHE, `/api/v3` is stripped). Header-routed clones (`X-Warden-Provider: github` via `http.extraheader` with a literal `/<owner>/<repo>.git` URL) work too. LFS, partial clone, and submodules-with-creds are out of scope.

- **`httpproxy` SDK: `ResolveUpstream` and `GetAuthRoleFromRequest` hooks on `ProviderSpec`.** Providers that carry multiple protocols on the same mount can now opt into per-request upstream URL, credential extractor, header policy, and body-cap overrides (via a new `Dispatch` struct), and contribute the auth role from request context (HTTP Basic Auth username, custom header, etc.). The role-resolution chain is `X-Warden-Role` header > path-embedded role > `GetAuthRoleFromRequest` hook > `default_role`, so a hook that returns a non-empty role wins over the mount-level default; providers that leave the hook unset (it returns `""`) behave exactly as before, with `default_role` providing the fallback. The hook signature is `func(r *http.Request) string` — empty means "no contribution, fall back". As part of wiring this, `TransparentAuthRoleExtractor` (the in-tree interface the hook delegates through) simplified from `(string, bool)` to `string`, and `TransparentModeProvider` gained a `GetDefaultAuthRole() string` method so core can interleave the extractor between request-encoded role and the mount-level default; the previous `StreamingBackend.GetAuthRole` internal fallback to `DefaultAuthRole` moved into the new method. `ResolveUpstream` is the first consumer that adds `MaxBodySize` and `BypassBodyParsing` (the latter wired through a request-aware `StreamBodyParser.ShouldParseStreamBody`) to the dispatch shape, enabling protocols whose request bodies are binary or larger than the REST cap. (#247, #248)

- **`provider/sdk/githttp` framework for git-smart-HTTP-aware providers.** Extracts the host-agnostic scaffolding that powers the GitHub provider's Git smart-HTTP support (suffix detection, body-size constants, Basic Auth credential formatting, role extraction from the Basic Auth username, unauthenticated-probe gate) into a reusable SDK consumed via `githttp.BuildHooks(Options{...})`. Host-specific knobs (Basic Auth username, credential type, token field, REST→Git URL derivation) stay with each provider. The `github` provider's behaviour is unchanged; the `git_url` config field — which was declared but never read at runtime — is removed from the schema (operators who had it set now get a clear "unknown field" error on config write instead of a silent no-op).

- **`gitlab` provider gains Git smart-HTTP support.** Built on the new `provider/sdk/githttp` framework, the `gitlab` mount now proxies `git clone` / `fetch` / `push` alongside its REST API the same way `github` does. (#260)

- **`LIST /sys/providers` returns each mount's `path`.** Mirrors `handleProviderRead`, so an agent can hand the value straight to the `X-Warden-Provider` header for header-routed calls without re-deriving it from the map key or parsing `mount_url`; `Path` is also exposed on `api.MountOutput`. (#251)

### Bug Fixes

- **SigV4: client cancellation logs at debug, not error.** A client that disconnects mid-request (context cancellation) on a SigV4 provider no longer produces an error-level log line. (#297)

### Infrastructure

- **CI runs on `pull_request.edited`.** Retargeting a PR's base branch now fires a fresh CI run, instead of leaving the retargeted PR without one. (#288)

### Documentation

- **Operator READMEs for the `cert`, `jwt`, and `kubernetes` auth methods.** (#266, #267, #268)

- **`mcp_github` provider docs.** The authorization-code flow setup is rewritten around a GitHub App with user-token expiration enabled (a classic OAuth App issues no refresh token), with a Claude Code (`claude mcp add`) worked example, the role-to-spec mapping for acting as the App/PAT identity or the consenting user, the `mcp { }` policy section rewritten as body-authoritative, and corrected `rule_types` / `auto_auth_path` / spec-naming guidance. (#257, #258, #275, #284, #285, #290)

- **`mcp_aws` skill and operator README.** (#294)

- **`httpproxy` SDK: `Dispatch`, `ResolveUpstream`, and the role-extractor hooks are documented.** (#252)

- **Root README** updated to cover the MCP-server providers, on-behalf-of attribution, the Kubernetes auth method, and credential rotation.

### Chart

- Chart version bumped `0.3.0` → `0.3.1`. `appVersion` tracks the v0.15.0 binary; no template or values changes.

## [v0.14.0] — 2026-05-26

### Breaking Changes

- **`auth enable`, `provider enable`, `audit enable` take TYPE as a positional, like Vault.** The `-type` flag is gone; pass the type as the trailing argument (`warden auth enable jwt`, `warden provider enable aws`, `warden audit enable file`). The mount path still defaults to TYPE; override it with `-path=<mount>` (Vault's exact form). Migration: `-type=jwt jwt-prod` → `-path=jwt-prod jwt`; `-type=aws` → `aws`. In `-json` mode, if the payload carries a `type` field it must match the TYPE positional or the CLI rejects with a usage error. (#244)

- **All operator-facing documentation switched to single-dash long flags.** READMEs, the CHANGELOG, tutorial scripts, provider docs, and cobra help text now consistently spell flags as `-config`, `-output`, `-path`, etc. — matching the Vault muscle memory the binary's flag normalizer ([cmd/helpers/flagnorm.go](cmd/helpers/flagnorm.go)) was built for. Flag *registrations* in code remain `--foo` (cobra/pflag canonical), so `warden --help` still prints `--`. The binary already accepts both forms; this is a docs/UX cleanup, not a behavior change. (#232, #244)

- **JWT auth: `mode` field removed from `auth/{mount}/config` schema.** `mode=jwt|oidc` was redundant with the three mutually-exclusive key-source fields (`oidc_discovery_url`, `jwks_url`, `jwt_validation_pubkeys`) — the backend can derive everything it needs from which one is set. The schema field is gone; exactly one of those three key sources must now be provided, and the write returns `exactly one of oidc_discovery_url, jwks_url, or jwt_validation_pubkeys must be set (got N)` otherwise. Existing scripts passing `mode=jwt` / `mode=oidc` will emit a framework warning ("unknown field 'mode'") but continue to succeed — the framework treats unknown fields as non-fatal. The `mode` key is also no longer returned by `warden read auth/{mount}/config`. Drop the `mode=...` argument from any wrapping scripts. (#243)

- **`X-Warden-Role` header now overrides any role embedded in the URL.** Previously a role in `role/<role>/gateway/...` URL took priority over the header; now the header wins unconditionally in both header-routing mode and path-routing mode. The change aligns `X-Warden-Role` precedence with the brand-new `X-Warden-Provider` so the two headers obey one rule: header beats URL, URL beats default. `req.Path` and `HTTPRequest.URL.Path` are rewritten so the streaming backend's role parser sees the same role the auth resolver chooses. The skills shipped in-tree, the Helm chart, and the CLI never produce the URL-role + header-role combination, so the affected surface is likely zero — but any caller that today relied on URL-role winning over a stray `X-Warden-Role` header must drop the header or align it with the URL. (#239)

- **`/v1/sys/health` and `/v1/sys/leader`: `is_self` is renamed to `is_leader`.** The Vault legacy name was confusing in isolation ("self relative to what?") and the new name is symmetric across both endpoints. Any external script that grepped for `"is_self":` against these endpoints needs to be updated. (#230)

- **`/v1/sys/health`: `server_time_utc` (int64 Unix seconds) is replaced with `server_time` (RFC3339 string).** The new format is human-readable and sortable as text. The old integer field is gone, not aliased. (#230)

- **Listener HCL: `tls_enabled` is replaced by `tls_disable` (TLS on by default).** The listener block now treats TLS as the secure default. Configs with `tls_enabled = true` should drop the field; configs that previously omitted `tls_enabled` (or set it `false`) and intend to keep running plaintext must switch to `tls_disable = true`. Validation now rejects a listener that neither disables TLS nor supplies both `tls_cert_file` and `tls_key_file`, with the error naming both knobs explicitly. Dev mode (`warden server -dev`) sets `tls_disable = true` automatically so the loopback API stays reachable without certificates; the shipped `deploy/config/warden.hcl`, `e2e/configs/node{1,2,3}.hcl`, and the Helm chart's listener template were all updated to the new field. (#234)

- **Audit devices declared in the HCL server config.** New `audit "TYPE" "PATH" { description = "..." options = { ... } }` block, parsed alongside `listener`, `storage`, and `seal`. Devices declared this way are registered during unseal *before the API listener accepts traffic* — a misconfigured sink (unwritable path, missing parent directory, permission denied) is a hard startup error, not a half-initialized cluster. Declarative (HCL) and imperative (API-enabled) devices coexist at different paths; an HCL block colliding with an API-enabled path refuses to start, and declarative devices cannot be modified or deleted via `sys/audit/{path}` (operators edit HCL and restart instead). The reconciler on every unseal handles add / refresh-options / drop-from-config transitions, preserving each entry's accessor and HMAC salt across restarts so audit-log HMACs stay stable. `GET /v1/sys/audit` and `GET /v1/sys/audit/{path}` responses now expose a `declarative` boolean so operators can tell the two origins apart. The auto-create-default-on-first-unseal logic is **removed** — the Helm chart ships a working `audit "file"` block by default, dev mode (`warden server -dev`) intentionally ships no audit, and bare-binary operators add a one-line block to their HCL (or accept zero-audit + bootstrap via API). (#228)

### New Features

- **`warden status` subcommand.** New top-level CLI command that reports server health (initialized, sealed, standby, HA cluster role, leader address, active-since timestamp, server version) by wrapping `GET /v1/sys/health`. Honours the existing `-output table|json|ndjson|text` and `-fields` flags. Exit code is `0` on a healthy unsealed node (active or standby), `7` on a transport error, and `10` when the server reports sealed or uninitialized — scriptable so `if warden status; then ...` works in operator playbooks. The matching `(*api.Sys).Health` / `HealthWithContext` methods are added for SDK callers; the client allow-list now treats `429/501/503` from `/v1/sys/health` as decodable operational states instead of HTTP errors. (#230)

- **`/v1/sys/health` now returns cluster-aware fields.** The response body grows additively to include `ha_enabled`, `is_leader`, `leader_address`, `active_time` (RFC3339, only set on the active leader), and `version` (server build, surfaced through a new `HandlerProperties.Version` plumbed from `cmd.SetVersion`). Operators no longer need three round-trips (`/sys/health`, `/sys/leader`, `/sys/seal-status`) to assemble a status view. Leader lookup is gated on `!sealed && ha_enabled`, so a sealed HA node no longer logs an error on every k8s probe. (#230)

- **`:debug` image variant published on every release.** Each release tag now also publishes `ghcr.io/stephnangue/warden:v{X}-debug` and a moving `:debug` tag, built from the same multi-arch binary on `gcr.io/distroless/static-debian12:debug-nonroot` so operators can `kubectl exec -- sh` into a pod and inspect `/config`, `/app`, and the filesystem when something goes wrong. UID, GID, entrypoint, exposed port, and the `/config` mount contract are identical to the production `:nonroot` image, so swapping `image.tag=v{X}-debug` is a pure image change with no other values adjustments. The Kubernetes deployment guide gains a "Debugging inside the Warden container itself" troubleshooting subsection, and two pre-existing `--set image.tag=…` examples in the same guide were corrected to include the leading `v` prefix that the goreleaser-published tags use (`v0.12.0`, `v0.13.0`) — the prior `0.12.0` / `0.13.0` examples would have produced `ImagePullBackOff`. (#237)

- **`X-Warden-Provider` header for mount routing.** Non-agent clients (legacy SDKs that take a single-string `base_url`, hand-rolled curl, scripted tools) can now reach a provider without rewriting the URL. Send the request to `/v1/<literal-upstream-api-path>` with `X-Warden-Provider` naming the mount and `X-Warden-Role` naming the role, and the server synthesises the canonical `<mount>/role/<role>/gateway/<api>` shape before mount lookup. Multi-segment mount paths (`gitlab/prod`) are accepted; empty path segments and bare `..` are rejected as 400; unknown mounts fall through to the existing 404. `/v1/sys/...` never honours the header (400, not silent ignore) since the system backend has no notion of an upstream API. `HTTPRequest.URL.Path` is realigned with the synthesised path so the six providers that read `URL.Path` directly (vault, azure, gcp, alicloud, aws, httpproxy) see the same shape as a path-routed request. The header is added to every provider strip-list so it never leaks upstream. New `api.Client.SetProvider` / `WithProvider` helpers mirror the existing role/namespace pattern. (#238)

- **`X-Warden-Provider` is now rejected with 400 alongside a SigV4 Authorization header.** Combining the header-routing path mutation with a SigV4-signed request (`AWS4-HMAC-SHA256`, `ACS3-HMAC-SHA256`) would silently invalidate the client's signature and surface as a confusing 401. The synthesis block now detects the conflict and refuses up front with a hint pointing callers at the path-routed `/v1/<mount>/role/<role>/gateway/<api>` form. AWS-style SDKs (boto3, etc.) that sign requests with SigV4 should not set the provider header; non-agent JWT-bearing clients are unaffected. (#239)

- **Audit log: per-call actor attribution via `X-Warden-On-Behalf-Of`.** When an MCP-style concentrator authenticates to Warden once and then forwards calls on behalf of several upstream agents, the audit log used to record only the concentrator identity. A new `actors` array on `audit.Auth` carries `{subject, verified}` entries; any non-login request from an authenticated principal carrying `X-Warden-On-Behalf-Of: <name>` records the subject with `verified=false`. A regex validator guards the subject against header-injection, and the gate requires `te != nil` so an unauthenticated caller on a stream-unauthenticated path cannot plant an actor into the audit. The header is added to every provider strip-list so it never leaks upstream. (#235)

- **Audit log: verified actor attribution via the JWT `act` claim (RFC 8693 §4.1).** Same `Auth.actors` shape, populated from the standard token-exchange `act` claim emitted by IdPs that mint act-tokens for delegated chains. Entries land in the audit log with `verified=true`, distinguishing IdP-asserted delegation from the unverified `X-Warden-On-Behalf-Of` header. Pairs with the header-based path for environments where the upstream IdP can mint act-tokens; ignored cleanly on tokens that don't carry the claim. (#236)

- **JWT auth: static public keys (`jwt_validation_pubkeys`) now work.** The field was previously declared in the config schema but the backend returned `"static public keys not yet implemented, use jwks_url"` at runtime. The JWT auth method now parses each PEM entry as an RSA or ECDSA public key and validates incoming JWT signatures against the resulting static keyset — no JWKS endpoint required. Suitable for air-gapped clusters, CI/CD pipelines, and fixed-issuer workloads where neither OIDC discovery nor a reachable JWKS endpoint is available. `jwks_url` and `jwt_validation_pubkeys` are mutually exclusive within a single mount and the config write fails fast with a clear error if both are set. `SensitiveConfigFields()` now returns an empty list: CA certs (`oidc_discovery_ca_pem`, `jwks_ca_pem`) and static public keys are public material — masking them on config read was misleading and inconsistent with how the same fields are treated by other JWT auth implementations. (#242)

- **`-path` long flag on every path-taking CLI command.** `warden audit enable/disable/read`, `warden auth enable/disable/read`, `warden provider enable/disable/read`, and the basic `read`/`write`/`delete`/`list` commands all accept the mount path as `-path=<mount>` as an alternative to the trailing positional. Matches Vault's flag style end-to-end so the muscle memory of `vault secrets enable -path=foo aws` ports verbatim. Existing positional usage is unchanged. (#233)

- **CLI accepts Vault-style single-dash long flags.** Cobra/pflag is POSIX-strict, so `-format=json` would otherwise parse as `-f` taking value `ormat=json` and fail. A new normalizer in [cmd/helpers/flagnorm.go](cmd/helpers/flagnorm.go) preprocesses `os.Args` before `Execute()`: walks the command tree to collect every registered long-flag name, then rewrites any single-dash token whose name matches a known long flag to use double-dash. Short flags, the `--` terminator, completion subcommands, and tokens that don't match a known long flag pass through unchanged so pflag's error paths still fire on genuine typos. The `help` and `version` names are seeded explicitly because cobra adds those lazily per command. This is the runtime piece that makes the doc-wide `-config`/`-output`/`-path` style work for operators with Vault muscle memory. (#232)

- **Server config: warn-and-ignore unknown HCL keys.** A typo or stale field in `warden.hcl` (`cluster_name`, `ui`, `default_lease_ttl`, etc.) used to crash startup with an opaque `gohcl` error. The config loader now walks the body against the schemas derived from `Config{}` and its nested blocks, deletes any unrecognized attribute or block, and emits one `[WARN] config: ignoring unknown attribute "X" at <file:line:col>` line on stderr per removal so the typo stays visible. Known fields still parse and validate exactly as before — this is a one-way relaxation, not a schema loosening. New `LoadConfigWithLogger` / `LoadConfigDirWithLogger` entry points let the server pass a `Warner` (currently `StderrWarner`); the older `LoadConfig` / `LoadConfigDir` signatures silently prune so they stay drop-in for tests. (#234)

### Bug Fixes

- **Audit broker is fail-open at zero registered devices.** Previously `auditManager.LogRequest/LogResponse` returned `(continue=false, nil)` when no devices were registered, causing the request handler to block every non-streaming request with HTTP 500 — including `sys/audit/{path}`, so a freshly-installed cluster with no audit had no way to bootstrap one via the API. The broker now short-circuits to `(true, nil)` when zero devices are registered, and traffic flows. Once any device is registered (HCL or API) the broker becomes fail-closed again; running ≥2 devices is recommended to avoid wedge-lockout if one sink blocks. Devices that are registered but currently disabled (`Enabled()==false`) still fail-closed — that's an operator opt-in to "no audit," not the bootstrap window. (#228)

- **`POST /v1/sys/audit/{path}` (disable) no longer refuses to remove the last audit device.** The previous "cannot disable the last audit device: fail-closed mode" gate is gone — with the broker now fail-opening at zero, removing the last device is a valid operator choice (intentional unaudited bootstrap state). Declarative HCL-owned devices remain protected: those still error with "owned by an HCL audit declaration; edit the server config and restart instead." (#228)

- **`warden operator init` honours `-o json` / `WARDEN_OUTPUT=json`.** The init command was rendering the unseal-keys/root-token banner regardless of the global output flag, so IaC tooling that piped its output expecting the JSON envelope every other format-aware command produces parsed the banner text instead. Init now routes the result through `helpers.RenderMap`. JSON shape: `{unseal_keys, unseal_keys_base64, recovery_keys, recovery_keys_base64, root_token}`; empty slices serialize as `[]` (not `null`) so Shamir and auto-unseal modes share a stable schema. The human banner is preserved verbatim in table mode. (#231)

### Infrastructure

- **Helm-smoke job in CI.** `helm lint` and `kubeconform` validate manifest shape but never *run* it. Three recent classes of bug shipped past that gate — broken HCL inside the rendered ConfigMap in v0.13.1, image tag mismatches, read-only-filesystem path collisions — so a new `helm-smoke` job boots a real `kind` cluster, builds and loads a smoke image via `docker buildx`, installs the chart with single-replica static-seal values, runs `warden operator init`, asserts a chart-provisioned declarative audit device registered (`"declarative":true` in `warden audit list -o json`), and dumps `kubectl get all` + events + the last 200 lines of `warden-0` logs on any failure. ~5 min wall-clock, gated on the same path filter as `helm-lint` so Go-only changes do not trigger it. All test infrastructure lives in [deploy/helm/warden/ci/](deploy/helm/warden/ci/) — Helm's convention is that the `ci/` subdir is not packaged with the chart, so production artifacts are unaffected — and `bash ci/smoke.sh` reproduces the job locally on any laptop with kind + helm + docker buildx. (#229)

### Documentation

- **Tutorials updated for the audit-config redesign.** Both [vault-policy-hygiene](docs/tutorials/vault-policy-hygiene/README.md) and [aws-access-hygiene](docs/tutorials/aws-access-hygiene/README.md) used to rely on the auto-default audit device that's gone in v0.14.0. Their `warden-init.sh` wiring scripts now call `warden audit enable -file-path=./warden-audit.log -path=audit-default file` as their first step (idempotent, no-op on re-runs), and the README prose was rewritten to explain the broker fail-open posture instead of "no audit enable command needed." Existing `jq` walkthroughs that tail `warden-audit.log` continue to work unchanged. (#228)

- **AWS access hygiene tutorial added.** End-to-end demo of the *within-provider* dimension of discover-and-connect: a Goose agent audits IAM in a sandbox AWS account through four read-only lenses (inventory, recent usage, external exposure, effective access), publishes findings to Security Hub as ASFF, and posts a summary canvas to Slack — switching Warden roles between calls within a single AWS mount, with each role assuming a distinct narrowly-scoped IAM role via STS. Warden holds only the broker IAM user's static keys; the agent declares per-call intent via `AWS_ACCESS_KEY_ID`, and the audit log records each declared intent as `auth.role_name`. A hallucinated cross-role write — e.g. `BatchImportFindings` under the `iam-reader` intent — surfaces to the caller as a `permission denied` from AWS (the assumed role's narrow IAM policy refuses, not Warden's gateway policy), and the audit log captures the declared intent in `auth.role_name` so the deny pattern is identifiable after the fact as a hallucination signature. Tutorial ships as a four-script setup (`aws-init.sh`, `warden-init.sh`, `seed-aws.sh`, plus a Forgejo Actions workflow that runs Goose under a per-job OIDC JWT) with a thirteen-section README covering the operator setup, the discovery loop, the lens-based recipe, and a `jq`-driven audit-log walkthrough including a negative test. (#222, #223, #225, #226)

- **Root-README enterprise-control-plane bullets reworked.** Replaced "Discovery" with "Per-call least privilege" (the actual headline benefit — the agent picks a different role for every call). Renamed "Compromise-resilient" → "Compromise containment" with the WHY now upfront (Warden holds the upstream credentials, the agent never does). Added "Hallucination containment" between Audit and Compromise containment to cover the ambient-LLM-mistake case the original list didn't. Dropped "Self-describing capabilities" — its load-bearing claim (no SDK rebuild) is implicit in the per-call framing. (#224)

## [v0.13.2] — 2026-05-21

### New Features

- **Three new agent-facing provider skills wired into the registry.** Slack — URL pattern, bearer auth, POST-only convention, the `ok`-field error handling that Slack uses instead of HTTP status codes, body-parsing policies, static-token rotation (#215). Ansible Tower — registered behind a tightened slug-validation rule that now accepts underscores so `ansible_tower` validates (#219). Atlassian — one provider type covering Jira Cloud, Confluence Cloud v2, and Bitbucket Cloud, with the agent told to disambiguate via the operator-set mount description and the gotchas each product reliably trips on (Jira v3 ADF descriptions, Confluence v2 numeric `spaceId`, the `GET /search` → `POST /search/jql` deprecation, per-product pagination shapes) (#220). All three follow the existing seed-on-first-mount pattern.

- **Opt-in cert-manager integration for the Helm chart's TLS listener.** Setting `tls.certManager.enabled=true` renders a `cert-manager.io/v1` `Certificate` that produces the Secret the StatefulSet already mounts. Defaults are production-leaning: ECDSA P-256 with `rotationPolicy: Always`, 90-day duration / 15-day `renewBefore`, dnsNames auto-derived from the API and headless Service names, and `usages: [server auth]` (plus client auth when `tls.requireClientCert=true`). The Issuer/ClusterIssuer must already exist — the chart deliberately does not render one. Existing `tls.existingSecret` installs are unaffected; preflight validation rejects setting both `tls.existingSecret` and `tls.certManager.enabled` at once, and rejects `certManager` enabled with an empty `issuerRef.name`. Chart version `0.1.1` → `0.2.0`. (#214)

### Bug Fixes

- **CLI sends JWTs only via `Authorization: Bearer`, never as `X-Warden-Token`.** When `WARDEN_TOKEN` held a JWT, the CLI was setting both headers. The server's transparent-auth gate only fires when `X-Warden-Token` is empty, so implicit JWT auth was being skipped for every `sys/*` call: the JWT was treated as a Warden session token, failed the token-store lookup, and left `sys/*` requests without an identity. Affected `warden role list`, `warden provider list`, and `warden skill read <name>` — i.e. every agent discovery call. Gateway URLs (`<mount>/role/<role>/gateway/...`) went through the streaming branch and were unaffected. The fix detects the `eyJ` JWT prefix, sets `Authorization`, and calls `client.ClearToken()` so `X-Warden-Token` is never sent. (#216)

- **CI now runs the full check suite on release-tag pushes.** On a tag push, the tag sits on the same commit as `main`, so `dorny/paths-filter` computed `main...refs/tags/vX.Y.Z` as zero changed files and every filter returned false. `unit`, `helm-lint`, and `e2e` were then skipped via their `needs.changes.outputs.* == 'true'` gates — on the one ref where the full suite matters most. The `changes` job now force-emits `code=true` and `helm=true` for any ref under `refs/tags/*` before the filter runs. Non-tag pushes and pull requests keep the existing path-based gating intact. (#210)

### Documentation

- **Vault-policy-hygiene tutorial rewritten around the discover-and-connect model.** The mechanics are unchanged — a Goose agent audits OpenBao ACL policies, runs inference against an Anthropic-compatible LLM, and publishes the report to a Slack channel canvas, all under one Forgejo OIDC JWT — but the recipe now contains no URLs, role names, or channel IDs. The workflow exports three env vars (`WARDEN_ADDR`, `WARDEN_NAMESPACE`, `WARDEN_TOKEN`) plus an `ANTHROPIC_HOST`; the agent then asks Warden which roles its JWT can assume, which upstreams are mounted, picks the right combination for each step by reading operator-set descriptions, and fetches each upstream's skill for the exact call shape. (#218)

- **Skill catalog refinements driven by the tutorial rewrite.** `discovery.md` documents the `mount_url` no-re-prefix contract (with the failing-URL example agents tend to construct, `/v1/<ns>/<ns>/<mount>/...`) and adds an "If a call fails" recovery section with one-line summaries per error code, short-circuiting the runaway-retry loop. The Vault skill teaches "use whichever of `vault` or `bao` is on PATH" with a probe snippet, since some environments install one and some the other (both honour `VAULT_*` env vars). The Slack skill ships a full worked example for publishing a channel canvas. (#217)

- **Kubernetes deployment guide gains a Cleanup section.** Three concrete teardown flows: `helm uninstall` and what it does and does not delete (the chart owns its rendered objects; the namespace, operator-managed Secrets, and PostgreSQL are deliberately outside that scope so a reinstall picks the cluster back up without re-running `sys/init`); dev cleanup for the kind quickstart; production cleanup as a per-resource decision table calling out the data-loss risk of deleting the Transit unseal key or seal token without rekeying first. Also documents `helm rollback` as the way to undo a chart upgrade without touching state. (#211)

### Dependencies

- `azure/setup-helm` 4 → 5 in CI workflows. (#212)
- `github.com/aws/aws-sdk-go-v2/service/redshift` 1.62.7 → 1.62.8. (#213)

## [v0.13.1] — 2026-05-18

### Bug Fixes

- **Helm chart can now bring up a fresh deployment cleanly.** Three template defects in chart 0.1.0 prevented `helm install` from reaching a working pod on a clean cluster. (1) The chart's default image tag derivation produced `ghcr.io/stephnangue/warden:0.13.0` — `ImagePullBackOff` — because the release workflow strips the leading `v` from `appVersion` while `.goreleaser.yaml` publishes Docker tags as `v{{ .Version }}`. The default now resolves to `v` + `.Chart.AppVersion`, lining up with the published tag convention without touching any existing image tags. (2) `api_addr` and `cluster_addr` were rendered through Helm's `| quote`, which backslash-escaped the inner double quotes of `{{ env "POD_NAME" }}` and crashed the warden binary's env-interpolation pass at boot with `unexpected "\" in operand`. The strings are now hand-quoted, matching the working pattern already used for `WARDEN_POSTGRES_URL`. (3) The default file audit device created on first init writes the relative path `warden-audit.log`, which resolved against the container's `/app` working directory — read-only under `readOnlyRootFilesystem: true`, so init failed with `read-only file system`. The container now runs from `/tmp` (writable emptyDir) with an explicit `command: [/app/warden]` so the relative-path entrypoint still finds the binary. (#208)

### Chart

- Chart version bumped `0.1.0` → `0.1.1`. No app/binary or template-API changes beyond the three bug fixes above; configuration values are fully backward-compatible.

## [v0.13.0] — 2026-05-16

### New Features

- **First-party Helm chart for Kubernetes deployments.** New chart at `deploy/helm/warden/` deploys a 3-replica HA cluster as a `StatefulSet` with `podManagementPolicy: Parallel`, a ClusterIP API Service plus a `publishNotReadyAddresses: true` headless Service for per-pod DNS resolution of `api_addr` / `cluster_addr` and operator access pre-init, a dedicated `ServiceAccount` with `automountServiceAccountToken: false`, a `PodDisruptionBudget` with `maxUnavailable: 1`, topology spread across zones, and the Pod Security Standards "restricted" profile (`runAsNonRoot`, `readOnlyRootFilesystem`, `seccompProfile: RuntimeDefault`, all capabilities dropped). Production-leaning defaults plus a `values-dev.yaml` quickstart profile for kind / minikube. (#206)

- **OCI chart publishing on every release tag.** The release workflow now packages the chart, pins its `appVersion` to the git tag, pushes the OCI artifact to `oci://ghcr.io/stephnangue/charts`, and attaches the same tarball to the GitHub Release for air-gapped users. Refuses to publish a chart version that already exists in the registry. End users install with `helm install warden oci://ghcr.io/stephnangue/charts/warden --version 0.1.0` — no `helm repo add`, no source checkout. (#206)

- **`-config-dir` flag on `warden server`.** Merges every `*.hcl` file in a directory in lexical order, with later files overriding earlier ones. Enables a Kubernetes ConfigMap + Secret split where each owns a disjoint subset of HCL blocks without sacrificing single-file simplicity. Mutually exclusive with `-config` and `-dev`. (#204)

- **Environment-variable interpolation in HCL config files.** Config files are pre-processed through a Go-template pass exposing a single `env` function — `{{ env "POD_NAME" }}` resolves at load time from `os.Getenv`. Missing variables expand to the empty string (matches shell semantics). HCL's native `${...}` interpolation syntax is intentionally left untouched. (#204)

- **Helm-chart preflight validation.** `helm install` and `helm template` fail at template-render time with actionable messages when `tls.existingSecret`, the postgres connection URL, the Vault Transit address / keyName / token, or the static seal Secret is missing — instead of producing manifests that crash-loop at pod startup. (#206)

### Bug Fixes

- **`/v1/sys/health` query-parameter overrides are now applied in severity order (uninit > sealed > standby).** Previously, `?standbyok=true` returned 200 unconditionally for any standby pod — including sealed pods, which naturally have `standby=true` because they cannot acquire the HA lock. Kubernetes readiness probes using `?standbyok=true` would silently mark sealed pods Ready and route traffic to them. The duplicated parsing / range-check logic across overrides was also extracted into a single helper. (#205)

- **Anchored the `warden` binary `.gitignore` rule to the repo root.** The previous unanchored `warden` pattern was matching the `deploy/helm/warden/` chart directory in addition to the intended root binary, hiding the entire chart from version control. Changed to `/warden`. (#206)

### Documentation

- **Kubernetes deployment guide** at `docs/deployment/kubernetes.md`. Architecture overview, prerequisites, three install methods (OCI registry, release tarball, source repo), dev quickstart on kind, production install with Vault Transit auto-unseal, PostgreSQL options (Bitnami subchart, CloudNativePG cluster, managed Postgres), first-time `/v1/sys/init` runbook, rolling-upgrade and seal-token-rotation procedures, and troubleshooting for the common failure modes. README gets a short Kubernetes section pointing at the guide. (#206)

- **`{{ env "VAR" }}` interpolation example** added to the commented HCL at `deploy/config/warden.hcl`. (#204)

### Testing

- **Filled in the previously-empty `config` package test surface** — `LoadConfig` validation rules (rotation-period bounds, `ip_binding_policy`, listener TLS, `cluster_addr` URL format, cluster-tuning duration fields), `DevConfig` defaults, `GetListenerByType`, `StorageBlock.Config` and `KMS.Config` map serialization, `KMS.IsDisabled` semantics, and direct `mergeConfig` behavior (scalar override, pointer / slice replace-wholesale, bool one-way, int non-zero override). Package coverage went from 0 % to 75 %. (#204)

- **`TestParseHealthStatusOverrides` grew from 8 to 16 sub-cases**, with the new ones covering the precedence pairs that the bug fix introduces (`standbyok` no longer masks sealed, `sealedcode` no longer masks uninit, etc.). (#205)

- **Helm-chart lint job in CI** running `helm lint` and `helm template ... | kubeconform -strict` against both the production and dev value profiles. Path-filter-gated so Go-only changes do not trigger it. (#206)

## [v0.12.0] — 2026-05-13

### Breaking Changes

- **`-format` / `-f` flag removed.** Replaced by a global persistent `-output` / `-o` flag (`table`, `json`, `ndjson`, `text`). Autodetects `table` on a TTY, `json` when piped or redirected. Honors `WARDEN_OUTPUT`.
- **CLI success and empty-list messages are now JSON in non-table modes.** Plain-text strings like `Success! Enabled ...`, `Successfully deleted ...`, and `No providers enabled` become structured envelopes (`{"path": "...", "enabled": true}`, `{"deleted": true}`, `[]`). Scripts that grep the human strings need to update; agents already parse JSON. Pass `-o table` to keep the human form.
- **Top-level `skills/` directory removed.** Foundation skills moved to embedded seed data; provider skills moved into their owning provider package (`provider/<type>/skill.md`). Agents fetch skills from the runtime registry — `warden skill read <name> -raw` or `GET /v1/sys/skills/<name>` — rather than reading them from a repo checkout. `AGENTS.md` was rewritten to point at the new surface.

### New Features

- **Skill registry — agent-facing capability catalog served by the cluster.** New `/v1/sys/skills` API and `warden skill {list, read, create, update, delete}` CLI. Foundation skills (`discovery`, `foundation`, `troubleshooting`) seed at first unseal; per-provider skills (`aws`, `vault`, `openai`, `github`, `rds`, `scaleway`) seed the first time a provider of that type is mounted — the catalog reflects what the cluster actually exposes. Reads are open to any namespace token; writes are root-only. Operator edits and deletions are sticky across restarts.
- **`mount_url` field on `/v1/sys/providers` responses.** Returns the relative URL path with namespace and mount baked in (e.g., `/v1/team-data/aws/`). Agents prepend `$WARDEN_ADDR` plus the per-provider suffix from the skill (`gateway`, `role/<role>/gateway`, `access/<grant>`) — no string surgery on `$WARDEN_NAMESPACE`. Surfaced on `MountOutput.MountURL` and through `warden provider list` / `read`.
- **`-json` payload on every mutating typed command.** Accepts a JSON literal, `@file.json`, or `-` (stdin) on `cred source create/update`, `cred spec create/update`, `auth enable`, `audit enable`, `namespace create/update`, `provider enable`. Mutually exclusive with the typed flags (combining errors with exit `2`). Composes with `-dry-run`.
- **Global `-dry-run` / `-D` flag — local schema validation, no server round-trip.** Fetches the operation's schema from `/v1/sys/schema?path=<path>`, validates the payload structurally (required fields, unknown-field detection with "did you mean" hints, type and enum checks), and exits without sending the request. Catches hallucinated parameters before they hit the wire. Honors `WARDEN_DRY_RUN`. Wired into every mutating CLI command.
- **`warden role list` CLI command.** Agent-facing role introspection over `/v1/sys/introspect/roles`. Lists `{name, description, auth_path}` for every role the caller's identity (JWT or TLS client cert) can assume in the namespace. Composes with `-output` and `-fields`; per-mount failures surface on stderr without changing the exit code.
- **`warden schema` CLI command.** Agent-facing OpenAPI projection. Three modes: `warden schema PATH` (single path, friendly shape with merged body fields and `sensitive` flags); `warden schema --list` (every path in the namespace, NDJSON-friendly); `warden schema PATH -raw` (raw OpenAPI fragment for codegen tools).
- **`warden path-help` honors the `-output` framework.** Returns `{"help": "..."}` in `json`/`ndjson`/`text` modes; prose in `table` mode. Missing help exits `6` (`not_found`) instead of silently exiting `0`.
- **Server-side OpenAPI 3.0 schema endpoint** at `GET /v1/sys/schema` (and the Vault-compatible alias `GET /v1/sys/internal/specs/openapi`). Returns a namespace-scoped document covering `sys/*` plus every framework-based mount reachable in the caller's namespace. `?path=<path>` projects to a single operation.
- **Input hardening at the CLI boundary.** Three validators in `cmd/helpers/path.go` reject malformed inputs before any HTTP call, classified as exit `3` (`invalid_input`): `ValidatePath` (path traversal, absolute paths, control bytes, `?`/`#`/`%`); `ValidateHeaderValue` (CR/LF injection in `-namespace` / `-role`); `ValidateIdentifier` (`-type` on cred-source/spec create).
- **Global `-output` / `-o` flag with TTY autodetect.** Persistent flag for `table`, `json`, `ndjson`, `text`. Defaults to `table` on a terminal, `json` when piped — agents and scripts get machine-readable output without configuration.
- **Global `-fields` / `-F` flag for context-window discipline.** Comma-separated dot-paths project structured output to only the requested fields (e.g., `-fields name,rules.*.path`; `*` matches every key/element at a level). Honors `WARDEN_FIELDS`. Keeps agent context windows small.
- **Structured JSON errors and stable exit codes.** Every CLI failure produces a category-specific exit code and (in JSON/NDJSON modes) a `{"error": {code, message, hint}}` envelope on stderr. Stable codes: `usage` (2), `invalid_input` (3), `auth_required` (4), `forbidden` (5), `not_found` (6), `network` (7), `server` (8), `conflict` (9), `unknown` (1).

### Bug Fixes

- **AB-BA deadlock in the namespace deletion path.** Rapid namespace create/delete cycles could wedge a node: cleanup held `mountsLock` and needed the `NamespaceStore` lock via `persistMounts → ListNamespaces`, while a concurrent `CreateNamespace` held them in the opposite order. `persistMounts` now uses the namespace already in `ctx` when removing a single mount instead of calling `ListNamespaces`. Fallback to the "list all" behavior is preserved for the unusual case where `ctx` carries no namespace.

### Documentation

- **`docs/agent-flow.md` — system-side reference for the agent end-to-end flow.** Runtime contract, bootstrap prompt, five-step discovery loop, per-provider recipe variability, error handling, caching, and a trust-boundary diagram. Complements the in-binary `discovery` / `foundation` / `troubleshooting` skills.
- **README polish.** Discover-then-connect section expanded to all three introspection calls. New "Self-describing capabilities" bullet. Identity-bound-access bullet reframed around one-identity-for-all-upstreams. Compromise-resilient bullet leads with the prompt-injection / jailbreak threat model. Auth-method table's "Best For" column replaced with "How the agent presents the credential to its SDK" — the JWT goes in whichever slot the upstream SDK expects (AWS_SECRET_ACCESS_KEY, OPENAI_API_KEY, X-Vault-Token, Authorization: Bearer); cert mode uses a placeholder once TLS proves identity.

### Removed

- **`warden login` CLI command.** Deleted along with its `cmd/login` package. The server-side `/auth/jwt/login` and `/auth/cert/login` endpoints have returned `400` since v0.6.0; clients have authenticated implicitly (`WARDEN_TOKEN`, `WARDEN_CLIENT_CERT`/`KEY`, or `Authorization: Bearer`) since then. The lower-level `api/auth/jwt` and `api/auth/cert` packages remain.

## [v0.11.0] — 2026-04-20

### New Features

- **Agent Role Introspection** — New self-describing API that lets an autonomous agent discover the roles it may assume by presenting only its identity vehicle (JWT bearer or TLS client certificate). Removes the need to distribute role names to agents out-of-band, which does not scale for agents that interact with many external systems. Shipped in three layers:
  - `description` free-text field on JWT and certificate roles, plumbed through role CRUD and surfaced to introspection consumers. Backwards compatible with roles persisted before the field existed. (#162)
  - `GET /v1/auth/{mount}/introspect/roles` on both JWT and certificate backends. Each backend iterates its own roles and reuses its login-time constraint matchers (bound claims and URI patterns for JWT, cert constraint checks for cert), returning only the roles the presented credential could actually satisfy within that mount. Factored a shared `matchRole` helper so login and introspection cannot drift on which claims are enforced. (#163)
  - `GET /v1/sys/introspect/roles` system-backend aggregator that detects the caller's credential type, collects all matching auth mounts in the caller's namespace, fans out to each mount's per-backend introspect path in parallel (capped at 10 concurrent goroutines), and returns the aggregated, sorted role set with a per-mount `warnings[]` channel. Mounts that do not implement introspection are silently skipped so support can roll out incrementally. (#166)

- **`dualgateway` framework for dual-mode gateway providers** — New shared framework for providers that auto-detect between REST API proxying and S3-compatible object storage (SigV4 verify/re-sign/forward) on a per-request basis. Providers supply a `ProviderSpec` describing their differences (auth strategy, S3 endpoint format, credential type); the framework handles transport, token extraction, transparent auth, config CRUD, and SigV4 lifecycle. Introduced alongside the Scaleway and OVH dual-mode providers. (#148, #149)

- **Scaleway Provider** — New dual-mode (REST + S3) provider for the Scaleway API, built on `dualgateway`. Object-storage requests are verified and re-signed via SigV4 to Scaleway's S3-compatible endpoints. (#148)

- **Sentry Provider** — New streaming gateway provider for the Sentry REST API. (#153)

- **Grafana Provider** — New streaming gateway provider for the Grafana HTTP API, plus a source driver that programmatically provisions and rotates service-account tokens scoped by `orgID`. (#155)

- **Atlassian Provider** — New dual-mode gateway provider with auth for both Atlassian Cloud and Data Center deployments. (#157)

- **Prometheus Provider** — New streaming gateway provider for the Prometheus HTTP API. (#158)

- **Honeycomb Provider** — New streaming gateway provider for the Honeycomb REST API, plus a matching source driver. (#159)

- **IBM Cloud Provider** — New dual-mode gateway provider for the IBM Cloud APIs, paired with the `ibm` credential driver introduced in v0.10.0 and with dynamic Vault/OpenBao credential sourcing. (#161)

- **OVH Provider upgraded to dual-mode** — The OVH provider (introduced in v0.10.0 as REST-only) now operates in dual-mode via `dualgateway`, and ships with a new OVH source driver that mints OVH credentials via OAuth2. (#149, #151)

- **Cloudflare Provider upgraded to dual-mode with R2 S3 support** — The Cloudflare provider (introduced in v0.10.0) now operates in dual-mode via `dualgateway` and adds proxying for Cloudflare R2's S3-compatible API. (#150)

### Bug Fixes

- **Dynamic S3 credentials now have a TTL tied to the OAuth2 token lifetime** — Previously, dynamic S3 credentials could outlive the OAuth2 token that authorized them. The TTL is now bounded by the token lifetime, closing a credential-exposure window. (#152)

- **Grafana leaseID now encodes `orgID` to prevent service-account leak** — The Grafana source driver's leaseID derivation omitted the organization ID, which could cause lease collisions across tenants and, in the worst case, return another tenant's service account. leaseID now incorporates `orgID`. (#156)

### Infrastructure

- **Dependency updates** — Bumped Go minor/patch dependencies in two batches (#154: 3 updates, #164: 7 updates).

### Documentation

- **README revamp for AI-agent audience** — Rewrote the primary README to position Warden as infrastructure for autonomous AI agents. Motivating examples and Getting Started flow refactored accordingly. (#160)

- **Architecture and provider reference split into `docs/`** — Extracted detailed architecture and provider descriptions out of the README into standalone docs under `docs/`. Expanded the MCP server framing. (#165)

## [v0.10.0] — 2026-04-09

### New Features

- **OVH Provider** — New streaming gateway provider for the OVHcloud REST API. Proxies requests to account info, cloud projects, domains, and IPs with automatic credential injection. Supports OAuth2 client credentials and Vault/OpenBao credential sources. Multi-region support (EU, Canada, US). (#127)

- **Datadog Provider** — New streaming gateway provider for the Datadog REST API. Proxies requests to metrics, monitors, dashboards, logs, and events. Injects `DD-API-KEY` and `DD-APPLICATION-KEY` headers. Multi-site support (US1, US3, US5, EU1, AP1, AP2, US1-FED). Supports static API keys and Vault/OpenBao credential sources. (#129)

- **Cohere Provider** — New streaming gateway provider for the Cohere API. Proxies requests to chat, embed, rerank, generate, and models endpoints. Bearer token auth with support for v1 and v2 API endpoints, streaming chat, and request-body policies for model and token restrictions. (#130)

- **Elastic Provider** — New streaming gateway provider for the Elasticsearch REST API. Proxies requests to search, index, cluster, and security endpoints. Supports three credential modes: static API keys, Elasticsearch driver with programmatic key rotation (72-hour default), and Vault/OpenBao. Role descriptor support for scoped permissions. (#132)

- **Dynatrace Provider** — New streaming gateway provider for the Dynatrace REST API. Proxies requests to entities, metrics, logs, problems, settings, and tokens. Supports API token auth (`Api-Token` header) and OAuth2 client credentials. Covers both Environment API and Platform API. (#133)

- **Splunk Provider** — New streaming gateway provider for the Splunk REST API. Proxies requests to search jobs, saved searches, dashboards, indexes, and token management. Bearer token auth with HTTPS validation. Supports namespace-scoped endpoints (`/servicesNS/`). Compatible with Splunk Enterprise (v7.3+) and Splunk Cloud (v8.0.2007+). (#135)

- **New Relic Provider** — New streaming gateway provider for the New Relic REST API v2 and NerdGraph (GraphQL) API. Injects `Api-Key` header. Supports NRQL queries, entity search, and dashboard management. Multi-datacenter support (US, EU). (#135, #136)

- **Kubernetes Provider** — New streaming gateway provider for the Kubernetes API server. Proxies requests to pods, deployments, services, and namespaces. Mints short-lived ServiceAccount tokens via the TokenRequest API with automatic rotation. Audience-scoped tokens for multi-tenant security. Configurable TTL (10m–48h, default 1h). (#137)

- **TFE Provider** — New streaming gateway provider for Terraform Enterprise and HCP Terraform. Proxies requests to organizations, workspaces, runs, state versions, variables, and projects. Bearer token auth with JSON:API (`application/vnd.api+json`) support. Supports user, team, and organization token types. (#142)

- **Cloudflare Provider** — New streaming gateway provider for the Cloudflare API v4. Proxies requests to zones, DNS records, workers, and accounts. API token auth with token verification via `/user/tokens/verify`. (#144)

- **Ansible Tower Provider** — New streaming gateway provider for the Ansible Tower/AWX/AAP REST API. Proxies requests to job templates, jobs, inventories, projects, hosts, and workflow templates. Bearer auth with Personal Access Tokens (PAT). Supports Ansible Tower (v3.5+), AWX (v18.0+), and Red Hat Ansible Automation Platform (v2.0+). (#145)

- **IBM Cloud Credential Driver (`ibm`)** — New credential source driver for IBM Cloud. Mints IAM bearer tokens from IBM Cloud API keys via the IAM token exchange endpoint. Supports automatic source API key rotation with a 2-minute default activation delay. Account ID discovery from API key. (#128)

- **Extra OAuth2 Token Form Parameters** — The OAuth2 credential driver now supports arbitrary additional form parameters via `token_param.*` config keys (e.g., `token_param.resource=urn:dtaccount:123`). Core fields (`grant_type`, `client_id`, `client_secret`) are protected from override. Enables providers like Dynatrace that require non-standard OAuth2 form fields. (#131)

- **`ca_data` and `tls_skip_verify` across all providers and drivers** — Standardized TLS configuration across the entire codebase. All providers and all credential drivers now support `ca_data` (inline PEM CA certificate) and `tls_skip_verify` config options via a shared TLS helper. When `tls_skip_verify=true`, `http://` URLs are permitted for dev/test environments. (#140)

### Improvements

- **Lazy transport initialization** — Refactored transport creation from eager package-level initialization to lazy initialization via `sync.Once` factory pattern. Transports are only created when a provider is actually mounted, eliminating unnecessary startup overhead and background goroutines. (#138)

### Bug Fixes

- **httpproxy data races, HTTP/2 regression, and validation gaps** — Extended mutex coverage to protect `providerURL`, `MaxBodySize`, `Timeout`, `Proxy.Transport`, `tlsSkipVerify`, and `caData` from concurrent access. Fixed `NewTransportWithTLS` silently breaking HTTP/2 by configuring HTTP/2 after TLS finalization. Reject `max_body_size=0` with bounds validation (100 MB cap). Made `DefaultTokenExtractor` case-insensitive for the Bearer scheme per RFC 7235. (#143)

- **Elastic API key expiration default** — Set default API key expiration to 1 hour when no explicit expiration is configured. (#134)

- **Flaky `TestOmitResponseFields` test** — Fixed race condition in the `omit_entire_response` test subcase. (#139)

- **Provider README inaccuracies** — Corrected GitLab `renew-secret` endpoint path and other documentation errors across provider READMEs. (#141)

- **CBP policy wildcard usage** — Corrected `*` vs `+` wildcard usage in capability-based policy examples across all provider READMEs. (#146)

### Infrastructure

- **Dependency updates** — Bumped `github.com/go-jose/go-jose/v4` from 4.1.3 to 4.1.4 (#112). Updated Go minor/patch dependencies (#125).
- **CI** — Bumped `codecov/codecov-action` from v5 to v6 (#124).

### Documentation

- **Provider READMEs** — Added full quickstart guides, configuration reference tables, and policy examples for all 11 new providers (OVH, Datadog, Cohere, Elastic, Dynatrace, Splunk, New Relic, Kubernetes, TFE, Cloudflare, Ansible Tower).
- **Self-hosted TLS examples** — Added custom CA and HTTP dev-mode configuration examples to GitLab, GitHub, Elastic, Splunk, ServiceNow, and Kubernetes READMEs. (#140)
- **CBP policy wildcard corrections** — Fixed wildcard usage across all existing provider READMEs. (#146)

## [v0.9.1] — 2026-04-06

### Bug Fixes

- **`-type` flag no longer required on `cred spec create`** — The CLI enforced `-type` as required even though the server can infer the credential type from the source driver. The flag is now optional, matching the server-side behavior documented since v0.7.0. (#111)

### Documentation

- **AWS Provider README** — Added Vault/OpenBao credential source section with `static_aws` and `dynamic_aws` mint method examples and configuration reference tables.
- **Quickstart paths** — Fixed docker-compose quickstart file path in all provider READMEs (`deploy/docker-compose.quickstart.yml` → `docker-compose.quickstart.yml`).

### Infrastructure

- **Vault init script** — Added `secret/data/*` read/list capabilities to the Vault policy, enabling KV v2 secret access for the `static_apikey` and `static_aws` mint methods.

## [v0.9.0] — 2026-04-06

### Breaking Changes

- **`kv2_static` mint method removed** — Replaced by `static_aws`. Existing credential specs using `mint_method=kv2_static` must be updated to `mint_method=static_aws`. The `kv2_mount` and `secret_path` config fields are unchanged.

- **`dynamic_database` mint method removed** — The Vault database engine mint method has been removed from the Vault driver. Credential specs using `mint_method=dynamic_database` will no longer work.

### New Features

- **`static_apikey` mint method** — Fetch static API keys from Vault/OpenBao KV v2 and infer the `api_key` credential type. Allows any provider that uses API keys (OpenAI, Anthropic, Mistral, Slack, PagerDuty, ServiceNow) to store secrets in Vault instead of directly in Warden.

- **`dynamic_gcp` mint method** — Generate GCP OAuth2 access tokens via the Vault GCP secret engine. Supports both `roleset` and `static-account` role types. No service account key needs to be stored in Warden.

- **`oauth2` mint method** — Fetch OAuth2 bearer tokens via a Vault/OpenBao OAuth2 secret engine plugin (compatible with openbao-plugin-secrets-oauthapp). Infers the `oauth_bearer_token` credential type. TTL is computed from the plugin's `expire_time` response field.

- **Vault as universal credential source** — The `api_key`, `gcp_access_token`, and `oauth_bearer_token` credential types now accept `hvault` as a valid source type, in addition to their native source types. This enables centralized secret management through Vault/OpenBao for all providers.

### Documentation

- **Provider READMEs** — Added Vault/OpenBao credential source examples and configuration reference tables to PagerDuty, ServiceNow, OpenAI, Anthropic, Mistral, Slack, and GCP provider READMEs.
- **Vault Provider README** — Updated mint methods table with all new methods (`static_aws`, `static_apikey`, `dynamic_gcp`, `oauth2`) and added configuration reference sections.

## [v0.8.0] — 2026-04-04

### Breaking Changes

- **`apikey` replaces per-provider source types** — The source types `anthropic`, `openai`, `mistral`, `slack`, and `pagerduty` have been removed. A single `apikey` driver type handles all static API key providers. Existing sources must be recreated with `-type=apikey` and explicit config fields. Source type constants `SourceTypeAnthropic`, `SourceTypeOpenAI`, `SourceTypeMistral`, `SourceTypeSlack`, and `SourceTypePagerDuty` are removed from the Go API.

- **`oauth2` replaces `pagerduty_oauth2`** — The `pagerduty_oauth2` source type has been removed. A single `oauth2` driver type handles all OAuth2 client credentials providers. `token_url` is now a required field (no provider-specific defaults). Source type constant `SourceTypePagerDutyOAuth` is removed from the Go API.

### New Features

- **Generic API Key Driver (`apikey`)** — Single config-driven credential source driver for any API key provider. Configurable via source config: `api_url`, `verify_endpoint`, `verify_method`, `auth_header_type` (`bearer`/`token`/`custom_header`), `auth_header_name`, `extra_headers` (comma-separated `key:value` pairs for static headers like `anthropic-version:2023-06-01`), `optional_metadata` (comma-separated spec fields to forward), and `display_name`.

- **Generic OAuth2 Driver (`oauth2`)** — Single config-driven credential source driver for any OAuth2 client credentials provider. Configurable via source config: `client_id`, `client_secret`, `token_url` (required), `default_scopes`, `verify_url`, `verify_method`, `auth_header_type`, `auth_header_name`, and `display_name`.

### Removed

- **`static_apikey_providers.go`** — Per-provider config definitions (`AnthropicProvider`, `OpenAIProvider`, `MistralProvider`, `SlackProvider`, `PagerDutyProvider`) and the `APIKeyProviderConfig` struct.
- **`OAuth2ProviderConfig`** — Per-provider OAuth2 config definitions (`PagerDutyOAuth2Provider`) and the `OAuth2ProviderConfig` struct.
- **`AuthHeaderFunc`** type — Replaced by declarative `auth_header_type`/`auth_header_name` config fields.

### Documentation

- **Provider READMEs** — Updated all credential source creation examples and config reference tables for the generic `apikey` and `oauth2` driver types (Anthropic, OpenAI, Mistral, Slack, PagerDuty).

## [v0.7.0] — 2026-04-03

### New Features

- **PagerDuty Provider** — New streaming gateway provider for the PagerDuty REST API v2. Proxies requests to incidents, services, users, schedules, and escalation policies with automatic credential injection. Supports two credential modes: static API tokens and OAuth2 client credentials.

- **Generic OAuth2 Client Credentials Driver** — New reusable credential driver that exchanges `client_id`/`client_secret` for bearer tokens via the standard OAuth2 client credentials grant (RFC 6749). Parameterized by an `OAuth2ProviderConfig` struct — adding a new OAuth2 provider requires only a config definition, no custom driver code. PagerDuty is the first provider to use it; future OAuth2 providers (Datadog, Twilio, etc.) can reuse it directly.

- **OAuth Bearer Token Credential Type** — New `oauth_bearer_token` credential type for OAuth2-minted bearer tokens. Tokens have a TTL from the provider's `expires_in` response and are minted on demand when leases expire. Primary field is `api_key` for compatibility with `BearerAPIKeyExtractor`.

- **HTTP Proxy Framework** — Extracted a generic `httpproxy` framework from the provider implementations. All streaming providers (Anthropic, GitHub, GitLab, Mistral, OpenAI, PagerDuty, Slack) now share a single `ProviderSpec`-based implementation, reducing per-provider code from ~500 lines to ~30 lines. (#114)

- **Credential Type Inference** — The `-type` flag on `warden cred spec create` is now optional. When omitted, the credential type is inferred from the source driver via `InferCredentialType`. All provider READMEs updated to omit the flag. (#111)

- **Slack Provider** — New streaming gateway provider for the Slack Web API with body parsing for policy evaluation on request fields (channel, text, user). (#97)

- **`?role=` Query Parameter** — Non-gateway backends now accept a `?role=` query parameter as an alternative to the `X-Warden-Role` header or URL path segment. (#108)

### Improvements

- **Unified Static API Key Driver** — Replaced four separate API key drivers (Anthropic, OpenAI, Mistral, Slack) with a single `StaticAPIKeyDriver` parameterized by `APIKeyProviderConfig`. (#111)

### Bug Fixes

- **SQL Server Removal** — Removed SQL Server physical storage backend. (#92)
- **CI Permissions** — Added explicit permissions block to CI workflow. (#99)

### Infrastructure

- **Test Coverage** — Increased test coverage across all packages. (#110)
- **Badges** — Added pkg.go.dev and Codecov badges. (#109)
- **Dependency Updates** — Bumped Go minor/patch dependencies. (#98)

### Documentation

- **Provider READMEs** — Removed `-type` from all `cred spec create` examples (now inferred). Added PagerDuty provider README with full quickstart for both static API token and OAuth2 client credentials modes.

## [v0.6.0] — 2026-03-27

### Breaking Changes

- **Transparent is Now the Only Authentication Mode** — The `token_type` field has been removed from auth method configs and roles. All authentication is now implicit: JWT backends always use `jwt_role`, cert backends always use `cert_role`. The `"warden"` token type alias and `warden_crypto_token` are no longer available. Existing stored roles are migrated automatically on load.

- **Explicit Login Blocked** — Calling `/auth/jwt/login` or `/auth/cert/login` directly now returns `400 Bad Request` for all roles. Clients authenticate implicitly by passing their JWT or certificate directly to the gateway endpoint.

- **`transparent_mode` Config Field Removed** — The `transparent_mode` boolean on provider configs has been removed. The `auto_auth_path` field (required on all providers) controls which auth backend is used for implicit authentication. Remove `"transparent_mode": true` from existing provider config payloads.

### New Features

- **AWS Transparent Mode with SigV4 Re-signing** — The AWS provider now supports transparent mode. AWS SDK clients authenticate via JWT or TLS certificate without Warden-specific tokens. The gateway intercepts SigV4-signed requests, verifies the client signature, then re-signs with real AWS credentials. Supports `aws-chunked` streaming uploads (S3 PutObject) by stripping chunk signatures and forwarding the decoded body. (#89)

- **RDS Provider (Access Backend)** — New provider type that vends credentials directly instead of proxying traffic. The RDS provider issues short-lived IAM authentication tokens for PostgreSQL and MySQL on RDS/Aurora. Introduces the access backend framework for credential-vending providers. (#88)

- **TLS in Dev Mode** — New `-dev-tls` and `-dev-tls-san` flags generate a self-signed TLS certificate at startup, enabling HTTPS in development without manual certificate management. (#86)

### Removed

- **`warden_crypto_token`** — The self-contained barrier-encrypted token type has been removed along with all crypto token code paths.

- **`token_type` API Field** — Removed from auth method config and role endpoints. The field is no longer accepted in write requests or returned in read responses.

- **`ValidTokenTypes` Backend Config** — Removed from the internal `logical.BackendConfig` struct. Auth backends no longer receive or validate a list of allowed token types.

### Infrastructure

- **SigV4 E2E Test Fix** — Fixed SigV4 forwarding tests that incorrectly treated HTTP 403 from upstream AWS (fake credentials rejected) as a Warden signature verification failure.

### Documentation

- **Provider READMEs** — Removed `token_type` and `transparent_mode` from all config examples and reference tables. Removed "Explicit Login with Certificates" sections. Updated quickstart instructions with PATH export steps. (#83, #84, #85)

## [v0.5.0] — 2026-03-20

### New Features

- **Anthropic AI Provider** — Native Anthropic provider with streaming gateway proxy, transparent mode, and policy evaluation on AI request fields (model, max_tokens, stream, temperature). Injects `x-api-key` and `anthropic-version: 2023-06-01` headers (differs from OpenAI/Mistral Bearer auth). Token extraction supports `X-Warden-Token`, `x-api-key`, and `Authorization: Bearer` for native Anthropic SDK, Claude Code, and Claude Desktop compatibility. Credential driver with SpecVerifier validates API keys at spec creation via `GET /v1/models`. (#81)

- **Warden Crypto Token** — New `warden_crypto_token` self-contained token type for stateless token validation. (#77)

- **`@file` Support for Write Command** — The `warden write` command now supports `@file` syntax to read values from files. (#72)

### Bug Fixes

- **X-Warden-Token Header** — Fixed token header handling and updated README logo. Fixed namespace list flag. (#73)

- **Remove OpenBao Internal Packages** — Removed dependency on OpenBao internal packages and added listener address logging. (#78)

### Documentation

- **Anthropic Provider README** — Full quickstart guide with JWT/cert auth setup, credential source/spec creation, policy examples (model restrictions for Claude models), Anthropic SDK, Claude Code, and Claude Desktop usage examples.

- **README Badges** — Added OpenBao Integrator, CI, release, Go Report Card, license, and Go version badges. (#74)

- **Cert Auth TLS Prerequisite** — Documented that certificate authentication requires TLS on the Warden listener. (#72)

### Infrastructure

- **Dependency Updates** — Bumped `dorny/paths-filter` from 3 to 4 (#75), updated Go minor/patch dependencies (#80), bumped `google.golang.org/grpc` to 1.79.3 (#79).

## [v0.4.1] — 2026-03-13

### Bug Fixes

- **AWS SigV4 Content-Length Signature Mismatch** — Fixed AWS gateway signature verification failing on all POST requests (EC2, DynamoDB, etc.). The AWS SDK v4 signer automatically includes `content-length` in canonical headers when `ContentLength > 0`, but most AWS clients (including the AWS CLI) do not sign `content-length`. The server now respects the client's `SignedHeaders` list and only includes `content-length` in the canonical request when the client actually signed it.

## [v0.4.0] — 2026-03-12

### New Features

- **TLS Certificate Authentication Method** — New `cert` auth backend supporting direct mTLS (client certificate from the TLS connection) and forwarded certificate modes (via X-Forwarded-Client-Cert / X-SSL-Client-Cert headers). Role-based constraints include allowed common names, DNS/Email/URI SANs (glob patterns), organizational units, and organizations. Principal identity can be extracted from CN, DNS SAN, Email SAN, URI SAN, serial number, or SPIFFE ID. Certificate revocation is supported via CRL, OCSP, or best-effort (OCSP with CRL fallback). Per-role or global CA certificate bundles for chain validation. Fingerprint-based token caching in transparent mode. Generic error messages prevent information leakage.

- **SPIFFE Support Across Auth Methods** — Both the JWT and cert auth methods now support SPIFFE workload identities. In cert auth, the `spiffe_id` principal claim extracts the SPIFFE URI from X.509 SVIDs, and `allowed_uri_sans` constraints use segment-aware pattern matching (`+` = one segment, `*` = one or more trailing segments, e.g. `spiffe://+/ns/*/sa/*`). In JWT auth, new `bound_uri_patterns` and `uri_claim` role fields validate SPIFFE JWT-SVIDs using the same pattern syntax.

- **Certificate Auth CLI Client** — The `warden login` command now supports certificate-based login via the `cert` method. Flags: `--cert` and `--key` (or env vars `WARDEN_CLIENT_CERT` / `WARDEN_CLIENT_KEY`). Custom mount path via `--mount` / `-path`.

- **`WARDEN_ROLE` Environment Variable** — The role used by all `warden` CLI commands can now be set via the `WARDEN_ROLE` environment variable (or the global `-role` / `-r` flag). The flag sets the env var internally, so any sub-command automatically picks it up without repeating it per invocation.

- **X-Warden-Role Header** — Clients can now specify their auth role via the `X-Warden-Role` HTTP header. Role resolution precedence (highest to lowest): URL-embedded role path → `X-Warden-Role` header → provider `default_role` → auth method `default_role`. The header is stripped before the request is proxied upstream.

- **Default Role on Auth Methods** — JWT and cert auth methods now support a `default_role` config field used as the final fallback in transparent mode role resolution.

- **Simplified Token Type API** — The `token_type` field on roles and auth method configs now accepts three user-facing aliases instead of internal names: `transparent` (replaces `jwt_role` / `cert_role`), `warden` (replaces `warden_token`), and `aws` (replaces `aws_access_keys`). The API reads back the alias, not the internal name. Internal names are still accepted for backwards compatibility. Default changes from required to `transparent`.

### Bug Fixes

- **Director LB Forwarding** — Fixed standby Director failing to set `X-Forwarded-For` when `RemoteAddr` is a bare IP (no port) after `middleware.RealIP` processing. The Director now falls back to `net.ParseIP` when `SplitHostPort` fails. (#68)

- **Transparent Mode IP Binding** — Fixed IP binding enforcement in transparent mode by injecting `ClientIP` into context during `performImplicitAuth` and returning `ErrOriginViolation` immediately instead of falling through to create a new token. (#68)

### Security

- **Explicit Login Blocked for Transparent Roles** — Calling the login endpoint directly on a role with `token_type=transparent` now returns `400 Bad Request`. Transparent roles authenticate inline during a gateway request; explicit login would hand a raw backend token to the caller, defeating the transparent mode isolation guarantee.

- **Removed X-Warden-Auth-Path Header** — The per-request auth path selection header has been removed. Auth backend selection is now config-only (`auto_auth_path` on the provider or namespace), preventing clients from downgrading to a weaker auth method.

- **Type-Aware Bound Claims Comparison** — JWT bound claims now use strict type-aware comparison, preventing implicit string coercion vulnerabilities.

- **CRL/OCSP Security Hardening** — CRL signature verification against the issuer certificate; HTTP redirects are blocked on CRL and OCSP fetches; OCSP nonces enabled by default.

### Infrastructure

- **TLS PeerCertificates Fallback** — When no forwarding header is present, the cert auth middleware now reads `r.TLS.PeerCertificates` directly, enabling cert auth in TLS passthrough scenarios (no load balancer TLS termination). (#67)

- **IP Binding E2E Tests** — Added 16 e2e subtests covering IP binding enforcement across optional and required policies, JWT and cert auth, JWT and cert auth modes. Simplified CI e2e test command to use `./e2e/...` instead of listing individual packages. (#68)

- **Docker Build Image** — Upgraded the build container from `golang:1.26.0-alpine` to `golang:1.26.1-alpine`.

- **CI Updates** — Bumped `docker/login-action` to v4 (#64) and `docker/setup-buildx-action` to v4 (#65).

- **Dependency Updates** — Updated `go-crypto` to 1.4.0, AWS SDK patches, and various `golang.org/x/*` packages. (#66)

## [v0.3.0] — 2026-03-05

### New Features

- **Runtime Conditions for CBP Policies** — Policies now support a `conditions` block that restricts access based on runtime context, even when capabilities match. Supported condition types: `source_ip` (CIDR ranges or bare IPs, IPv4/IPv6), `time_window` (time-of-day windows with timezone, including midnight-spanning ranges), and `day_of_week` (3-letter abbreviations). Condition types are AND-ed (all must be satisfied), values within each type are OR-ed (at least one must match). Conditions are validated at policy parse time, not per-request. Paths without conditions work as before. When multiple policies apply to the same path, OR semantics apply: if any policy has no conditions, access is unconditional.

### Documentation

- **Provider README updates** — All 8 provider READMEs (AWS, Azure, GCP, GitHub, GitLab, Vault, Mistral, OpenAI) now include runtime conditions examples showing how to protect destructive or costly operations on specific paths.

### Infrastructure

- **CI release gating** — Release workflow now requires unit and e2e tests to pass before publishing. (#56)

## [v0.2.1] — 2026-03-05

### Improvements

- **Configurable HA cluster tuning** — All HA cluster timeouts and intervals are now configurable via HCL: `goroutine_shutdown_timeout`, `lock_acquisition_timeout`, `leader_cleanup_interval`, `step_down_state_lock_timeout`, `leader_lookup_timeout`, `clock_skew_grace`, `cluster_listener_read_timeout`, `cluster_listener_write_timeout`, `forwarding_timeout`. Sensible defaults are provided via `DefaultClusterConfig()`.
- **Parallel goroutine shutdown** — Background goroutines (key upgrade checker, leader refresh, leader cleanup) now shut down in parallel during step-down with a configurable timeout, preventing sequential hangs.
- **Lock acquisition timeout** — HA lock acquisition can now be bounded with `lock_acquisition_timeout` to prevent indefinite blocking when the lock backend is unresponsive.
- **Leader lookup timeout** — Barrier reads in `Leader()` are now bounded by `leader_lookup_timeout` to prevent standby nodes from hanging on slow storage.
- **Step-down state lock timeout** — Step-down no longer blocks indefinitely waiting for the state lock; falls back to forced teardown after `step_down_state_lock_timeout`.
- **Leader advertisement failure aborts leadership** — If the active node fails to write its leader advertisement, it immediately steps down instead of running invisibly to standbys.
- **Forwarding metrics** — Added `ha.forward.{success,error,redirect,duration}` metrics for observability into standby-to-active request forwarding.
- **X-Forwarded-For chain preservation** — Standby forwarding now appends to existing `X-Forwarded-For` headers instead of overwriting them, preserving the full proxy chain.
- **Narrower connection error detection** — `isConnectionError` now only matches `dial`, `read`, and `write` operations, excluding DNS and TLS errors from connection-error handling.
- **Fresh leader lookup on forwarding errors** — Non-connection forwarding errors (e.g., TLS handshake failures) now trigger a fresh leader lookup before redirecting, avoiding stale addresses.
- **Idle connection cleanup on proxy invalidation** — Old transport connections are closed when the reverse proxy is recreated due to leader changes.
- **Configurable clock skew grace** — Cluster certificate `NotBefore` offset is now configurable via `clock_skew_grace` (default: 60s, was 30s).
- **Reduced leader cleanup interval** — Default leader advertisement cleanup interval reduced from 24h to 1h.

### Infrastructure

- **Sequential E2E tests** — E2E test packages now run sequentially (`-p 1`) to prevent HA chaos tests from destabilizing subsequent test suites.

## [v0.2.0] — 2026-03-04

### New Features

- **High Availability with Standby Nodes** — Active/standby HA using PostgreSQL advisory locks for leader election. Standby nodes forward requests to the leader via mTLS reverse proxy. Automatic failover when the leader becomes unavailable, with sealed-node protection to prevent forwarding to unhealthy nodes. Health and status endpoints (`sys/health`, `sys/leader`, `sys/seal-status`, `sys/init`, `sys/ready`) are served locally by standby nodes without forwarding. (#54)
- **OpenAI AI Provider** — Native OpenAI provider with transparent gateway mode. (#52)
- **Mistral AI Provider** — Native Mistral AI provider with transparent gateway mode. (#50)
- **Opt-in Request Body Parsing for Streaming Requests** — Streaming requests can now opt in to request body parsing for policy evaluation while preserving the original stream. (#49)
- **E2E Test Suite** — Comprehensive end-to-end tests running against a 3-node HA cluster covering cluster health, HA failover, request forwarding, provider integration, credential management, rotation, namespaces, seal/unseal, authentication, audit logging, and concurrency.

### Bug Fixes

- **SigV4 Host Header Preservation** — Fixed AWS SigV4 signature verification failure when requests are forwarded through standby nodes. The reverse proxy no longer rewrites the `Host` header, preserving the original value needed for signature verification. (#54)
- **Dependabot Unblocked** — Fixed broken OpenBao sub-module references that prevented Dependabot from running. (#35)

### Infrastructure

- **Go 1.26.0** — Upgraded from Go 1.25.1. (#48)
- **CI Updates** — Bumped `actions/checkout` to v6, `actions/setup-go` to v6, `goreleaser/goreleaser-action` to v7. (#36, #37, #38)
- **Dependency Updates** — Updated `github.com/cloudflare/circl`, `github.com/go-chi/chi`, and various Go module dependencies. (#41, #42, #44, #47)

## [v0.1.1] — 2025-12-22

### Bug Fix

- **fix: handle custom dev root tokens in LookupToken** — `LookupToken` failed with `"failed to detect token type"` when using `-dev-root-token` with a custom value that lacks a standard prefix. Added the same dev-mode fallback that `ResolveToken` already had. (#33)

## [v0.1.0] — 2025-12-21

Initial release. See the [v0.1.0 release notes](https://github.com/stephnangue/warden/releases/tag/v0.1.0) for the full feature list.

### Highlights

- Identity-aware egress gateway for cloud and SaaS services
- Providers: AWS, Azure, GCP, GitHub, GitLab, Vault/OpenBao
- Transparent and explicit gateway modes
- JWT authentication with JWKS validation
- Capability-based policy enforcement
- Request-level audit trail
- IP-bound sessions
- Two-stage credential rotation
- Seal/unseal with envelope encryption
- Namespace isolation
- Storage backends: in-memory, file, PostgreSQL
- Docker image published to `ghcr.io/stephnangue/warden`
- Pre-built binaries for Linux, macOS, and Windows

[v0.18.0]: https://github.com/stephnangue/warden/compare/v0.17.0...v0.18.0
[v0.17.0]: https://github.com/stephnangue/warden/compare/v0.16.0...v0.17.0
[v0.16.0]: https://github.com/stephnangue/warden/compare/v0.15.0...v0.16.0
[v0.15.0]: https://github.com/stephnangue/warden/compare/v0.14.0...v0.15.0
[v0.14.0]: https://github.com/stephnangue/warden/compare/v0.13.2...v0.14.0
[v0.13.2]: https://github.com/stephnangue/warden/compare/v0.13.1...v0.13.2
[v0.13.1]: https://github.com/stephnangue/warden/compare/v0.13.0...v0.13.1
[v0.13.0]: https://github.com/stephnangue/warden/compare/v0.12.0...v0.13.0
[v0.12.0]: https://github.com/stephnangue/warden/compare/v0.11.0...v0.12.0
[v0.11.0]: https://github.com/stephnangue/warden/compare/v0.10.0...v0.11.0
[v0.10.0]: https://github.com/stephnangue/warden/compare/v0.9.1...v0.10.0
[v0.9.1]: https://github.com/stephnangue/warden/compare/v0.9.0...v0.9.1
[v0.9.0]: https://github.com/stephnangue/warden/compare/v0.8.0...v0.9.0
[v0.8.0]: https://github.com/stephnangue/warden/compare/v0.7.0...v0.8.0
[v0.7.0]: https://github.com/stephnangue/warden/compare/v0.6.0...v0.7.0
[v0.6.0]: https://github.com/stephnangue/warden/compare/v0.5.0...v0.6.0
[v0.5.0]: https://github.com/stephnangue/warden/compare/v0.4.1...v0.5.0
[v0.4.1]: https://github.com/stephnangue/warden/compare/v0.4.0...v0.4.1
[v0.4.0]: https://github.com/stephnangue/warden/compare/v0.3.0...v0.4.0
[v0.3.0]: https://github.com/stephnangue/warden/compare/v0.2.1...v0.3.0
[v0.2.1]: https://github.com/stephnangue/warden/compare/v0.2.0...v0.2.1
[v0.2.0]: https://github.com/stephnangue/warden/compare/v0.1.1...v0.2.0
[v0.1.1]: https://github.com/stephnangue/warden/compare/v0.1.0...v0.1.1
[v0.1.0]: https://github.com/stephnangue/warden/releases/tag/v0.1.0
