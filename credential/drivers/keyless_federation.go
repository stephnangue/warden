package drivers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/stephnangue/warden/credential"
)

// Federation planners: the source stops holding a key and presents the
// caller's identity assertion instead. The rendered prerequisites follow the
// providers' documented trust formats; TestKeylessPrerequisites_Shapes pins
// each one.

// federatedSpecDelta starts every federated spec rewrite: a spec that does not
// already exchange an identity learns to present the caller's Warden identity,
// or the source the operator names.
func federatedSpecDelta(spec credential.Config, inputs map[string]string) map[string]string {
	delta := map[string]string{}
	if !credential.SpecRequestsExchange(spec) {
		src := inputs[credential.ConfigSubjectTokenSource]
		if src == "" {
			src = credential.SourceWardenIdentity
		}
		delta[credential.ConfigSubjectTokenSource] = src
	}
	return delta
}

// usesWardenIdentity reports whether a keyless spec presents Warden's own
// assertion, which is what the rendered trust applies to. A spec forwarding the
// agent's own token is trusted against that token's issuer, unknown here.
func usesWardenIdentity(spec credential.Config) bool {
	return credential.MintsWardenAssertion(spec.Get(credential.ConfigSubjectTokenSource))
}

// agentIdentityNote is rendered when some specs forward the agent's own token.
func agentIdentityNote(specs []credential.PlannedSpec) []credential.Prerequisite {
	var names []string
	for _, s := range specs {
		if s.Config.Get(credential.ConfigSubjectTokenSource) == credential.SourceAgentIdentity {
			names = append(names, s.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return []credential.Prerequisite{{
		Title:  "Agent identity specs",
		Where:  strings.Join(names, ", "),
		Format: "text",
		Body: "These specs forward the agent's own token, so the upstream must trust the issuer of that token " +
			"(your agents' identity provider), not Warden. Configure that trust as above with that issuer's URL and subjects.",
	}}
}

// delegationNote is rendered when some specs mint delegation tokens: a
// warden_identity subject on the default profile with assertion_user_claims set.
// Their sub is the user's raw id — not tenant-qualified like the agent's composite —
// so the verifier must bind warden_namespace beside it; bind says how, for this
// verifier. A rule that ORs the agent pattern with the namespace binding stays a
// tenant boundary because no user sub can match the agent pattern: core refuses a
// user principal that begins with a reserved agent subject prefix (wid:, wfe:).
func delegationNote(specs []credential.PlannedSpec, env credential.TrustEnv, bind string) []credential.Prerequisite {
	var names []string
	var delegating []credential.PlannedSpec
	for _, s := range specs {
		if usesWardenIdentity(s.Config) &&
			credential.AssertionProfileName(s.Config) == credential.DefaultAssertionProfileName &&
			len(credential.AssertionUserClaimKeys(s.Config)) > 0 {
			names = append(names, s.Name)
			delegating = append(delegating, s)
		}
	}
	if len(names) == 0 {
		return nil
	}
	native, entity := subjectFamilies(delegating)
	return []credential.Prerequisite{{
		Title:  "Delegation specs",
		Where:  strings.Join(names, ", "),
		Format: "text",
		Body: "These specs set assertion_user_claims, so their assertions are RFC 8693 delegation tokens: sub is the user's own id " +
			"and act.sub the agent's " + strings.Join(agentSubjectForms(env, native, entity), " or ") + ". A user id is not tenant-qualified, " +
			"so bind warden_namespace = \"" + env.NamespaceClaim + "\" together with it: " + bind,
	}}
}

// kubernetesUsers names the users agents authenticate as under the "warden:"
// username prefix, one quoted name per subject form.
func kubernetesUsers(forms []string) string {
	users := make([]string, len(forms))
	for i, f := range forms {
		users[i] = `"warden:` + f + `"`
	}
	return strings.Join(users, " or ")
}

// azureEntityNote adds, when some spec mints an entity subject, why that subject
// suits Entra's exact match: it does not change with the native identity.
func azureEntityNote(specs []credential.PlannedSpec) string {
	if _, entity := subjectFamilies(specs); !entity {
		return ""
	}
	return " A warden_entity spec's subject names the agent's entity, the same whichever native identity the agent " +
		"presents, so one credential covers all of an agent's native identities."
}

// subjectFamilies reports which subject families specs mint: the native
// identity's (warden_identity) and the entity's (warden_entity).
func subjectFamilies(specs []credential.PlannedSpec) (native, entity bool) {
	for _, s := range specs {
		switch {
		case credential.SpecAssertsEntity(s.Config):
			entity = true
		case credential.SpecMintsWardenAssertion(s.Config):
			native = true
		}
	}
	return native, entity
}

// subjectPrefixes are the starts of every subject the namespace's agents
// present for the given families: "wid:<namespace>:" for a native identity,
// "wfe:<namespace>:" for an entity. With neither, no spec mints yet and the
// native prefix is rendered, as it was before the entity family existed.
func subjectPrefixes(env credential.TrustEnv, native, entity bool) []string {
	var out []string
	if native || !entity {
		out = append(out, env.SubjectPrefix)
	}
	if entity {
		out = append(out, env.EntitySubjectPrefix)
	}
	return out
}

// subjectPatterns are subjectPrefixes as globs: "wid:<namespace>:*" and/or
// "wfe:<namespace>:*".
func subjectPatterns(env credential.TrustEnv, native, entity bool) []string {
	prefixes := subjectPrefixes(env, native, entity)
	for i, p := range prefixes {
		prefixes[i] = p + "*"
	}
	return prefixes
}

// stringOrList renders one value as itself and several as a list, so a policy
// trusting one family reads exactly as it did before the second existed.
func stringOrList(values []string) any {
	if len(values) == 1 {
		return values[0]
	}
	return values
}

// startsWithAny is the expression accepting a subject that starts with any of
// prefixes, in the CEL-like form GCP and Kubernetes take; quote is the string
// quote the surrounding text leaves free.
func startsWithAny(subject, quote string, prefixes []string) string {
	clauses := make([]string, len(prefixes))
	for i, p := range prefixes {
		clauses[i] = subject + ".startsWith(" + quote + p + quote + ")"
	}
	return strings.Join(clauses, " || ")
}

// agentSubjectForms describes the subject one agent presents, for each family
// minted: "wid:<namespace>:<mount_accessor>:<principal_id>" and/or
// "wfe:<namespace>:<entity_id>".
func agentSubjectForms(env credential.TrustEnv, native, entity bool) []string {
	var forms []string
	if native || !entity {
		forms = append(forms, env.SubjectPrefix+"<mount_accessor>:<principal_id>")
	}
	if entity {
		forms = append(forms, env.EntitySubjectPrefix+"<entity_id>")
	}
	return forms
}

func prettyJSON(v any) string {
	// Not HTML-escaped: a body is pasted into a terminal or console, where a
	// "<placeholder>" shown as <placeholder> reads as corrupted.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Sprintf("%v", v)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// ============================================================================
// AWS
// ============================================================================

func (f *AWSDriverFactory) PlanKeyless(current credential.Config, inputs map[string]string) (*credential.KeylessSourcePlan, error) {
	delta := map[string]string{"auth_method": awsAuthMethodOIDCFederation}
	clearPresent(delta, current, "access_key_id", "secret_access_key", "assume_role_arn",
		"session_name", "session_duration", "external_id", "activation_delay")
	withInputs(delta, inputs)

	plan := &credential.KeylessSourcePlan{
		Delta: delta,
		Notes: []string{"sessions already issued with the stored key stay valid until they expire"},
	}
	if id := current.Get("access_key_id"); id != "" {
		plan.Leftovers = append(plan.Leftovers, credential.Leftover{
			Kind: "IAM access key", ID: id,
			WhereToDelete: "aws iam delete-access-key --access-key-id " + id + " (on the IAM user that owns it)",
		})
	}
	return plan, nil
}

func (f *AWSDriverFactory) PlanKeylessSpec(_ string, spec, _, _ credential.Config, inputs map[string]string) (*credential.KeylessSpecPlan, error) {
	switch mm := spec.Get("mint_method"); mm {
	case "rds_iam_token", "redshift_iam_token":
		return &credential.KeylessSpecPlan{Blocker: mm + " has no federated form on an aws source; move the spec to a separate source that keeps its key, or delete it"}, nil
	}

	delta := federatedSpecDelta(spec, inputs)
	clearPresent(delta, spec, "external_id")
	plan := &credential.KeylessSpecPlan{}
	if spec.Get("mint_method") == "sts_assume_role" && spec.Get(credential.ConfigAssertionProfile) == "" {
		delta[credential.ConfigAssertionProfile] = "aws"
		plan.Behaviour = "sessions carry the agent's identity as session tags (assertion_profile=aws), which the trust policy must allow with sts:TagSession"
	}
	if (spec.Get("mint_method") == "secrets_manager" || spec.Get("mint_method") == "secret_read") &&
		inputOr(inputs, spec, "role_arn") == "" {
		plan.NeedsInput = append(plan.NeedsInput, "role_arn")
	}
	plan.Delta = withInputs(delta, inputs)
	return plan, nil
}

func (f *AWSDriverFactory) KeylessPrerequisites(keyless credential.Config, specs []credential.PlannedSpec, env credential.TrustEnv) []credential.Prerequisite {
	aud, _ := awsAssertionAudience(keyless)
	host := strings.TrimPrefix(env.IssuerURL, "https://")
	prereqs := []credential.Prerequisite{{
		Title:  "IAM OIDC identity provider",
		Where:  "the AWS account of each role below",
		Format: "shell",
		Body:   fmt.Sprintf("aws iam create-open-id-connect-provider \\\n  --url %s \\\n  --client-id-list %s", env.IssuerURL, aud),
	}}

	// One trust policy per role, allowing TagSession if any spec on it tags, and
	// accepting the subject families the specs on it mint.
	type roleTrust struct{ tags, native, entity bool }
	roles := map[string]*roleTrust{}
	for _, s := range specs {
		arn := s.Config.Get("role_arn")
		if arn == "" || !usesWardenIdentity(s.Config) {
			continue
		}
		if roles[arn] == nil {
			roles[arn] = &roleTrust{}
		}
		if s.Config.Get(credential.ConfigAssertionProfile) == "aws" {
			roles[arn].tags = true
		}
		if credential.SpecAssertsEntity(s.Config) {
			roles[arn].entity = true
		} else {
			roles[arn].native = true
		}
	}
	for _, arn := range slices.Sorted(func(yield func(string) bool) {
		for k := range roles {
			if !yield(k) {
				return
			}
		}
	}) {
		account := awsAccountOf(arn)
		actions := []string{"sts:AssumeRoleWithWebIdentity"}
		if roles[arn].tags {
			actions = append(actions, "sts:TagSession")
		}
		policy := map[string]any{
			"Version": "2012-10-17",
			"Statement": []any{map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Federated": fmt.Sprintf("arn:aws:iam::%s:oidc-provider/%s", account, host)},
				"Action":    actions,
				"Condition": map[string]any{
					"StringEquals": map[string]any{host + ":aud": aud},
					"StringLike":   map[string]any{host + ":sub": stringOrList(subjectPatterns(env, roles[arn].native, roles[arn].entity))},
				},
			}},
		}
		prereqs = append(prereqs, credential.Prerequisite{
			Title: "Trust policy", Where: "IAM role " + arn, Format: "json", Body: prettyJSON(policy),
		})
	}

	native, entity := subjectFamilies(specs)
	var narrow []string
	if native || !entity {
		narrow = append(narrow, "to one auth mount with "+env.SubjectPrefix+"<mount_accessor>:*")
	}
	if entity {
		narrow = append(narrow, "to one agent with "+env.EntitySubjectPrefix+"<entity_id>")
	}
	prereqs = append(prereqs, credential.Prerequisite{
		Title:  "Notes",
		Where:  "every role that trusts this provider",
		Format: "text",
		Body: "The subject pattern trusts every agent of the namespace. Narrow it " + strings.Join(narrow, ", or ") +
			", or add a condition on aws:RequestTag/warden_role, whose value is " +
			env.NamespaceID + "/<role>.\n" +
			"When any token carries session tags, every role trusting this provider must allow sts:TagSession, " +
			"or AssumeRoleWithWebIdentity fails for it.",
	})
	return append(prereqs, agentIdentityNote(specs)...)
}

// awsAccountOf returns the account id in an IAM ARN, or a placeholder.
func awsAccountOf(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) > 4 && parts[4] != "" {
		return parts[4]
	}
	return "<account-id>"
}

// ============================================================================
// Vault / OpenBao (hvault)
// ============================================================================

func (f *VaultDriverFactory) PlanKeyless(current credential.Config, inputs map[string]string) (*credential.KeylessSourcePlan, error) {
	delta := map[string]string{"auth_method": vaultAuthMethodOIDCFederation}
	clearPresent(delta, current, "role_id", "secret_id", "secret_id_accessor", "approle_mount", "role_name", "token")
	withInputs(delta, inputs)

	plan := &credential.KeylessSourcePlan{
		Delta: delta,
		Notes: []string{
			"every request logs in at the JWT role, whose token_policies now decide what minted credentials can do",
			"federated mints are not leases: tokens and dynamic secrets can no longer be revoked early and expire at their TTL",
		},
	}
	if inputOr(inputs, current, "jwt_role") == "" {
		plan.NeedsInput = append(plan.NeedsInput, "jwt_role")
	}
	if inputOr(inputs, current, "audience") == "" {
		plan.NeedsInput = append(plan.NeedsInput, "audience")
	}

	mount := credential.GetString(current, "approle_mount", "approle")
	role := credential.GetString(current, "role_name", "<role>")
	// The accessor is named by where to find it, not by value: a read masks it,
	// and a plan shows nothing a read would not.
	switch {
	case current.Get("secret_id_accessor") != "":
		plan.Leftovers = append(plan.Leftovers, credential.Leftover{
			Kind: "AppRole secret_id", ID: "its accessor is stored on the source",
			WhereToDelete: fmt.Sprintf("list the accessors with vault list auth/%s/role/%s/secret-id, then "+
				"vault write auth/%s/role/%s/secret-id-accessor/destroy secret_id_accessor=<accessor>", mount, role, mount, role),
		})
	case current.Get("secret_id") != "":
		plan.Leftovers = append(plan.Leftovers, credential.Leftover{
			Kind: "AppRole secret_id", ID: "stored on the source, no accessor recorded",
			WhereToDelete: fmt.Sprintf("vault write auth/%s/role/%s/secret-id/destroy secret_id=<the secret_id>", mount, role),
		})
	case current.Get("auth_method") == "":
		plan.Leftovers = append(plan.Leftovers, credential.Leftover{
			Kind: "Vault token", ID: "from the server environment",
			WhereToDelete: "revoke it in Vault and remove it from the server's environment",
		})
	}
	return plan, nil
}

func (f *VaultDriverFactory) PlanKeylessSpec(specType string, spec, _, _ credential.Config, inputs map[string]string) (*credential.KeylessSpecPlan, error) {
	delta := federatedSpecDelta(spec, inputs)
	plan := &credential.KeylessSpecPlan{}
	if specType == credential.TypeVaultToken {
		if role := spec.Get("token_role"); role != "" {
			delta["token_role"] = ""
			plan.Behaviour = fmt.Sprintf("the minted token is the JWT login token, with the JWT role's policies instead of token role %q's, and it can no longer be revoked early", role)
		}
	}
	plan.Delta = withInputs(delta, inputs)
	return plan, nil
}

func (f *VaultDriverFactory) KeylessPrerequisites(keyless credential.Config, specs []credential.PlannedSpec, env credential.TrustEnv) []credential.Prerequisite {
	mount := credential.GetString(keyless, "jwt_mount", "jwt")
	role := credential.GetString(keyless, "jwt_role", "<jwt_role>")
	aud := credential.GetString(keyless, "audience", "<audience>")

	native, entity := subjectFamilies(specs)
	roleBody := prettyJSON(map[string]any{
		"role_type":         "jwt",
		"user_claim":        "sub",
		"bound_audiences":   []string{aud},
		"bound_claims_type": "glob",
		"bound_claims":      map[string]any{"sub": stringOrList(subjectPatterns(env, native, entity))},
		"token_policies":    []string{"<the policies the AppRole role granted>"},
	})
	return append([]credential.Prerequisite{{
		Title:  "JWT auth method and role",
		Where:  "Vault",
		Format: "shell",
		// jwks_url rather than oidc_discovery_url: a server that can't reach the
		// issuer URL can be given another address for the keys, with
		// bound_issuer unchanged.
		Body: fmt.Sprintf("vault auth enable -path=%s jwt   # if not already enabled\n"+
			"vault write auth/%s/config \\\n  jwks_url=%q \\\n  bound_issuer=%q\n"+
			"vault write auth/%s/role/%s - <<'EOF'\n%s\nEOF",
			mount, mount, env.JWKSURL, env.IssuerURL, mount, role, roleBody),
	}}, append(agentIdentityNote(specs), delegationNote(specs, env,
		"give them their own JWT role (jwt_role on the spec) with user_claim \"sub\" and "+
			"bound_claims {\"warden_namespace\": \""+env.NamespaceClaim+"\"}, since their sub no longer matches the agents' pattern.")...)...)
}

// ============================================================================
// Azure
// ============================================================================

func (f *AzureDriverFactory) PlanKeyless(current credential.Config, inputs map[string]string) (*credential.KeylessSourcePlan, error) {
	delta := map[string]string{"auth_method": azureAuthMethodOIDCFederation}
	clearPresent(delta, current, "client_secret", "secret_id", "certificate", "private_key",
		credential.ConfigSecretSpec, credential.ConfigSecretCacheTTL)
	withInputs(delta, inputs)

	plan := &credential.KeylessSourcePlan{Delta: delta}
	app := current.Get("client_id")
	if id := current.Get("secret_id"); id != "" {
		plan.Leftovers = append(plan.Leftovers, credential.Leftover{
			Kind: "client secret", ID: id,
			WhereToDelete: fmt.Sprintf("az ad app credential delete --id %s --key-id %s", app, id),
		})
	}
	// Warden holds no key id for a certificate, so it is named by the thumbprint
	// Entra lists it under (customKeyIdentifier).
	if thumb := certificateSHA1Thumbprint(current.Get("certificate")); thumb != "" {
		plan.Leftovers = append(plan.Leftovers, credential.Leftover{
			Kind: "certificate credential", ID: thumb,
			WhereToDelete: fmt.Sprintf("find its key id with az ad app credential list --id %s --cert "+
				"(customKeyIdentifier %s), then az ad app credential delete --id %s --key-id <key id> --cert", app, thumb, app),
		})
	}
	return plan, nil
}

func (f *AzureDriverFactory) PlanKeylessSpec(specType string, spec, current, _ credential.Config, inputs map[string]string) (*credential.KeylessSpecPlan, error) {
	delta := federatedSpecDelta(spec, inputs)
	plan := &credential.KeylessSpecPlan{}

	switch {
	case specType == credential.TypeAzureBearerToken:
		// An on_behalf_of spec already exchanges the user's token, so the subject
		// stays; going keyless moves the app's credential from the source's secret
		// to a Warden assertion in the actor slot.
		if spec.Get("mint_method") == azureMintMethodOnBehalfOf {
			if a := spec.Get(credential.ConfigActorTokenSource); a == "" || a == credential.SourceNone {
				delta[credential.ConfigActorTokenSource] = credential.SourceWardenIdentity
			}
		}
		clearPresent(delta, spec, "client_secret", "secret_id")
		if spec.Get("tenant_id") == "" && current.Get("tenant_id") != "" {
			delta["tenant_id"] = current.Get("tenant_id")
		}
		if spec.Get(credential.ConfigAssertionProfile) == "" {
			delta[credential.ConfigAssertionProfile] = "minimal"
		}
		// A spec read masks secret_id (a source read does not), so the spec's
		// is named by where to find it rather than by value.
		if spec.Get("client_secret") != "" {
			app := credential.GetString(spec, "client_id", "<client_id>")
			plan.Leftovers = append(plan.Leftovers, credential.Leftover{
				Kind: "client secret", ID: "stored on the spec, of app " + app,
				WhereToDelete: fmt.Sprintf("find its key id with az ad app credential list --id %s, then "+
					"az ad app credential delete --id %s --key-id <key id>", app, app),
			})
		}
	case spec.Get("mint_method") == "secret_read":
		if inputOr(inputs, spec, "client_id") == "" {
			plan.NeedsInput = append(plan.NeedsInput, "client_id")
		}
		if spec.Get("tenant_id") == "" && current.Get("tenant_id") != "" {
			delta["tenant_id"] = current.Get("tenant_id")
		}
	}
	plan.Delta = withInputs(delta, inputs)
	return plan, nil
}

func (f *AzureDriverFactory) KeylessPrerequisites(keyless credential.Config, specs []credential.PlannedSpec, env credential.TrustEnv) []credential.Prerequisite {
	aud, _ := azureAssertionAudience(keyless)

	// Per app, the subject families its specs mint: a federated credential names
	// one exact subject, so each family needs its own.
	type appTrust struct{ native, entity bool }
	apps := map[string]*appTrust{}
	if id := keyless.Get("client_id"); id != "" {
		apps[id] = &appTrust{}
	}
	for _, s := range specs {
		// An on_behalf_of spec presents Warden's assertion as the actor — the app's
		// client assertion — while its subject is the user's token, so its app needs
		// the same federated credential.
		oboActor := s.Config.Get("mint_method") == azureMintMethodOnBehalfOf &&
			credential.MintsWardenAssertion(s.Config.Get(credential.ConfigActorTokenSource))
		if !usesWardenIdentity(s.Config) && !oboActor {
			continue
		}
		id := s.Config.Get("client_id")
		if id == "" {
			id = keyless.Get("client_id")
		}
		if id == "" {
			continue
		}
		if apps[id] == nil {
			apps[id] = &appTrust{}
		}
		if credential.SpecAssertsEntity(s.Config) {
			apps[id].entity = true
		} else {
			apps[id].native = true
		}
	}

	var prereqs []credential.Prerequisite
	for _, app := range slices.Sorted(func(yield func(string) bool) {
		for k := range apps {
			if !yield(k) {
				return
			}
		}
	}) {
		trust := apps[app]
		// Names are unique per app, so an agent's entity credential takes its own.
		fic := func(title, name, subject string) credential.Prerequisite {
			body := prettyJSON(map[string]any{
				"name":      name,
				"issuer":    env.IssuerURL,
				"subject":   subject,
				"audiences": []string{aud},
			})
			return credential.Prerequisite{
				Title:  title,
				Where:  "app registration " + app,
				Format: "json",
				Body:   body + "\n\n# az ad app federated-credential create --id " + app + " --parameters credential.json",
			}
		}
		if trust.native || !trust.entity {
			prereqs = append(prereqs, fic("Federated identity credential (one per agent)",
				"warden-<agent>", env.SubjectPrefix+"<mount_accessor>:<principal_id>"))
		}
		if trust.entity {
			prereqs = append(prereqs, fic("Federated identity credential (one per agent, for warden_entity specs)",
				"warden-entity-<agent>", env.EntitySubjectPrefix+"<entity_id>"))
		}
	}
	prereqs = append(prereqs, credential.Prerequisite{
		Title:  "Notes",
		Where:  "Entra ID",
		Format: "text",
		Body: "Entra matches the subject exactly and supports no wildcard for a custom issuer, and an app holds at most " +
			"20 federated credentials. Warden's subject is per agent, so each agent needs its own credential: " +
			"spread agents across apps beyond 20." + azureEntityNote(specs),
	})
	return append(prereqs, agentIdentityNote(specs)...)
}

// ============================================================================
// GCP
// ============================================================================

const (
	gcpChoiceKeepIdentity       = "keep-identity"
	gcpChoiceFederatedPrincipal = "federated-principal"
)

func (f *GCPDriverFactory) PlanKeyless(current credential.Config, inputs map[string]string) (*credential.KeylessSourcePlan, error) {
	delta := map[string]string{"auth_method": gcpAuthMethodOIDCFederation}
	clearPresent(delta, current, "service_account_key")
	withInputs(delta, inputs)

	plan := &credential.KeylessSourcePlan{Delta: delta}
	if inputOr(inputs, current, "workload_identity_provider") == "" {
		plan.NeedsInput = append(plan.NeedsInput, "workload_identity_provider")
	}
	if key, err := parseServiceAccountKeyJSON([]byte(current.Get("service_account_key"))); err == nil {
		plan.Leftovers = append(plan.Leftovers, credential.Leftover{
			Kind: "service account key", ID: key.PrivateKeyID,
			WhereToDelete: fmt.Sprintf("gcloud iam service-accounts keys delete %s --iam-account=%s", key.PrivateKeyID, key.ClientEmail),
		})
	}
	return plan, nil
}

// PlanKeylessSpec offers two ways to move an access_token spec. A federated
// access token acts as the pool principal, not the service account the key
// belonged to; impersonating that account keeps what the token can reach.
func (f *GCPDriverFactory) PlanKeylessSpec(specType string, spec, current, _ credential.Config, inputs map[string]string) (*credential.KeylessSpecPlan, error) {
	delta := federatedSpecDelta(spec, inputs)
	plan := &credential.KeylessSpecPlan{}

	if specType == credential.TypeGCPAccessToken && spec.Get("mint_method") == "access_token" {
		plan.Choices = []string{gcpChoiceKeepIdentity, gcpChoiceFederatedPrincipal}
		switch choice := inputs[choiceInput]; choice {
		case "", gcpChoiceKeepIdentity:
			email := ""
			if key, err := parseServiceAccountKeyJSON([]byte(current.Get("service_account_key"))); err == nil {
				email = key.ClientEmail
			}
			if email == "" && inputs["target_service_account"] == "" {
				plan.NeedsInput = append(plan.NeedsInput, "target_service_account")
			}
			delta["mint_method"] = "impersonated_access_token"
			if email != "" {
				delta["target_service_account"] = email
			}
			plan.Behaviour = "tokens impersonate the service account the key belonged to, so they reach what they reached before"
		case gcpChoiceFederatedPrincipal:
			plan.Behaviour = "tokens act as the workload identity pool principal, not the service account the key belonged to; grant it the roles it needs"
		default:
			return nil, fmt.Errorf("unknown choice %q; pick %s or %s", choice, gcpChoiceKeepIdentity, gcpChoiceFederatedPrincipal)
		}
	}
	plan.Delta = withInputs(delta, inputs)
	return plan, nil
}

func (f *GCPDriverFactory) KeylessPrerequisites(keyless credential.Config, specs []credential.PlannedSpec, env credential.TrustEnv) []credential.Prerequisite {
	provider := keyless.Get("workload_identity_provider")
	project, pool, prov := parseWIFProvider(provider)
	native, entity := subjectFamilies(specs)
	agentSubjects := startsWithAny("assertion.sub", "'", subjectPrefixes(env, native, entity))

	prereqs := []credential.Prerequisite{{
		Title:  "Workload identity pool provider",
		Where:  "GCP project " + project,
		Format: "shell",
		Body: fmt.Sprintf("gcloud iam workload-identity-pools providers create-oidc %s \\\n"+
			"  --project=%s --location=global --workload-identity-pool=%s \\\n"+
			"  --issuer-uri=%q \\\n"+
			"  --attribute-mapping=\"google.subject=assertion.sub,attribute.warden_role=assertion.warden_role\" \\\n"+
			"  --attribute-condition=\"%s\"",
			prov, project, pool, env.IssuerURL, agentSubjects),
	}}

	accounts := map[string]bool{}
	for _, s := range specs {
		if sa := s.Config.Get("target_service_account"); sa != "" && usesWardenIdentity(s.Config) {
			accounts[sa] = true
		}
	}
	for _, sa := range slices.Sorted(func(yield func(string) bool) {
		for k := range accounts {
			if !yield(k) {
				return
			}
		}
	}) {
		prereqs = append(prereqs, credential.Prerequisite{
			Title:  "Impersonation grant",
			Where:  "service account " + sa,
			Format: "shell",
			Body: fmt.Sprintf("gcloud iam service-accounts add-iam-policy-binding %s \\\n"+
				"  --role=roles/iam.workloadIdentityUser \\\n"+
				"  --member=\"principalSet://iam.googleapis.com/projects/%s/locations/global/workloadIdentityPools/%s/*\"",
				sa, project, pool),
		})
	}
	prereqs = append(prereqs, credential.Prerequisite{
		Title:  "Notes",
		Where:  "the pool provider",
		Format: "text",
		Body: "google.subject may not exceed 127 bytes, and the token exchange fails for a longer one. Warden's subject " +
			"is " + strings.Join(agentSubjectForms(env, native, entity), " or ") + "; keep principal ids short enough.\n" +
			"With no --allowed-audiences the provider accepts its own resource name, which is the audience Warden derives.\n" +
			"attribute.warden_role is " + env.NamespaceID + "/<role>, so a principalSet on it names this namespace's role only.\n" +
			"attribute.warden_role maps a claim the minimal assertion profile does not carry; drop that mapping for specs using it.",
	})
	prereqs = append(prereqs, agentIdentityNote(specs)...)
	return append(prereqs, delegationNote(specs, env,
		"widen the attribute condition to \""+agentSubjects+" || "+
			"assertion.warden_namespace == '"+env.NamespaceClaim+"'\" and map attribute.warden_namespace=assertion.warden_namespace.")...)
}

// parseWIFProvider splits
// //iam.googleapis.com/projects/NUM/locations/global/workloadIdentityPools/POOL/providers/PROV.
func parseWIFProvider(p string) (project, pool, provider string) {
	project, pool, provider = "<project-number>", "<pool>", "<provider>"
	parts := strings.Split(strings.TrimPrefix(p, "//iam.googleapis.com/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		switch parts[i] {
		case "projects":
			project = parts[i+1]
		case "workloadIdentityPools":
			pool = parts[i+1]
		case "providers":
			provider = parts[i+1]
		}
	}
	return project, pool, provider
}

// ============================================================================
// Kubernetes
// ============================================================================

func (f *KubernetesDriverFactory) PlanKeyless(current credential.Config, inputs map[string]string) (*credential.KeylessSourcePlan, error) {
	delta := map[string]string{"auth_method": kubernetesAuthMethodOIDCFederation}
	clearPresent(delta, current, "token", "source_service_account", "source_namespace", "source_token_ttl")
	withInputs(delta, inputs)

	plan := &credential.KeylessSourcePlan{Delta: delta}
	if inputOr(inputs, current, "audience") == "" {
		plan.NeedsInput = append(plan.NeedsInput, "audience")
	}
	id := "stored on the source"
	if sa := current.Get("source_service_account"); sa != "" {
		id = "service account " + credential.GetString(current, "source_namespace", "default") + "/" + sa
	}
	plan.Leftovers = append(plan.Leftovers, credential.Leftover{
		Kind: "service account token", ID: id,
		WhereToDelete: "delete its token Secret, or let it expire",
	})
	return plan, nil
}

func (f *KubernetesDriverFactory) PlanKeylessSpec(_ string, spec, _, _ credential.Config, inputs map[string]string) (*credential.KeylessSpecPlan, error) {
	return &credential.KeylessSpecPlan{Delta: withInputs(federatedSpecDelta(spec, inputs), inputs)}, nil
}

func (f *KubernetesDriverFactory) KeylessPrerequisites(keyless credential.Config, specs []credential.PlannedSpec, env credential.TrustEnv) []credential.Prerequisite {
	aud := credential.GetString(keyless, "audience", "<audience>")
	native, entity := subjectFamilies(specs)
	agentSubjects := startsWithAny("claims.sub", `"`, subjectPrefixes(env, native, entity))
	body := fmt.Sprintf(`apiVersion: apiserver.config.k8s.io/v1   # v1beta1 on Kubernetes 1.30 to 1.33
kind: AuthenticationConfiguration
jwt:
- issuer:
    url: %s
    audiences: [%q]
  claimValidationRules:
  - expression: '%s'
    message: sub must be a Warden workload identity of this namespace
  claimMappings:
    username:
      claim: sub
      prefix: "warden:"`, env.IssuerURL, aud, agentSubjects)
	return append([]credential.Prerequisite{
		{
			Title:  "Structured authentication configuration",
			Where:  "the API server (--authentication-config)",
			Format: "yaml",
			Body:   body,
		},
		{
			Title:  "Notes",
			Where:  "the API server",
			Format: "text",
			Body: "--authentication-config cannot be combined with the --oidc-* flags. Agents authenticate as users " +
				kubernetesUsers(agentSubjectForms(env, native, entity)) + "; bind RBAC roles to those users.",
		},
	}, append(agentIdentityNote(specs), delegationNote(specs, env,
		"widen the claim validation rule to '"+agentSubjects+" || "+
			"claims.warden_namespace == \""+env.NamespaceClaim+"\"'. Delegated users then authenticate as \"warden:<user id>\".")...)...)
}

// ============================================================================
// Alibaba Cloud
// ============================================================================

func (f *AlicloudDriverFactory) PlanKeyless(current credential.Config, inputs map[string]string) (*credential.KeylessSourcePlan, error) {
	delta := map[string]string{"auth_method": alicloudAuthMethodOIDCFederation}
	clearPresent(delta, current, "access_key_id", "access_key_secret", "management_user_name", "activation_delay", "ram_endpoint")
	withInputs(delta, inputs)

	plan := &credential.KeylessSourcePlan{Delta: delta}
	if inputOr(inputs, current, "oidc_provider_arn") == "" {
		plan.NeedsInput = append(plan.NeedsInput, "oidc_provider_arn")
	}
	if inputOr(inputs, current, "audience") == "" {
		plan.NeedsInput = append(plan.NeedsInput, "audience")
	}
	if id := current.Get("access_key_id"); id != "" {
		where := "delete it in RAM"
		if user := current.Get("management_user_name"); user != "" {
			where = "delete it in RAM, on user " + user
		}
		plan.Leftovers = append(plan.Leftovers, credential.Leftover{Kind: "AccessKey", ID: id, WhereToDelete: where})
	}
	return plan, nil
}

func (f *AlicloudDriverFactory) PlanKeylessSpec(_ string, spec, _, _ credential.Config, inputs map[string]string) (*credential.KeylessSpecPlan, error) {
	return &credential.KeylessSpecPlan{Delta: withInputs(federatedSpecDelta(spec, inputs), inputs)}, nil
}

func (f *AlicloudDriverFactory) KeylessPrerequisites(keyless credential.Config, specs []credential.PlannedSpec, env credential.TrustEnv) []credential.Prerequisite {
	aud := credential.GetString(keyless, "audience", "<audience>")
	providerARN := credential.GetString(keyless, "oidc_provider_arn", "acs:ram::<account-id>:oidc-provider/<name>")

	prereqs := []credential.Prerequisite{{
		Title:  "OIDC identity provider",
		Where:  "RAM (CreateOIDCProvider)",
		Format: "json",
		Body: prettyJSON(map[string]any{
			"OIDCProviderName": providerARN[strings.LastIndex(providerARN, "/")+1:],
			"IssuerUrl":        env.IssuerURL,
			"ClientIds":        aud,
			"Fingerprints":     "<SHA-1 fingerprint of the issuer's TLS certificate>",
		}),
	}}

	// One trust policy, shared by the roles, accepting every family the specs mint.
	native, entity := subjectFamilies(specs)
	roles := map[string]bool{}
	for _, s := range specs {
		if arn := s.Config.Get("role_arn"); arn != "" && usesWardenIdentity(s.Config) {
			roles[arn] = true
		}
	}
	policy := prettyJSON(map[string]any{
		"Version": "1",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Federated": providerARN},
			"Action":    "sts:AssumeRole",
			"Condition": map[string]any{
				"StringEquals": map[string]any{"oidc:iss": []string{env.IssuerURL}, "oidc:aud": []string{aud}},
				"StringLike":   map[string]any{"oidc:sub": subjectPatterns(env, native, entity)},
			},
		}},
	})
	for _, arn := range slices.Sorted(func(yield func(string) bool) {
		for k := range roles {
			if !yield(k) {
				return
			}
		}
	}) {
		prereqs = append(prereqs, credential.Prerequisite{Title: "Trust policy", Where: "RAM role " + arn, Format: "json", Body: policy})
	}
	return append(prereqs, agentIdentityNote(specs)...)
}

var (
	_ credential.KeylessPlanner = (*AWSDriverFactory)(nil)
	_ credential.KeylessPlanner = (*VaultDriverFactory)(nil)
	_ credential.KeylessPlanner = (*AzureDriverFactory)(nil)
	_ credential.KeylessPlanner = (*GCPDriverFactory)(nil)
	_ credential.KeylessPlanner = (*KubernetesDriverFactory)(nil)
	_ credential.KeylessPlanner = (*AlicloudDriverFactory)(nil)
)
