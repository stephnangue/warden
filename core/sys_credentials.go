package core

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/drivers"
	"github.com/stephnangue/warden/credential/profiles"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// pathCredentials returns the paths for credential source and spec operations
func (b *SystemBackend) pathCredentials() []*framework.Path {
	return []*framework.Path{
		// Credential Sources
		{
			Pattern: "cred/sources/" + framework.GenericNameRegex("name"),
			Fields: map[string]*framework.FieldSchema{
				"name": {
					Type:        framework.TypeString,
					Description: "The credential source name",
					Required:    true,
				},
				"type": {
					Type:        framework.TypeString,
					Description: "The credential source type. Set at creation: an update may repeat it, and one that changes it is refused.",
					Required:    true,
				},
				"config": {
					Type:        framework.TypeMap,
					Description: "Source-specific configuration",
				},
				"rotation_period": {
					Type:        framework.TypeDurationSecond,
					Description: "Rotation period in seconds for credential source rotation. Required by source types that rotate a long-lived secret (e.g. hvault). Rejected at create time for a source that holds no secret of its own: any auth_method=oidc_federation source, and any source whose secret comes from a referenced spec (secret_spec). Also rejected for an azure auth_method=certificate source, whose certificate is rolled over by hand.",
					Default:     0,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.handleCredentialSourceCreate,
					Summary:  "Create a new credential source",
				},
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handleCredentialSourceRead,
					Summary:  "Get credential source information",
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback: b.handleCredentialSourceUpdate,
					Summary:  "Update credential source",
				},
				logical.DeleteOperation: &framework.PathOperation{
					Callback: b.handleCredentialSourceDelete,
					Summary:  "Delete a credential source",
				},
			},
			HelpSynopsis:    "Manage credential sources",
			HelpDescription: "Create, read, update, and delete credential sources.",
		},
		{
			Pattern: "cred/sources/?$",
			Fields:  map[string]*framework.FieldSchema{},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.handleCredentialSourceList,
					Summary:  "List all credential sources",
				},
			},
			HelpSynopsis:    "List credential sources",
			HelpDescription: "List all credential sources in the current namespace.",
		},
		// Credential Specs
		{
			Pattern: "cred/specs/" + framework.GenericNameRegex("name"),
			Fields: map[string]*framework.FieldSchema{
				"name": {
					Type:        framework.TypeString,
					Description: "The credential spec name",
					Required:    true,
				},
				"type": {
					Type:        framework.TypeString,
					Description: "The credential type (optional — inferred from source type and config when omitted). Set at creation: an update may repeat it, and one that changes it is refused.",
				},
				"source": {
					Type:        framework.TypeString,
					Description: "The name of the credential source to use. Set at creation: an update may repeat it, and one that changes it is refused.",
					Required:    true,
				},
				"config": {
					Type:        framework.TypeMap,
					Description: "Type-specific configuration parameters",
				},
				"min_ttl": {
					Type:        framework.TypeInt,
					Description: "Minimum TTL in seconds",
					Default:     0,
				},
				"max_ttl": {
					Type:        framework.TypeInt,
					Description: "Maximum TTL in seconds",
					Default:     0,
				},
				"rotation_period": {
					Type:        framework.TypeDurationSecond,
					Description: "Rotation period for credentials stored in the spec (0 means no rotation)",
					Default:     0,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.handleCredentialSpecCreate,
					Summary:  "Create a new credential spec",
				},
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handleCredentialSpecRead,
					Summary:  "Get credential spec information",
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback: b.handleCredentialSpecUpdate,
					Summary:  "Update credential spec",
				},
				logical.DeleteOperation: &framework.PathOperation{
					Callback: b.handleCredentialSpecDelete,
					Summary:  "Delete a credential spec",
				},
			},
			HelpSynopsis:    "Manage credential specs",
			HelpDescription: "Create, read, update, and delete credential specs.",
		},
		{
			Pattern: "cred/specs/?$",
			Fields:  map[string]*framework.FieldSchema{},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.handleCredentialSpecList,
					Summary:  "List all credential specs",
				},
			},
			HelpSynopsis:    "List credential specs",
			HelpDescription: "List all credential specs in the current namespace.",
		},
		// OAuth2 authorization-code connect flow (stateless two-call handshake).
		{
			Pattern: "cred/specs/" + framework.GenericNameRegex("name") + "/authorize",
			Fields: map[string]*framework.FieldSchema{
				"name":           {Type: framework.TypeString, Required: true},
				"redirect_uri":   {Type: framework.TypeString, Required: true},
				"state":          {Type: framework.TypeString},
				"code_challenge": {Type: framework.TypeString},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.handleCredentialSpecAuthorize,
					Summary:  "Build the OAuth2 authorize URL for a spec's connect flow",
				},
			},
			HelpSynopsis:    "Build the authorize URL for cred spec connect",
			HelpDescription: "Returns the provider authorize URL. The server holds no state between this call and /connect; the CLI supplies state and the PKCE code_challenge.",
		},
		{
			Pattern: "cred/specs/" + framework.GenericNameRegex("name") + "/connect",
			Fields: map[string]*framework.FieldSchema{
				"name":          {Type: framework.TypeString, Required: true},
				"code":          {Type: framework.TypeString, Required: true},
				"redirect_uri":  {Type: framework.TypeString, Required: true},
				"code_verifier": {Type: framework.TypeString},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.handleCredentialSpecConnect,
					Summary:  "Exchange an authorization code and seal the credential",
				},
			},
			HelpSynopsis:    "Complete cred spec connect by exchanging the authorization code",
			HelpDescription: "Exchanges the authorization code for tokens using the client secret the server holds, then seals the result into the spec.",
		},
		// Keyless plans: read-only, so they write nothing whatever the operation.
		{
			Pattern: "cred/sources/" + framework.GenericNameRegex("name") + "/keyless-plan",
			Fields:  keylessPlanFields("The credential source to plan a keyless replacement for"),
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.handleCredentialSourceKeylessPlan,
					Summary:  "Plan a keyless replacement for a credential source and its specs",
				},
			},
			HelpSynopsis:    "Plan a keyless credential source",
			HelpDescription: "Returns the keyless source and specs to create next to the keyed ones, the upstream trust they need, and the stored credentials to delete once roles use them. Writes nothing.",
		},
		{
			Pattern: "cred/specs/" + framework.GenericNameRegex("name") + "/keyless-plan",
			Fields:  keylessPlanFields("The credential spec to plan a keyless replacement for"),
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.handleCredentialSpecKeylessPlan,
					Summary:  "Plan a keyless replacement for a credential spec",
				},
			},
			HelpSynopsis:    "Plan a keyless credential spec",
			HelpDescription: "Returns the spec to create next to the keyed one, fetching its secret through credential chaining, and the stored secret to revoke once roles use it. Writes nothing.",
		},
		// Types: which config keys a read masks, known before anything is written.
		{
			Pattern: "cred/source-types/" + framework.GenericNameRegex("name"),
			Fields: map[string]*framework.FieldSchema{
				"name": {Type: framework.TypeString, Required: true, Description: "The credential source type"},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handleCredentialSourceTypeRead,
					Summary:  "Name the config keys a credential source read masks",
				},
			},
			HelpSynopsis:    "Describe a credential source type",
			HelpDescription: credentialTypeHelp,
		},
		{
			Pattern: "cred/source-types/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.handleCredentialSourceTypeList,
					Summary:  "List the credential source types",
				},
			},
			HelpSynopsis:    "List credential source types",
			HelpDescription: "Lists the credential source types this server supports.",
		},
		{
			Pattern: "cred/spec-types/" + framework.GenericNameRegex("name"),
			Fields: map[string]*framework.FieldSchema{
				"name": {Type: framework.TypeString, Required: true, Description: "The credential spec type"},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handleCredentialSpecTypeRead,
					Summary:  "Name the config keys a credential spec read masks",
				},
			},
			HelpSynopsis:    "Describe a credential spec type",
			HelpDescription: credentialTypeHelp,
		},
		{
			Pattern: "cred/spec-types/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.handleCredentialSpecTypeList,
					Summary:  "List the credential spec types",
				},
			},
			HelpSynopsis:    "List credential spec types",
			HelpDescription: "Lists the credential spec types this server supports.",
		},
	}
}

// credentialTypeHelp states the rule a client applies to a type's description.
const credentialTypeHelp = "A read of a source or spec of this type masks a non-empty config value " +
	"under a key in sensitive_fields, and, when undeclared_fields_sensitive is true, under any key " +
	"not in declared_fields. An empty value is never masked."

// credentialTypeData is the read of a source or spec type: the config keys a
// read masks. A key in sensitive is masked; when perConfig is set, so is every
// key not in declared. The lists are copied before sorting: a type or driver
// may hand back a slice it shares.
func credentialTypeData(name string, sensitive, declared []string, perConfig bool) map[string]any {
	sorted := func(fields []string) []string {
		out := slices.Clone(fields)
		if out == nil {
			out = []string{}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	if !perConfig {
		declared = nil
	}
	return map[string]any{
		"type":                        name,
		"sensitive_fields":            sorted(sensitive),
		"undeclared_fields_sensitive": perConfig,
		"declared_fields":             sorted(declared),
	}
}

// handleCredentialSourceTypeRead handles GET /sys/cred/source-types/{name}.
// A source masks its type's fixed list: no source type masks per config.
func (b *SystemBackend) handleCredentialSourceTypeRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	if b.core.credentialDriverRegistry == nil {
		return logical.ErrorResponse(logical.ErrNotFoundf("credential source type %q not found", name)), nil
	}
	factory, err := b.core.credentialDriverRegistry.GetFactory(name)
	if err != nil {
		return logical.ErrorResponse(logical.ErrNotFoundf("credential source type %q not found", name)), nil
	}
	return b.respondSuccess(credentialTypeData(name, factory.SensitiveConfigFields(), nil, false)), nil
}

// handleCredentialSourceTypeList handles LIST /sys/cred/source-types.
func (b *SystemBackend) handleCredentialSourceTypeList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	keys := []string{}
	if b.core.credentialDriverRegistry != nil {
		keys = b.core.credentialDriverRegistry.ListFactories()
		slices.Sort(keys)
	}
	return b.respondSuccess(map[string]any{"keys": keys}), nil
}

// handleCredentialSpecTypeRead handles GET /sys/cred/spec-types/{name}. A type
// that masks per config (credential.ConfigSensitivity) says so, with the keys
// it leaves to its fixed list.
func (b *SystemBackend) handleCredentialSpecTypeRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	if b.core.credentialTypeRegistry == nil {
		return logical.ErrorResponse(logical.ErrNotFoundf("credential spec type %q not found", name)), nil
	}
	credType, err := b.core.credentialTypeRegistry.GetByName(name)
	if err != nil {
		return logical.ErrorResponse(logical.ErrNotFoundf("credential spec type %q not found", name)), nil
	}
	if dynamic, ok := credType.(credential.ConfigSensitivity); ok {
		return b.respondSuccess(credentialTypeData(name, credType.SensitiveConfigFields(), dynamic.DeclaredConfigFields(), true)), nil
	}
	return b.respondSuccess(credentialTypeData(name, credType.SensitiveConfigFields(), nil, false)), nil
}

// handleCredentialSpecTypeList handles LIST /sys/cred/spec-types.
func (b *SystemBackend) handleCredentialSpecTypeList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	keys := []string{}
	if b.core.credentialTypeRegistry != nil {
		keys = b.core.credentialTypeRegistry.ListTypes()
		slices.Sort(keys)
	}
	return b.respondSuccess(map[string]any{"keys": keys}), nil
}

// convertToStringMap converts map[string]any to map[string]string
func convertToStringMap(m map[string]any) map[string]string {
	if m == nil {
		return nil
	}
	result := make(map[string]string, len(m))
	for k, v := range m {
		result[k] = stringValue(v)
	}
	return result
}

// maxExactFloat is the first integer from which a float64 no longer tells every
// integer apart from the next.
const maxExactFloat = 1 << 53

// stringValue renders a value decoded from a JSON body as the string to store. A
// number keeps its digits: 1000000, not 1e+06. One of maxExactFloat or more may
// have lost some of its digits in decoding, so it is not written out as if exact.
func stringValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if math.Abs(t) < maxExactFloat {
			return strconv.FormatFloat(t, 'f', -1, 64)
		}
	}
	return fmt.Sprintf("%v", v)
}

// maskValue is the default mask used for sensitive fields
const maskValue = "***********"

// refuseUnbackedMask refuses a write whose config sends the read mask for a key
// with no value stored behind it. The mask is read output sent back: where a
// secret is stored the write keeps it, but with none there is nothing to keep,
// and storing the mask would make it the secret. A create has nothing stored,
// so stored is the zero Config there.
func refuseUnbackedMask(incoming map[string]string, stored credential.Config) error {
	var keys []string
	for k, v := range incoming {
		if v == maskValue && stored.Get(k) == "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	slices.Sort(keys)
	return logical.ErrBadRequestf("config %s: %q is what a read shows in place of a secret, and none is stored behind it; send the value itself",
		strings.Join(keys, ", "), maskValue)
}

// maskSourceConfig masks sensitive config fields based on the driver factory
func (b *SystemBackend) maskSourceConfig(sourceType string, config map[string]string) map[string]string {
	if config == nil {
		return nil
	}

	// Get sensitive fields from driver factory
	var sensitiveFields []string
	if b.core.credentialDriverRegistry != nil {
		if factory, err := b.core.credentialDriverRegistry.GetFactory(sourceType); err == nil {
			sensitiveFields = factory.SensitiveConfigFields()
		}
	}

	// A secret the driver says the server holds is masked whether or not its
	// list names it.
	return maskFields(config, sensitiveFields, b.core.sourceStoredSecrets(sourceType, credential.NewConfig(config)))
}

// maskFields replaces the value of each field named in any of the lists with
// the mask. An empty value is left as is: it is a field an update cleared, and
// masking it would read back as a secret still held. The lists are only read,
// so a type or driver may hand back a slice it shares.
func maskFields(config map[string]string, fieldLists ...[]string) map[string]string {
	sensitive := make(map[string]bool)
	for _, fields := range fieldLists {
		for _, f := range fields {
			sensitive[f] = true
		}
	}
	masked := make(map[string]string, len(config))
	for k, v := range config {
		if sensitive[k] && v != "" {
			masked[k] = maskValue
		} else {
			masked[k] = v
		}
	}
	return masked
}

// checkSystemManagedSpecConfig refuses an operator write to a spec-config key
// the credential type declares the server owns. existing is the stored config,
// or nil on create.
//
// A key passes when the caller is not really setting it: absent, empty (an
// explicit clear, which cannot forge anything), identical to what is stored, or
// the mask sentinel standing in for a stored secret the caller read back. Any
// other value is refused, because on create there is nothing to have read back
// and on update it differs from what the server sealed.
func (b *SystemBackend) checkSystemManagedSpecConfig(specType string, incoming, existing map[string]string) error {
	if b.core.credentialTypeRegistry == nil {
		return nil
	}
	credType, err := b.core.credentialTypeRegistry.GetByName(specType)
	if err != nil {
		// An unknown type is rejected by validation further along, with a better
		// message than this check could give.
		return nil
	}
	managed, ok := credType.(credential.SystemManagedConfig)
	if !ok {
		return nil
	}

	for _, key := range managed.SystemManagedConfigFields() {
		value, present := incoming[key]
		if !present || value == "" || value == existing[key] {
			continue
		}
		if value == maskValue && existing[key] != "" {
			continue
		}
		return logical.ErrBadRequestf(
			"config key %q is sealed by the server and cannot be set through this API; "+
				"run `warden cred spec connect` to establish it", key)
	}
	return nil
}

// maskSpecConfig masks sensitive config fields based on the credential type, and
// shows the auth mount a spec pins its user to by path (showActingUserMount)
func (b *SystemBackend) maskSpecConfig(specType string, config map[string]string) map[string]string {
	if config == nil {
		return nil
	}

	// Get sensitive config fields from credential type. A type whose specs can
	// carry operator-declared fields decides per config instead of from a fixed
	// list — it cannot know in advance whether an adjunct someone added is a
	// second secret, so it errs towards masking.
	var sensitiveFields []string
	if b.core.credentialTypeRegistry != nil {
		if credType, err := b.core.credentialTypeRegistry.GetByName(specType); err == nil {
			if dynamic, ok := credType.(credential.ConfigSensitivity); ok {
				sensitiveFields = dynamic.SensitiveConfigFieldsFor(credential.NewConfig(config))
			} else {
				sensitiveFields = credType.SensitiveConfigFields()
			}
		}
	}

	// A secret the type says the spec holds is masked whether or not its list
	// names it: the two are declared apart, and a list that misses one would
	// hand the secret to every reader.
	masked := maskFields(config, sensitiveFields, b.core.specStoredSecrets(specType, credential.NewConfig(config)))
	b.core.showActingUserMount(masked)
	return masked
}

// Credential Source Handlers

// handleCredentialSourceCreate handles POST /sys/cred/sources/{name}
func (b *SystemBackend) handleCredentialSourceCreate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	sourceType := d.Get("type").(string)
	configAny, _ := d.Get("config").(map[string]any)
	rotationPeriodSec, _ := d.Get("rotation_period").(int)

	config := convertToStringMap(configAny)
	if err := refuseUnbackedMask(config, credential.Config{}); err != nil {
		return logical.ErrorResponse(err), nil
	}

	// Create credential source
	source := &credential.CredSource{
		Name:           name,
		Type:           sourceType,
		Config:         credential.NewConfig(config),
		RotationPeriod: time.Duration(rotationPeriodSec) * time.Second,
	}

	// Checked before the store call, so a refused write has no side effect.
	keylessWarnings, err := b.core.checkKeyless(keylessKindSource, name,
		b.core.sourceStoredSecrets(sourceType, source.Config))
	if err != nil {
		return logical.ErrorResponse(err), nil
	}

	// Store via credential config store
	if err := b.core.credConfigStore.CreateSource(ctx, source); err != nil {
		// Check if it's a conflict error (source already exists)
		if err == ErrSourceAlreadyExists {
			return logical.ErrorResponse(logical.ErrConflict(err.Error())), nil
		}
		return logical.ErrorResponse(err), nil
	}

	b.logger.Info("credential source created",
		logger.String("name", name),
		logger.String("type", sourceType))
	b.core.logKeylessWarnings(keylessKindSource, name, keylessWarnings)

	data := map[string]any{
		"name":            source.Name,
		"type":            source.Type,
		"config":          b.maskSourceConfig(source.Type, source.Config.Map()),
		"rotation_period": int64(source.RotationPeriod.Seconds()),
		"message":         fmt.Sprintf("Successfully created credential source %s", name),
	}
	appendWarnings(data, keylessWarnings...)
	return b.respondCreated(data), nil
}

// handleCredentialSourceRead handles GET /sys/cred/sources/{name}
func (b *SystemBackend) handleCredentialSourceRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)

	// Retrieve from credential config store
	source, err := b.core.credConfigStore.GetSource(ctx, name)
	if err != nil {
		if errors.Is(err, ErrSourceNotFound) {
			return logical.ErrorResponse(logical.ErrNotFoundf("credential source %q not found", name)), nil
		}
		return logical.ErrorResponse(err), nil
	}

	// Mask sensitive config fields
	maskedConfig := b.maskSourceConfig(source.Type, source.Config.Map())

	rotationManaged, _ := b.core.rotationManagedFields(source.Type)
	data := withRotationManaged(withStoredSecrets(map[string]any{
		"name":            source.Name,
		"type":            source.Type,
		"config":          maskedConfig,
		"rotation_period": int64(source.RotationPeriod.Seconds()),
	}, b.core.sourceStoredSecrets(source.Type, source.Config)), source.Config, rotationManaged)

	// A source that authenticates with a certificate shows when it expires and the
	// thumbprints it is registered under, so it can be rolled over in time and
	// matched against the server's list.
	if info := drivers.DescribeCertificate(source.Config.Get("certificate"), time.Now()); info != nil {
		data["certificate_info"] = info
	}

	// Include rotation schedule info if available
	if b.core.rotationManager != nil {
		ns, err := namespace.FromContext(ctx)
		if err == nil && ns != nil {
			if entry := b.core.rotationManager.GetEntry(ns.UUID, name); entry != nil {
				if nextAction := entry.GetNextAction(); !nextAction.IsZero() {
					data["next_rotation"] = nextAction.Format(time.RFC3339)
				}
				if lastRotation := entry.GetLastRotation(); !lastRotation.IsZero() {
					data["last_rotation"] = lastRotation.Format(time.RFC3339)
				}
			}
		}
	}

	return b.respondSuccess(data), nil
}

// handleCredentialSourceUpdate handles PUT /sys/cred/sources/{name}
func (b *SystemBackend) handleCredentialSourceUpdate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	configAny, _ := d.Get("config").(map[string]any)

	b.logger.Info("updating credential source", logger.String("name", name))

	// Serialize with rotation of this source: without it a rotation completing
	// between this read and the write below would be undone by the write, and
	// the source left pointing at the key that rotation just deleted.
	unlock, errResp := b.lockSource(ctx, name)
	if errResp != nil {
		return errResp, nil
	}
	defer unlock()

	// Get existing source
	existingSource, err := b.core.credConfigStore.GetSource(ctx, name)
	if err != nil {
		if errors.Is(err, ErrSourceNotFound) {
			return logical.ErrorResponse(logical.ErrNotFoundf("credential source %q not found", name)), nil
		}
		return logical.ErrorResponse(err), nil
	}

	// A source's type is set when it is created. A write naming another is
	// refused rather than ignored, so it can't look as if it had changed it;
	// one naming the same type, as a read gives it, changes nothing.
	if t, ok := d.GetOk("type"); ok {
		if t := t.(string); t != "" && t != existingSource.Type {
			return logical.ErrorResponse(logical.ErrBadRequestf(
				"type can't change: credential source %q is of type %q; create a new source for another type",
				name, existingSource.Type)), nil
		}
	}

	// Create a new source with merged config (don't modify the cached object)
	mergedConfig := make(map[string]string, existingSource.Config.Len())
	for k, v := range existingSource.Config.All() {
		mergedConfig[k] = v
	}

	// Merge new config values. See the same guard on the spec path: a value equal
	// to the mask sentinel came from a read, not from the caller, and overwriting a
	// stored secret with the literal mask would break every mint from this source.
	if configAny != nil {
		newConfig := convertToStringMap(configAny)
		if err := refuseUnbackedMask(newConfig, existingSource.Config); err != nil {
			return logical.ErrorResponse(err), nil
		}
		for key, value := range newConfig {
			if value == maskValue {
				continue
			}
			mergedConfig[key] = value
		}
	}

	// RotationPeriod is preserved from the existing entry unless the caller names
	// it. Preserving on absence is what keeps an ordinary config-only update from
	// (1) failing hvault validation, which requires a rotation_period, and (2)
	// silently stripping rotation config from every other source type.
	//
	// Honouring it when supplied is what makes a rotating source convertible. A
	// source that holds no secret of its own is refused a rotation_period, so
	// moving a keyed source onto a referenced spec means clearing the period in the
	// same write — and with no way to express that, the conversion was impossible
	// in place and delete-and-recreate is blocked while specs reference the source.
	rotationPeriod := existingSource.RotationPeriod
	if raw, ok := d.GetOk("rotation_period"); ok {
		if seconds, isInt := raw.(int); isInt {
			rotationPeriod = time.Duration(seconds) * time.Second
		}
	}

	// Create updated source for validation and persistence.
	updatedSource := &credential.CredSource{
		Name:           existingSource.Name,
		Type:           existingSource.Type,
		Config:         credential.NewConfig(mergedConfig),
		RotationPeriod: rotationPeriod,
	}

	// The resulting config is judged, not the fields sent: a write that moves the
	// source to a keyless mode and clears its secret passes, and an edit that
	// leaves a stored secret in place does not. A mask sentinel was skipped in the
	// merge above, so resending a read-back config keeps the secret and is judged
	// as keeping it. Checked before the discard below, so a refused write costs
	// nothing.
	keylessWarnings, err := b.core.checkKeyless(keylessKindSource, name,
		b.core.sourceStoredSecrets(updatedSource.Type, updatedSource.Config))
	if err != nil {
		return logical.ErrorResponse(err), nil
	}

	// A staged rotation holds a snapshot of the config being replaced, and a
	// credential created upstream to go with it. Discard it now, while the
	// driver still authenticates with the current config: after the write it
	// may not be able to, and the snapshot must never be written over this edit.
	//
	// This runs before validation, so an edit that is then rejected still
	// costs the staged rotation. That is safe — the entry goes back to idle and
	// prepares again — and cheaper than validating twice, since validation
	// opens a connection to the provider.
	if !existingSource.Config.Equal(updatedSource.Config) && b.core.rotationManager != nil {
		if err := b.core.rotationManager.DiscardStagedSource(ctx, name); err != nil {
			b.logger.Warn("failed to discard staged rotation before source update",
				logger.String("name", name), logger.Err(err))
		}
	}

	// Update via credential config store (validates and tests connection before persisting)
	if err := b.core.credConfigStore.UpdateSource(ctx, updatedSource, UpdateSourceOptions{
		ExpectedConfigHash: existingSource.Config.Hash(),
	}); err != nil {
		if errors.Is(err, ErrConfigChanged) {
			return logical.ErrorResponse(logical.ErrConflictf(
				"credential source %q changed while this update was in progress; read it again and retry", name)), nil
		}
		return logical.ErrorResponse(err), nil
	}
	b.core.logKeylessWarnings(keylessKindSource, name, keylessWarnings)

	data := map[string]any{
		"name":    updatedSource.Name,
		"message": fmt.Sprintf("Successfully updated credential source %s", name),
	}
	appendWarnings(data, keylessWarnings...)
	return b.respondSuccess(data), nil
}

// handleCredentialSourceDelete handles DELETE /sys/cred/sources/{name}
func (b *SystemBackend) handleCredentialSourceDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)

	b.logger.Info("deleting credential source", logger.String("name", name))

	unlock, errResp := b.lockSource(ctx, name)
	if errResp != nil {
		return errResp, nil
	}
	defer unlock()

	// Check for references before deletion
	references, err := b.core.credConfigStore.CheckSourceReferences(ctx, name)
	if err != nil {
		if errors.Is(err, ErrSourceNotFound) {
			return logical.ErrorResponse(logical.ErrNotFoundf("credential source %q not found", name)), nil
		}
		return logical.ErrorResponse(err), nil
	}

	if len(references) > 0 {
		b.logger.Warn("cannot delete credential source: still referenced by specs",
			logger.String("name", name),
			logger.Int("reference_count", len(references)))
		return logical.ErrorResponse(logical.ErrConflictf(
			"cannot delete credential source %s: still referenced by %d credential spec(s)",
			name, len(references))), nil
	}

	// Revoke the credentials it issued while that is still possible.
	expiration := b.core.expirationManager // a seal clears the field
	if expiration != nil {
		expiration.RevokeSource(ctx, name)
	}

	// Discard a staged rotation while the source, and the driver that can
	// delete its staged credential, still exist.
	if b.core.rotationManager != nil {
		if err := b.core.rotationManager.DiscardStagedSource(ctx, name); err != nil {
			b.logger.Warn("failed to discard staged rotation before source delete",
				logger.String("name", name), logger.Err(err))
		}
	}

	// Delete via credential config store
	if err := b.core.credConfigStore.DeleteSource(ctx, name); err != nil {
		if errors.Is(err, ErrSourceNotFound) {
			return logical.ErrorResponse(logical.ErrNotFoundf("credential source %q not found", name)), nil
		}
		return logical.ErrorResponse(err), nil
	}

	data := map[string]any{
		"message": fmt.Sprintf("Successfully deleted credential source %s", name),
	}
	if expiration != nil {
		if left := expiration.DropSource(ctx, name); left > 0 {
			appendWarnings(data, fmt.Sprintf(
				"%d credential(s) issued by the source could not be revoked and stay valid until they expire; the server log has their lease IDs", left))
		}
	}
	return b.respondSuccess(data), nil
}

// handleCredentialSourceList handles GET /sys/cred/sources
func (b *SystemBackend) handleCredentialSourceList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	// Retrieve all sources from credential config store
	sources, err := b.core.credConfigStore.ListSources(ctx)
	if err != nil {
		return logical.ErrorResponse(err), nil
	}

	// Convert to output format with masked sensitive fields
	sourceInfos := make([]map[string]any, 0, len(sources))
	// Sources of one type share its driver's list: looked up once.
	rotationManaged := make(map[string][]string)
	for _, source := range sources {
		maskedConfig := b.maskSourceConfig(source.Type, source.Config.Map())
		managed, ok := rotationManaged[source.Type]
		if !ok {
			managed, _ = b.core.rotationManagedFields(source.Type)
			rotationManaged[source.Type] = managed
		}
		sourceInfos = append(sourceInfos, withRotationManaged(withStoredSecrets(map[string]any{
			"name":            source.Name,
			"type":            source.Type,
			"config":          maskedConfig,
			"rotation_period": int64(source.RotationPeriod.Seconds()),
		}, b.core.sourceStoredSecrets(source.Type, source.Config)), source.Config, managed))
	}

	return b.respondSuccess(map[string]any{
		"sources": sourceInfos,
	}), nil
}

// Credential Spec Handlers

// handleCredentialSpecCreate handles POST /sys/cred/specs/{name}
func (b *SystemBackend) handleCredentialSpecCreate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	specType := d.Get("type").(string)
	source := d.Get("source").(string)
	configAny, _ := d.Get("config").(map[string]any)
	minTTL, _ := d.Get("min_ttl").(int)
	maxTTL, _ := d.Get("max_ttl").(int)
	rotationPeriod, _ := d.Get("rotation_period").(int)

	specConfig := convertToStringMap(configAny)
	if err := refuseUnbackedMask(specConfig, credential.Config{}); err != nil {
		return logical.ErrorResponse(err), nil
	}

	// Infer credential type from source if not provided
	if specType == "" {
		src, err := b.core.credConfigStore.GetSource(ctx, source)
		if err != nil {
			if errors.Is(err, ErrSourceNotFound) {
				return logical.ErrorResponse(logical.ErrBadRequestf("source '%s' not found", source)), nil
			}
			return logical.ErrorResponse(err), nil
		}
		factory, err := b.core.credentialDriverRegistry.GetFactory(src.Type)
		if err != nil {
			return logical.ErrorResponse(logical.ErrBadRequestf("unknown source type: %s", src.Type)), nil
		}
		specType, err = factory.InferCredentialType(credential.NewConfig(specConfig))
		if err != nil {
			return logical.ErrorResponse(logical.ErrBadRequestf(
				"cannot infer credential type for source type '%s': %s — please specify 'type' explicitly",
				src.Type, err.Error())), nil
		}
	}

	// Refuse operator-set values for keys the server seals. Checked once the type
	// is known, since the type is what declares them.
	if err := b.checkSystemManagedSpecConfig(specType, specConfig, nil); err != nil {
		return logical.ErrorResponse(err), nil
	}
	if err := b.core.storeActingUserMount(ctx, specConfig); err != nil {
		return logical.ErrorResponse(err), nil
	}

	b.logger.Info("creating credential spec",
		logger.String("name", name),
		logger.String("type", specType),
		logger.String("source", source))

	// Validate TTLs
	if minTTL < 0 || maxTTL < 0 {
		return logical.ErrorResponse(logical.ErrBadRequest("TTL values must be non-negative")), nil
	}
	if minTTL > maxTTL && maxTTL != 0 {
		return logical.ErrorResponse(logical.ErrBadRequest("min_ttl cannot be greater than max_ttl")), nil
	}

	// Create credential spec
	spec := &credential.CredSpec{
		Name:           name,
		Type:           specType,
		Source:         source,
		Config:         credential.NewConfig(specConfig),
		MinTTL:         time.Duration(minTTL) * time.Second,
		MaxTTL:         time.Duration(maxTTL) * time.Second,
		RotationPeriod: time.Duration(rotationPeriod) * time.Second,
	}

	// Checked before the store call, so a refused write has no side effect. On
	// create the source's own secrets count too: a new spec widens their use.
	keylessWarnings, errResp := b.checkSpecKeyless(ctx, spec, true)
	if errResp != nil {
		return errResp, nil
	}

	// Store via credential config store
	if err := b.core.credConfigStore.CreateSpec(ctx, spec); err != nil {
		// Check if it's a conflict error (spec already exists)
		if err == ErrSpecAlreadyExists {
			return logical.ErrorResponse(logical.ErrConflict(err.Error())), nil
		}
		return logical.ErrorResponse(err), nil
	}

	data := map[string]any{
		"name":            spec.Name,
		"type":            spec.Type,
		"source":          spec.Source,
		"config":          b.maskSpecConfig(spec.Type, spec.Config.Map()),
		"min_ttl":         int64(spec.MinTTL.Seconds()),
		"max_ttl":         int64(spec.MaxTTL.Seconds()),
		"rotation_period": int64(spec.RotationPeriod.Seconds()),
		"message":         fmt.Sprintf("Successfully created credential spec %s", name),
	}
	appendWarnings(data, b.core.assertionTTLWarnings(spec.Config)...)
	appendWarnings(data, b.core.assertionCredentialWarnings(ctx, spec)...)
	appendWarnings(data, b.core.actingUserWarnings(ctx, spec.Config)...)
	appendWarnings(data, keylessWarnings...)
	b.core.logKeylessWarnings(keylessKindSpec, name, keylessWarnings)
	return b.respondCreated(data), nil
}

// assertionTTLWarnings reports when a spec's requested assertion_ttl exceeds the
// issuer's current assertion_ttl, and so will be capped at mint.
//
// A warning, not a rejection. The issuer's value can change after the spec is stored,
// and spec validation re-runs on every spec write, so a rejection would go stale and
// start failing unrelated edits (see credential.ConfigAssertionTTL). The warning keeps
// the cap from being silent at the one moment an operator is looking.
//
// It rides in the response DATA under "warnings", where every client reads warnings:
// one older than the response's own warnings reads no other.
// Nil when nothing is requested, nothing would be capped, or no issuer is configured.
func (c *Core) assertionTTLWarnings(config credential.Config) []string {
	requested := credential.RequestedAssertionTTL(config)
	if requested == 0 {
		return nil
	}
	issuer := c.OIDCIssuer()
	if issuer == nil {
		return nil
	}
	ceiling := issuer.AssertionTTL()
	if requested <= ceiling {
		return nil
	}
	return []string{fmt.Sprintf(
		"%s %s exceeds the issuer's assertion_ttl %s: this spec's assertions will be minted with %s, since the issuer caps every assertion at its own lifetime",
		credential.ConfigAssertionTTL, requested, ceiling, ceiling)}
}

// assertionTrust returns what the upstream of a warden_assertion spec has to
// check in the JWT it is handed, or nil for a spec on any other source and while
// the issuer is off. One issuer signs for every namespace and an audience is no
// secret, so the issuer and the audience alone don't say whose agent is calling:
// the subject's prefix or the role does. jwks_uri is for an upstream that is given
// the address of the public keys and does not discover it from the issuer.
func (c *Core) assertionTrust(ctx context.Context, spec *credential.CredSpec) (map[string]string, error) {
	yields, err := c.yieldsAssertion(ctx, spec)
	if err != nil || !yields {
		return nil, err
	}
	env, _ := c.trustEnv(ctx, spec.Config)
	if env == nil {
		return nil, nil
	}
	subject := env.SubjectPrefix
	if credential.SpecAssertsEntity(spec.Config) {
		subject = env.EntitySubjectPrefix
	}
	trust := map[string]string{
		"issuer":         env.IssuerURL,
		"jwks_uri":       env.JWKSURL,
		"audience":       spec.Config.Get(credential.ConfigAssertionAudience),
		"subject_prefix": subject,
	}
	// The minimal profile renders no warden_role to check.
	if credential.AssertionProfileName(spec.Config) != profiles.MinimalProfileName {
		trust["role_prefix"] = env.NamespaceID + "/"
	}
	return trust, nil
}

// yieldsAssertion reports whether spec is on a warden_assertion source.
func (c *Core) yieldsAssertion(ctx context.Context, spec *credential.CredSpec) (bool, error) {
	// Such a spec always mints one, so any other spec is told apart without a read.
	if !credential.SpecMintsWardenAssertion(spec.Config) {
		return false, nil
	}
	source, err := c.credConfigStore.GetSource(ctx, spec.Source)
	if err != nil {
		return false, err
	}
	return source.Type == credential.SourceTypeWardenAssertion, nil
}

// assertionCredentialWarnings says, when a warden_assertion spec is written, what
// its upstream has to check (assertionTrust), or that no request can succeed yet
// because the issuer is off. The spec is stored either way, so that objects can
// be written in any order. It returns nothing for a spec on any other source.
func (c *Core) assertionCredentialWarnings(ctx context.Context, spec *credential.CredSpec) []string {
	yields, err := c.yieldsAssertion(ctx, spec)
	if err != nil || !yields {
		return nil
	}
	if issuer := c.OIDCIssuer(); issuer == nil || !issuer.Ready() {
		return []string{fmt.Sprintf("the OIDC issuer is not enabled: requests on spec %q fail until it is (warden oidc-issuer configure)", spec.Name)}
	}
	trust, err := c.assertionTrust(ctx, spec)
	if err != nil || trust == nil {
		return nil
	}
	check := fmt.Sprintf("that sub starts with %q", trust["subject_prefix"])
	if role := trust["role_prefix"]; role != "" {
		check = fmt.Sprintf("that warden_role is %q or %s", role+"<role>", check)
	}
	return []string{fmt.Sprintf(
		"the upstream of spec %q receives the JWT itself: besides issuer %q and audience %q, it must check %s, since agents of other namespaces can present the same issuer and audience",
		spec.Name, trust["issuer"], trust["audience"], check)}
}

// handleCredentialSpecRead handles GET /sys/cred/specs/{name}
func (b *SystemBackend) handleCredentialSpecRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)

	// Retrieve from credential config store
	spec, err := b.core.credConfigStore.GetSpec(ctx, name)
	if err != nil {
		if errors.Is(err, ErrSpecNotFound) {
			return logical.ErrorResponse(logical.ErrNotFoundf("credential spec %q not found", name)), nil
		}
		return logical.ErrorResponse(err), nil
	}

	rotationManaged, err := b.core.specRotationManagedFields(ctx, spec.Source)
	if err != nil {
		return logical.ErrorResponse(err), nil
	}

	// Mask sensitive config fields
	maskedConfig := b.maskSpecConfig(spec.Type, spec.Config.Map())

	data := map[string]any{
		"name":            spec.Name,
		"type":            spec.Type,
		"source":          spec.Source,
		"config":          maskedConfig,
		"min_ttl":         int64(spec.MinTTL.Seconds()),
		"max_ttl":         int64(spec.MaxTTL.Seconds()),
		"rotation_period": int64(spec.RotationPeriod.Seconds()),
		"connected":       b.specIsConnected(spec),
	}
	trust, err := b.core.assertionTrust(ctx, spec)
	if err != nil {
		return logical.ErrorResponse(err), nil
	}
	if trust != nil {
		data["trust"] = trust
	}
	return b.respondSuccess(withRotationManaged(withStoredSecrets(data,
		b.core.specStoredSecrets(spec.Type, spec.Config)), spec.Config, rotationManaged)), nil
}

// handleCredentialSpecUpdate handles PUT /sys/cred/specs/{name}
func (b *SystemBackend) handleCredentialSpecUpdate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)

	b.logger.Info("updating credential spec", logger.String("name", name))

	// Serialize the read-modify-write against a concurrent refresh-token
	// write-back (or /connect seal) for the same spec, so an edit can't clobber
	// a freshly rotated refresh_token. Same per-spec lock the minting layer uses.
	unlock, errResp := b.lockSpec(ctx, name)
	if errResp != nil {
		return errResp, nil
	}
	defer unlock()

	// Get existing spec
	spec, err := b.core.credConfigStore.GetSpec(ctx, name)
	if err != nil {
		if errors.Is(err, ErrSpecNotFound) {
			return logical.ErrorResponse(logical.ErrNotFoundf("credential spec %q not found", name)), nil
		}
		return logical.ErrorResponse(err), nil
	}

	// A spec's type and source are set when it is created. A write naming
	// others is refused rather than ignored, so it can't look as if it had
	// changed them; one naming the same, as a read gives them, changes nothing.
	if t, ok := d.GetOk("type"); ok {
		if t := t.(string); t != "" && t != spec.Type {
			return logical.ErrorResponse(logical.ErrBadRequestf(
				"type can't change: credential spec %q is of type %q; create a new spec for another type",
				name, spec.Type)), nil
		}
	}
	if s, ok := d.GetOk("source"); ok {
		if s := s.(string); s != "" && s != spec.Source {
			return logical.ErrorResponse(logical.ErrBadRequestf(
				"source can't change: credential spec %q uses source %q; create a new spec for another source",
				name, spec.Source)), nil
		}
	}

	// Create a new spec with merged config (don't modify the cached object)
	mergedConfig := make(map[string]string, spec.Config.Len())
	for k, v := range spec.Config.All() {
		mergedConfig[k] = v
	}

	// Merge new config values. A value equal to the mask sentinel is the one the
	// caller just read back, not one they typed: reads mask sensitive fields, so an
	// edit-and-resend of a whole config would otherwise persist the literal mask and
	// destroy the secret. Skipping it keeps the stored value, which is what the
	// caller meant by leaving the field as they found it. Clearing a field is still
	// possible with an empty string, which is not the sentinel.
	if configAny, ok := d.GetOk("config"); ok {
		newConfig := convertToStringMap(configAny.(map[string]any))
		// Refuse operator-set values for keys the server seals, before merging —
		// afterwards the caller's input and the stored value are indistinguishable.
		if err := b.checkSystemManagedSpecConfig(spec.Type, newConfig, spec.Config.Map()); err != nil {
			return logical.ErrorResponse(err), nil
		}
		if err := refuseUnbackedMask(newConfig, spec.Config); err != nil {
			return logical.ErrorResponse(err), nil
		}
		if err := b.core.storeActingUserMount(ctx, newConfig); err != nil {
			return logical.ErrorResponse(err), nil
		}
		for k, v := range newConfig {
			if v == maskValue {
				continue
			}
			mergedConfig[k] = v
		}
	}

	// Create updated spec for validation and persistence
	updatedSpec := &credential.CredSpec{
		Name:           spec.Name,
		Type:           spec.Type,
		Source:         spec.Source,
		Config:         credential.NewConfig(mergedConfig),
		MinTTL:         spec.MinTTL,
		MaxTTL:         spec.MaxTTL,
		RotationPeriod: spec.RotationPeriod,
	}

	if minTTL, ok := d.GetOk("min_ttl"); ok {
		ttl := minTTL.(int)
		if ttl < 0 {
			return logical.ErrorResponse(logical.ErrBadRequest("min_ttl must be non-negative")), nil
		}
		updatedSpec.MinTTL = time.Duration(ttl) * time.Second
	}

	if maxTTL, ok := d.GetOk("max_ttl"); ok {
		ttl := maxTTL.(int)
		if ttl < 0 {
			return logical.ErrorResponse(logical.ErrBadRequest("max_ttl must be non-negative")), nil
		}
		updatedSpec.MaxTTL = time.Duration(ttl) * time.Second
	}

	// Update rotation period if provided (0 disables rotation)
	if rotationPeriod, ok := d.GetOk("rotation_period"); ok {
		updatedSpec.RotationPeriod = time.Duration(rotationPeriod.(int)) * time.Second
	}

	// Validate TTLs
	if updatedSpec.MinTTL > updatedSpec.MaxTTL && updatedSpec.MaxTTL != 0 {
		return logical.ErrorResponse(logical.ErrBadRequest("min_ttl cannot be greater than max_ttl")), nil
	}

	// Update via credential config store
	// For a connected connect-gated spec (e.g. OAuth2 authorization_code), skip the
	// validation test-mint: it would consume/rotate the sealed refresh token on an
	// unrelated edit. Re-run `cred spec connect` to re-verify.
	opts := UpdateSpecOptions{ExpectedConfigHash: spec.Config.Hash()}
	if b.specRequiresConnect(updatedSpec) && b.specIsConnected(updatedSpec) {
		opts.SkipVerification = true
	}

	// The resulting config is judged, as on the source path, so an edit to a spec
	// that still holds a secret is refused under enforce until the secret moves
	// out. The source is not re-judged: its secret is judged on its own writes.
	// Checked before the discard below, so a refused write costs nothing.
	keylessWarnings, errResp := b.checkSpecKeyless(ctx, updatedSpec, false)
	if errResp != nil {
		return errResp, nil
	}

	// Discard a staged spec rotation first, as the source path does: its
	// snapshot of this config must never be written over the edit.
	if !spec.Config.Equal(updatedSpec.Config) && b.core.rotationManager != nil {
		if err := b.core.rotationManager.DiscardStagedSpec(ctx, name); err != nil {
			b.logger.Warn("failed to discard staged rotation before spec update",
				logger.String("name", name), logger.Err(err))
		}
	}

	if err := b.core.credConfigStore.UpdateSpec(ctx, updatedSpec, opts); err != nil {
		if errors.Is(err, ErrConfigChanged) {
			return logical.ErrorResponse(logical.ErrConflictf(
				"credential spec %q changed while this update was in progress; read it again and retry", name)), nil
		}
		return logical.ErrorResponse(err), nil
	}

	data := map[string]any{
		"name":    updatedSpec.Name,
		"message": fmt.Sprintf("Successfully updated credential spec %s", name),
	}
	appendWarnings(data, b.core.assertionTTLWarnings(updatedSpec.Config)...)
	appendWarnings(data, b.core.assertionCredentialWarnings(ctx, updatedSpec)...)
	appendWarnings(data, b.core.actingUserWarnings(ctx, updatedSpec.Config)...)
	appendWarnings(data, keylessWarnings...)
	b.core.logKeylessWarnings(keylessKindSpec, name, keylessWarnings)
	return b.respondSuccess(data), nil
}

// handleCredentialSpecAuthorize handles POST /sys/cred/specs/{name}/authorize.
// It returns the provider authorize URL for the spec's OAuth2 connect flow.
func (b *SystemBackend) handleCredentialSpecAuthorize(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	redirectURI := d.Get("redirect_uri").(string)
	state := d.Get("state").(string)
	codeChallenge := d.Get("code_challenge").(string)

	spec, authorizer, errResp := b.oauth2SpecAuthorizer(ctx, name)
	if errResp != nil {
		return errResp, nil
	}
	if err := validateConnectRedirectURI(spec, redirectURI); err != nil {
		return logical.ErrorResponse(logical.ErrBadRequest(err.Error())), nil
	}

	// Connect would seal a token into the spec, so under enforce the flow is
	// refused here, before the operator is sent to the provider to approve a
	// grant the server would then refuse to store.
	keylessWarnings, errResp := b.checkSpecKeyless(ctx, spec, false)
	if errResp != nil {
		return errResp, nil
	}

	authorizeURL, err := authorizer.BuildAuthorizeURL(spec, redirectURI, state, codeChallenge)
	if err != nil {
		return logical.ErrorResponse(logical.ErrBadRequest(err.Error())), nil
	}

	// The issuer travels with the authorize URL because the check it enables
	// belongs at the callback, in the CLI, before the code comes back here to
	// be redeemed. Empty when the source records none.
	data := map[string]any{
		"name":          name,
		"authorize_url": authorizeURL,
		"issuer":        authorizer.AuthorizationIssuer(),
	}
	appendWarnings(data, keylessWarnings...)
	return b.respondSuccess(data), nil
}

// handleCredentialSpecConnect handles POST /sys/cred/specs/{name}/connect. It
// exchanges the authorization code (using the client secret the server holds) and
// seals the returned tokens into the spec. Re-runnable to re-authorize.
func (b *SystemBackend) handleCredentialSpecConnect(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	code := d.Get("code").(string)
	redirectURI := d.Get("redirect_uri").(string)
	codeVerifier := d.Get("code_verifier").(string)

	if code == "" {
		return logical.ErrorResponse(logical.ErrBadRequest("code is required")), nil
	}

	// Serialize the seal against a concurrent refresh-token write-back for the
	// same spec, so a re-connect can't clobber an in-flight rotation (and vice
	// versa). Same per-spec lock the minting layer uses; keyed by ns.UUID.
	unlock, errResp := b.lockSpec(ctx, name)
	if errResp != nil {
		return errResp, nil
	}
	defer unlock()

	spec, authorizer, errResp := b.oauth2SpecAuthorizer(ctx, name)
	if errResp != nil {
		return errResp, nil
	}
	if err := validateConnectRedirectURI(spec, redirectURI); err != nil {
		return logical.ErrorResponse(logical.ErrBadRequest(err.Error())), nil
	}

	reconnected := b.specIsConnected(spec)

	// Checked before the code is exchanged: a refused connect must not consume
	// the code, or rotate a refresh token at the provider, only to discard it.
	keylessWarnings, errResp := b.checkSpecKeyless(ctx, spec, false)
	if errResp != nil {
		return errResp, nil
	}

	exchangeCtx, _ := credential.WithAssertionScope(ctx, spec.Name)
	sealed, err := authorizer.ExchangeAuthorizationCode(exchangeCtx, spec, code, redirectURI, codeVerifier)
	if errors.Is(err, credential.ErrAssertionNotRecorded) {
		// The exchange signed a client assertion no audit device recorded, and did
		// not send it: the callback is refused as a request no device records.
		b.logger.Error("spec not connected: no audit device recorded a JWT its code exchange signed",
			logger.String("spec_name", spec.Name), logger.Err(err))
		return logical.ErrorResponse(ErrInternalError), nil
	}
	if err != nil {
		return logical.ErrorResponse(logical.ErrBadRequest(err.Error())), nil
	}

	// Seal the returned keys into a copy of the spec config.
	updated := &credential.CredSpec{
		Name:           spec.Name,
		Type:           spec.Type,
		Source:         spec.Source,
		MinTTL:         spec.MinTTL,
		MaxTTL:         spec.MaxTTL,
		RotationPeriod: spec.RotationPeriod,
		Config:         spec.Config.WithAll(sealed),
	}

	// Skip verification: the exchange is itself the verification, and re-minting
	// would consume/rotate the just-sealed refresh token.
	if err := b.core.credConfigStore.UpdateSpec(ctx, updated, UpdateSpecOptions{SkipVerification: true}); err != nil {
		return logical.ErrorResponse(err), nil
	}

	msg := fmt.Sprintf("Successfully connected credential spec %s", name)
	if reconnected {
		msg = fmt.Sprintf("Successfully re-connected credential spec %s (replaced the existing authorization)", name)
	}
	b.core.logKeylessWarnings(keylessKindSpec, name, keylessWarnings)
	data := map[string]any{
		"name":        name,
		"connected":   true,
		"reconnected": reconnected,
		"message":     msg,
	}
	appendWarnings(data, keylessWarnings...)
	return b.respondSuccess(data), nil
}

// lockSource takes the per-source mutation lock shared with the rotation
// manager's source jobs, keyed by ns.UUID, returning the unlock func. It
// returns an error response if the credential manager is unavailable, the
// namespace is missing, or the context is cancelled while waiting.
func (b *SystemBackend) lockSource(ctx context.Context, name string) (func(), *logical.Response) {
	if b.core.credentialManager == nil {
		return nil, logical.ErrorResponse(logical.ErrInternal("credential manager not initialized"))
	}
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, logical.ErrorResponse(err)
	}
	unlock, err := b.core.credentialManager.LockSource(ctx, ns.UUID, name)
	if err != nil {
		return nil, logical.ErrorResponse(logical.ErrServiceUnavailablef(
			"credential source %q is busy (a rotation is in progress); retry: %v", name, err))
	}
	return unlock, nil
}

// lockSpec takes the per-spec mutation lock (shared with the minting layer's
// refresh-token write-back), keyed by ns.UUID, returning the unlock func. It
// returns an error response if the credential manager is unavailable, the
// namespace is missing, or the context is cancelled while waiting.
func (b *SystemBackend) lockSpec(ctx context.Context, name string) (func(), *logical.Response) {
	if b.core.credentialManager == nil {
		return nil, logical.ErrorResponse(logical.ErrInternal("credential manager not initialized"))
	}
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, logical.ErrorResponse(err)
	}
	unlock, err := b.core.credentialManager.LockSpec(ctx, ns.UUID, name)
	if err != nil {
		return nil, logical.ErrorResponse(err)
	}
	return unlock, nil
}

// oauth2SpecAuthorizer loads a connect-gated spec and its OAuth2Authorizer driver,
// returning an error response if the spec is missing, isn't connect-gated, or the
// source driver doesn't support the authorization-code flow.
func (b *SystemBackend) oauth2SpecAuthorizer(ctx context.Context, name string) (*credential.CredSpec, credential.OAuth2Authorizer, *logical.Response) {
	spec, err := b.core.credConfigStore.GetSpec(ctx, name)
	if err != nil {
		if errors.Is(err, ErrSpecNotFound) {
			return nil, nil, logical.ErrorResponse(logical.ErrNotFoundf("credential spec %q not found", name))
		}
		return nil, nil, logical.ErrorResponse(err)
	}
	if !b.specRequiresConnect(spec) {
		return nil, nil, logical.ErrorResponse(logical.ErrBadRequestf("credential spec %q does not use an interactive connect flow", name))
	}
	driver, err := b.core.credentialManager.GetOrCreateDriver(ctx, spec.Source)
	if err != nil {
		return nil, nil, logical.ErrorResponse(err)
	}
	authorizer, ok := driver.(credential.OAuth2Authorizer)
	if !ok {
		return nil, nil, logical.ErrorResponse(logical.ErrBadRequestf("source %q does not support the OAuth2 authorization-code flow", spec.Source))
	}
	return spec, authorizer, nil
}

// specRequiresConnect / specIsConnected query the credential type's optional
// ConnectGated interface.
func (b *SystemBackend) specRequiresConnect(spec *credential.CredSpec) bool {
	if cg := b.connectGatedType(spec.Type); cg != nil {
		return cg.RequiresConnect(spec.Config)
	}
	return false
}

func (b *SystemBackend) specIsConnected(spec *credential.CredSpec) bool {
	if cg := b.connectGatedType(spec.Type); cg != nil {
		return cg.IsConnected(spec.Config)
	}
	return false
}

func (b *SystemBackend) connectGatedType(specType string) credential.ConnectGated {
	if b.core.credentialTypeRegistry == nil {
		return nil
	}
	ct, err := b.core.credentialTypeRegistry.GetByName(specType)
	if err != nil {
		return nil
	}
	cg, _ := ct.(credential.ConnectGated)
	return cg
}

// validateConnectRedirectURI enforces the loopback redirect: if the spec pins a
// redirect_uri, require an exact match; otherwise require a 127.0.0.1/::1 loopback
// URL (any port — the ephemeral case).
func validateConnectRedirectURI(spec *credential.CredSpec, redirectURI string) error {
	if redirectURI == "" {
		return fmt.Errorf("redirect_uri is required")
	}
	if pinned := spec.Config.Get("redirect_uri"); pinned != "" {
		if redirectURI != pinned {
			return fmt.Errorf("redirect_uri %q does not match the spec's pinned redirect_uri", redirectURI)
		}
		return nil
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return fmt.Errorf("invalid redirect_uri: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("redirect_uri must use the http or https scheme")
	}
	switch u.Hostname() {
	case "127.0.0.1", "::1":
		return nil
	default:
		return fmt.Errorf("redirect_uri must be a 127.0.0.1 or ::1 loopback address")
	}
}

// handleCredentialSpecDelete handles DELETE /sys/cred/specs/{name}
func (b *SystemBackend) handleCredentialSpecDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)

	b.logger.Info("deleting credential spec", logger.String("name", name))

	unlock, errResp := b.lockSpec(ctx, name)
	if errResp != nil {
		return errResp, nil
	}
	defer unlock()

	// Discard a staged spec rotation while the spec still exists.
	if b.core.rotationManager != nil {
		if err := b.core.rotationManager.DiscardStagedSpec(ctx, name); err != nil {
			b.logger.Warn("failed to discard staged rotation before spec delete",
				logger.String("name", name), logger.Err(err))
		}
	}

	// Delete via credential config store
	if err := b.core.credConfigStore.DeleteSpec(ctx, name); err != nil {
		if errors.Is(err, ErrSpecNotFound) {
			return logical.ErrorResponse(logical.ErrNotFoundf("credential spec %q not found", name)), nil
		}
		return logical.ErrorResponse(err), nil
	}

	return b.respondSuccess(map[string]any{
		"message": fmt.Sprintf("Successfully deleted credential spec %s", name),
	}), nil
}

// handleCredentialSpecList handles GET /sys/cred/specs
func (b *SystemBackend) handleCredentialSpecList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	// Retrieve all specs from credential config store
	specs, err := b.core.credConfigStore.ListSpecs(ctx)
	if err != nil {
		return logical.ErrorResponse(err), nil
	}

	// Convert to output format with masked sensitive fields
	specInfos := make([]map[string]any, 0, len(specs))
	// Specs drawing on one source share its driver's list: looked up once.
	rotationManaged := make(map[string][]string)
	for _, spec := range specs {
		maskedConfig := b.maskSpecConfig(spec.Type, spec.Config.Map())
		managed, ok := rotationManaged[spec.Source]
		if !ok {
			if managed, err = b.core.specRotationManagedFields(ctx, spec.Source); err != nil {
				return logical.ErrorResponse(err), nil
			}
			rotationManaged[spec.Source] = managed
		}
		specInfos = append(specInfos, withRotationManaged(withStoredSecrets(map[string]any{
			"name":            spec.Name,
			"type":            spec.Type,
			"source":          spec.Source,
			"config":          maskedConfig,
			"min_ttl":         int64(spec.MinTTL.Seconds()),
			"max_ttl":         int64(spec.MaxTTL.Seconds()),
			"rotation_period": int64(spec.RotationPeriod.Seconds()),
		}, b.core.specStoredSecrets(spec.Type, spec.Config)), spec.Config, managed))
	}

	return b.respondSuccess(map[string]any{
		"specs": specInfos,
	}), nil
}
