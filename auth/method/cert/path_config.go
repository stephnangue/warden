package cert

import (
	"context"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"

	"github.com/stephnangue/warden/auth/helper"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logical"
)

// Description is what the cert method says about itself without a backend
// (helper.Description).
func Description() helper.Description {
	return helper.Description{
		ConfigFields:           configFields(),
		SensitiveFields:        sensitiveConfigFields(),
		StoredConfigKey:        "config",
		ConfigDecidesAdmission: true,
		BuiltinFacts:           certBuiltinFacts(),
		TakesRawCredential:     true,
		ProvesKey:              true,
		AliasPolicy:            certAliasPolicy,
		PinFields:              []string{"trusted_ca_pem"},
		SingleWorkloadAliases:  certSingleWorkloadAliases(),
	}
}

// sensitiveConfigFields are the cert config fields holding a secret: none.
// trusted_ca_pem holds the public certificates of the anchors a client
// certificate must chain to.
func sensitiveConfigFields() []string { return nil }

// certSingleWorkloadAliases are the alias sources that name one workload:
// the common name, the URI SAN and the serial.
func certSingleWorkloadAliases() []string { return []string{factCommonName, factURISAN, factSerial} }

// pathConfig returns the config path definition
func (b *certAuthBackend) pathConfig() *framework.Path {
	return &framework.Path{
		Pattern: "config",
		Fields:  configFields(),
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.handleConfigRead,
				Summary:  "Read certificate auth configuration",
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.handleConfigWrite,
				Summary:  "Configure certificate authentication",
			},
		},
		HelpSynopsis:    "Configure certificate authentication",
		HelpDescription: configHelp,
	}
}

// configFields are the fields of the config path, fresh on each call.
func configFields() map[string]*framework.FieldSchema {
	fields := map[string]*framework.FieldSchema{
		"trusted_ca_pem": {
			Type:        framework.TypeString,
			Description: "PEM-encoded trusted CA certificates",
		},
		"principal_claim": {
			Type:          framework.TypeString,
			Description:   "Identity source from certificate: cn (default), dns_san, email_san, uri_san, serial",
			Default:       "cn",
			AllowedValues: principalClaimAllowedValues(),
		},
		"token_ttl": {
			Type:        framework.TypeDurationSecond,
			Description: "Default token TTL (default: 1h)",
		},
		"revocation_mode": {
			Type:        framework.TypeString,
			Description: "Certificate revocation checking mode: none (default), crl, ocsp, best_effort",
			Default:     "none",
		},
		"crl_cache_ttl": {
			Type:        framework.TypeString,
			Description: "CRL cache TTL (default: 1h). Example: 30m, 2h",
			Default:     "1h",
		},
		"ocsp_timeout": {
			Type:        framework.TypeString,
			Description: "OCSP request timeout (default: 5s). Example: 3s, 10s",
			Default:     "5s",
		},
	}
	maps.Copy(fields, helper.FactsFieldSchemas(factsSources, certAliasSources))
	return fields
}

const configHelp = `This endpoint configures the certificate authentication method.

Set 'trusted_ca_pem' to the CA bundle that signs client certificates and
'principal_claim' to the identity field (cn, dns_san, email_san, uri_san, or
serial).

'entity_kind' (agent or human, default agent) names what the mount admits.
'facts' maps certificate fields to the fact names the mount publishes beyond
its built-in facts (ca, cn, dns_san, email_san, org, ou, serial, uri_san; ca
is the SHA-256 fingerprint of each trust anchor the certificate verified to); a
write replaces the whole map.`

// handleConfigRead handles reading the configuration
func (b *certAuthBackend) handleConfigRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	b.configMu.RLock()
	defer b.configMu.RUnlock()

	if b.config == nil {
		return &logical.Response{
			StatusCode: http.StatusOK,
			Data:       map[string]any{},
		}, nil
	}

	certCount := 0
	if b.config.TrustedCAPEM != "" {
		certCount = parsePEMCertificates(b.config.TrustedCAPEM)
	}

	data := map[string]any{
		"trusted_ca_pem":    b.config.TrustedCAPEM,
		"principal_claim":   b.config.PrincipalClaim,
		"trusted_ca_count":  certCount,
		"token_ttl":         b.config.TokenTTL.String(),
		"revocation_mode":   b.config.RevocationMode,
		"crl_cache_ttl":     b.config.CRLCacheTTL,
		"ocsp_timeout":      b.config.OCSPTimeout,
		"entity_kind":       b.config.EntityKind,
		"facts":             maps.Clone(b.config.Facts),
		"alias_name_source": b.config.AliasNameSource,
	}
	helper.SetWarnings(data, helper.RemovedConfigWarnings(b.config.removed))
	return &logical.Response{StatusCode: http.StatusOK, Data: data}, nil
}

// handleConfigWrite handles writing the configuration.
//
// The write is built, persisted, and only then installed, so a write that is
// refused or cannot be stored leaves the mount authenticating against what
// storage holds. Writes are serialized, so each merges onto the configuration
// the previous one left.
func (b *certAuthBackend) handleConfigWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	b.configWriteMu.Lock()
	defer b.configWriteMu.Unlock()

	// Keys of the role era are refused, not ignored: the write would otherwise
	// succeed while doing nothing the operator asked for. The stored config
	// never carries them, so this write also removes any it still did.
	if err := helper.RefuseRemovedConfigKeys(d.Raw); err != nil {
		return logical.ErrorResponse(err), nil
	}

	// Build config map from field data
	conf := make(map[string]any)

	_, factsSent := d.GetOk("facts")
	_, kindSent := d.GetOk("entity_kind")
	_, aliasSent := d.GetOk("alias_name_source")
	factsTouched := factsSent || kindSent || aliasSent

	// Copy existing config if present. A replace write starts from an empty
	// config instead, so a field it leaves out takes its default, as on a
	// fresh mount.
	b.configMu.RLock()
	if b.config != nil && !req.Replace {
		// Stored facts that do not compile would fail a write that leaves
		// them in place, whatever else it changes; say how to replace them.
		if !factsTouched {
			if err := helper.FactsWriteError(&b.config.FactsConfig, false); err != nil {
				b.configMu.RUnlock()
				return &logical.Response{
					StatusCode: http.StatusBadRequest,
					Err:        err,
				}, nil
			}
		}
		conf["trusted_ca_pem"] = b.config.TrustedCAPEM
		conf["principal_claim"] = b.config.PrincipalClaim
		conf["token_ttl"] = b.config.TokenTTL
		conf["revocation_mode"] = b.config.RevocationMode
		conf["crl_cache_ttl"] = b.config.CRLCacheTTL
		conf["ocsp_timeout"] = b.config.OCSPTimeout
		conf["entity_kind"] = b.config.EntityKind
		conf["facts"] = b.config.Facts
		conf["alias_name_source"] = b.config.AliasNameSource
	}
	b.configMu.RUnlock()

	// Apply new values from request
	for key := range d.Schema {
		if val, ok := d.GetOk(key); ok {
			conf[key] = val
		}
	}

	// A facts write replaces the whole mapping; every name must be a string.
	if raw, ok := d.GetOk("facts"); ok {
		facts, err := helper.ParseFactsField(raw)
		if err != nil {
			return &logical.Response{
				StatusCode: http.StatusBadRequest,
				Err:        err,
			}, nil
		}
		conf["facts"] = facts
	}

	// Build new config
	config, err := buildCertConfig(ctx, conf)
	if err != nil {
		return &logical.Response{
			StatusCode: http.StatusBadRequest,
			Err:        err,
		}, nil
	}
	// A write is the one place facts can be refused outright; storage and
	// load only ever see a config that compiled here.
	if err := helper.FactsWriteError(&config.FactsConfig, factsTouched); err != nil {
		return &logical.Response{
			StatusCode: http.StatusBadRequest,
			Err:        err,
		}, nil
	}

	// Persist the normalized config before installing it
	if b.storageView != nil {
		entry, err := sdklogical.StorageEntryJSON("config", normalizedCertConfig(config))
		if err != nil {
			return &logical.Response{
				StatusCode: http.StatusInternalServerError,
				Err:        err,
			}, nil
		}
		if err := b.storageView.Put(ctx, entry); err != nil {
			return &logical.Response{
				StatusCode: http.StatusInternalServerError,
				Err:        err,
			}, nil
		}
	}

	b.installConfig(config)

	data := map[string]any{
		"message": "configuration updated",
	}
	if n := config.Naming(); n != nil && n.AliasSource == factCommonName {
		if anchors := countPEMCertificates(config.TrustedCAPEM); anchors > 1 {
			helper.SetWarnings(data, []string{fmt.Sprintf(cnAliasSpansAnchors, anchors)})
		}
	}
	return &logical.Response{StatusCode: http.StatusOK, Data: data}, nil
}

// countPEMCertificates counts the CERTIFICATE blocks of a PEM bundle.
func countPEMCertificates(bundle string) int {
	n := 0
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return n
		}
		if block.Type == "CERTIFICATE" {
			n++
		}
	}
}
