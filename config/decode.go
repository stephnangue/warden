package config

import (
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// Warner is the minimal sink used to surface parser warnings for
// unknown HCL attributes and blocks. Single-string signature keeps
// adapters trivial. cmd/server passes StderrWarner so warnings appear
// immediately at startup — buffering until the warden GatedLogger is
// built would lose them if config load fails for any other reason.
type Warner interface {
	Warn(msg string)
}

type nopWarner struct{}

func (nopWarner) Warn(string) {}

// StderrWarner writes warnings directly to os.Stderr with a stable
// prefix. Suitable for the early config-load path where the warden
// logger has not been constructed yet.
type StderrWarner struct{}

func (StderrWarner) Warn(msg string) {
	fmt.Fprintln(os.Stderr, "[WARN] config: "+msg)
}

// decodeConfig parses HCL bytes into a *Config, warning-and-ignoring any
// attribute or block not declared on Config or its known nested block
// types (listener, storage, seal, audit). Foreign-style top-level keys
// (`ui`, `cluster_name`, `default_lease_ttl`, etc.) and unknown attrs
// inside known blocks are dropped with a warning rather than failing the
// parse.
func decodeConfig(filename string, src []byte, warner Warner) (*Config, error) {
	if warner == nil {
		warner = nopWarner{}
	}

	file, diags := hclsyntax.ParseConfig(src, filename, hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		return nil, diags
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, fmt.Errorf("internal: unexpected HCL body type %T", file.Body)
	}

	// The bootstrap and custodian blocks are decoded strictly, apart from the
	// rest.
	bootstrap, diags := takeBootstrap(body)
	custodians, d := takeCustodians(body)
	diags = append(diags, d...)
	diags = append(diags, nearStrictBlockDiags(body)...)
	if diags.HasErrors() {
		return nil, diags
	}

	pruneBody(body, warner)

	var cfg Config
	if diags := gohcl.DecodeBody(body, nil, &cfg); diags.HasErrors() {
		return nil, diags
	}
	cfg.Bootstrap = bootstrap
	cfg.Custodians = custodians
	return &cfg, nil
}

// strictBlocks are the top-level blocks decoded strictly, by name, and how
// each is written. Elsewhere an unknown block is dropped with a warning; one
// of these dropped would leave a server without what the operator meant to
// declare.
var strictBlocks = map[string]string{
	bootstrapBlockType: `bootstrap { ... }`,
	custodianBlockType: `custodian "<type>" { ... }`,
}

// nearStrictBlock returns the strict block that name is, or is one or two
// edits away from (bootstap, boostrap, Custodian), and "" for neither.
func nearStrictBlock(name string) string {
	for block := range strictBlocks {
		if editDistance(name, block) <= 2 {
			return block
		}
	}
	return ""
}

// nearStrictBlockDiags refuses each unknown top-level block whose name is a
// near-miss of a strict block's, and each unknown top-level attribute named as
// one or a near-miss of it (bootstrap = { ... }), which pruneBody would
// otherwise drop with only a warning. The strict blocks themselves are gone
// from body by now.
func nearStrictBlockDiags(body *hclsyntax.Body) hcl.Diagnostics {
	var diags hcl.Diagnostics
	known := make(map[string]bool, len(configSchema.Attributes))
	for _, a := range configSchema.Attributes {
		known[a.Name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(body.Attributes)) {
		near := nearStrictBlock(name)
		if known[name] || near == "" {
			continue
		}
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  fmt.Sprintf("Unknown attribute %q", name),
			Detail: fmt.Sprintf(`Did you mean the block %s, with no "="? An unknown attribute is dropped, `+
				`and a dropped %s block would declare nothing.`, strictBlocks[near], near),
			Subject: body.Attributes[name].SrcRange.Ptr(),
		})
	}
	for _, blk := range body.Blocks {
		near := nearStrictBlock(blk.Type)
		if _, known := nestedSchemas[blk.Type]; known || near == "" {
			continue
		}
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  fmt.Sprintf("Unknown block %q", blk.Type),
			Detail: fmt.Sprintf(`Did you mean %q? An unknown block is dropped, and a dropped %s block would declare nothing.`,
				near, near),
			Subject: blk.DefRange().Ptr(),
		})
	}
	return diags
}

// pruneBody walks body against the schemas derived from the Config struct
// hierarchy, deleting any attribute or block that gohcl would otherwise
// reject as unsupported. Each removal emits a Warn() call carrying the
// source range so operators can spot stale or typo'd keys.
func pruneBody(body *hclsyntax.Body, warner Warner) {
	pruneAgainst(body, configSchema, warner)
	for _, blk := range body.Blocks {
		inner, ok := nestedSchemas[blk.Type]
		if !ok {
			continue
		}
		pruneAgainst(blk.Body, inner, warner)
	}
}

func pruneAgainst(body *hclsyntax.Body, schema *hcl.BodySchema, warner Warner) {
	knownAttrs := make(map[string]struct{}, len(schema.Attributes))
	for _, a := range schema.Attributes {
		knownAttrs[a.Name] = struct{}{}
	}
	knownBlocks := make(map[string]struct{}, len(schema.Blocks))
	for _, b := range schema.Blocks {
		knownBlocks[b.Type] = struct{}{}
	}

	for name, attr := range body.Attributes {
		if _, ok := knownAttrs[name]; ok {
			continue
		}
		warner.Warn(fmt.Sprintf("ignoring unknown attribute %q at %s", name, attr.SrcRange))
		delete(body.Attributes, name)
	}

	kept := body.Blocks[:0]
	for _, blk := range body.Blocks {
		if _, ok := knownBlocks[blk.Type]; ok {
			kept = append(kept, blk)
			continue
		}
		warner.Warn(fmt.Sprintf("ignoring unknown block %q at %s", blk.Type, blk.DefRange()))
	}
	body.Blocks = kept
}

var (
	configSchema   *hcl.BodySchema
	nestedSchemas  map[string]*hcl.BodySchema
)

func init() {
	configSchema, _ = gohcl.ImpliedBodySchema(Config{})
	listenerSchema, _ := gohcl.ImpliedBodySchema(ListenerBlock{})
	storageSchema, _ := gohcl.ImpliedBodySchema(StorageBlock{})
	sealSchema, _ := gohcl.ImpliedBodySchema(KMS{})
	auditSchema, _ := gohcl.ImpliedBodySchema(AuditBlock{})
	signerSchema, _ := gohcl.ImpliedBodySchema(SignerBlock{})
	nestedSchemas = map[string]*hcl.BodySchema{
		"listener": listenerSchema,
		"storage":  storageSchema,
		"seal":     sealSchema,
		"audit":    auditSchema,
		"signer":   signerSchema,
	}
}
