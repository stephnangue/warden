package config

import (
	"fmt"
	"maps"
	"regexp"
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const (
	// custodianBlockType is the name of the custodian block.
	custodianBlockType = "custodian"
	// badgeBlockType is the name of the block inside it.
	badgeBlockType = "badge"
)

// CustodianBlock is a custodian block of the server config: how the server
// proves itself to the service that keeps its keys, and the badges that
// service issues it.
//
// It is decoded strictly, as the bootstrap block is, but its attributes are
// handed over as written: which ones a type takes is for internal/badge and
// the type to say.
type CustodianBlock struct {
	// Type is the block's label. A config holds one custodian of each type.
	Type   string
	Attrs  map[string]string
	Badges []BadgeBlock

	DefRange hcl.Range
}

// BadgeBlock is a badge block inside a custodian: one named sign-in, for one
// of the server's own jobs.
type BadgeBlock struct {
	// Type is the first label, what the badge gives, and Name the second,
	// what a consumer names it by: unique across the config.
	Type  string
	Name  string
	Attrs map[string]string

	DefRange hcl.Range
}

// maxBadgeName is the longest badge name.
const maxBadgeName = 63

// badgeName is a badge's name: lower-case letters, digits and single hyphens
// between them.
var badgeName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// takeCustodians removes the custodian blocks from body, so that the rest of
// the config decodes as before, and decodes them. A badge block outside a
// custodian is an error: dropped with a warning, as any other unknown block,
// it would leave its consumer without a sign-in.
func takeCustodians(body *hclsyntax.Body) ([]CustodianBlock, hcl.Diagnostics) {
	var custodians []CustodianBlock
	var diags hcl.Diagnostics
	kept := body.Blocks[:0]
	for _, blk := range body.Blocks {
		switch blk.Type {
		case custodianBlockType:
			c, d := decodeCustodian(blk)
			diags = append(diags, d...)
			custodians = append(custodians, c)
		case badgeBlockType:
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Misplaced badge block",
				Detail:   "A badge block goes inside the custodian block that issues it.",
				Subject:  blk.DefRange().Ptr(),
			})
		default:
			kept = append(kept, blk)
		}
	}
	body.Blocks = kept
	return custodians, diags
}

func decodeCustodian(blk *hclsyntax.Block) (CustodianBlock, hcl.Diagnostics) {
	c := CustodianBlock{DefRange: blk.DefRange()}
	if len(blk.Labels) != 1 {
		return c, hcl.Diagnostics{labelsDiag(blk, `A custodian block takes one label, its type: custodian "<type>" { ... }.`)}
	}
	c.Type = blk.Labels[0]
	at := fmt.Sprintf("custodian %q", c.Type)

	var diags hcl.Diagnostics
	c.Attrs, diags = plainStrings(blk.Body, at)
	for _, inner := range blk.Body.Blocks {
		if inner.Type != badgeBlockType {
			diags = append(diags, unexpectedBlockDiag(inner, at, "it holds badge blocks only"))
			continue
		}
		b, d := decodeBadge(inner, at)
		diags = append(diags, d...)
		c.Badges = append(c.Badges, b)
	}
	return c, diags
}

func decodeBadge(blk *hclsyntax.Block, in string) (BadgeBlock, hcl.Diagnostics) {
	b := BadgeBlock{DefRange: blk.DefRange()}
	if len(blk.Labels) != 2 {
		return b, hcl.Diagnostics{labelsDiag(blk, `A badge block takes two labels, its type and its name: badge "<type>" "<name>" { ... }.`)}
	}
	b.Type, b.Name = blk.Labels[0], blk.Labels[1]
	at := fmt.Sprintf("%s: badge %q %q", in, b.Type, b.Name)

	var diags hcl.Diagnostics
	b.Attrs, diags = plainStrings(blk.Body, at)
	if len(b.Name) > maxBadgeName || !badgeName.MatchString(b.Name) {
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Invalid badge name",
			Detail: fmt.Sprintf("%s: a badge's name is lower-case letters, digits and single hyphens between them, at most %d characters.",
				at, maxBadgeName),
			Subject: blk.LabelRanges[1].Ptr(),
		})
	}
	for _, inner := range blk.Body.Blocks {
		diags = append(diags, unexpectedBlockDiag(inner, at, "it holds no block"))
	}
	return b, diags
}

// plainStrings returns body's attributes, each a string that is not a
// reference: neither block holds a secret, so nothing in one is kept
// elsewhere.
func plainStrings(body *hclsyntax.Body, at string) (map[string]string, hcl.Diagnostics) {
	var diags hcl.Diagnostics
	attrs := make(map[string]string, len(body.Attributes))
	for _, name := range slices.Sorted(maps.Keys(body.Attributes)) {
		attr := body.Attributes[name].AsHCLAttribute()
		// No variables and no functions, as in the bootstrap block.
		v, d := attr.Expr.Value(nil)
		if d.HasErrors() {
			diags = append(diags, d...)
			continue
		}
		if v.IsNull() || v.Type() != cty.String {
			diags = append(diags, valueDiag(attr, at+": "+name, "a string"))
			continue
		}
		s := v.AsString()
		if IsReference(s) || IsBareReference(s) {
			diags = append(diags, valueDiag(attr, at+": "+name, "the value itself: the block holds no secret, and takes no file:// or env:// reference"))
			continue
		}
		attrs[name] = s
	}
	return attrs, diags
}

func labelsDiag(blk *hclsyntax.Block, detail string) *hcl.Diagnostic {
	return &hcl.Diagnostic{
		Severity: hcl.DiagError,
		Summary:  fmt.Sprintf("Wrong labels for %s", blk.Type),
		Detail:   detail,
		Subject:  blk.DefRange().Ptr(),
	}
}

func unexpectedBlockDiag(blk *hclsyntax.Block, at, holds string) *hcl.Diagnostic {
	return &hcl.Diagnostic{
		Severity: hcl.DiagError,
		Summary:  "Unsupported block type",
		Detail:   fmt.Sprintf("%s: a %q block is not expected here; %s.", at, blk.Type, holds),
		Subject:  blk.DefRange().Ptr(),
	}
}

// validateCustodians refuses a second custodian of one type and a badge name
// used twice, in one file or across a config directory. Every other block of
// a later file replaces an earlier file's: a custodian doesn't, since a file
// that merely sorts later would send the server's proof of itself elsewhere.
func validateCustodians(custodians []CustodianBlock) error {
	types := make(map[string]hcl.Range, len(custodians))
	names := make(map[string]hcl.Range)
	for _, c := range custodians {
		if first, ok := types[c.Type]; ok {
			return fmt.Errorf("custodian %q: declared twice, at %s and %s; a config holds one custodian of each type",
				c.Type, first, c.DefRange)
		}
		types[c.Type] = c.DefRange
		for _, b := range c.Badges {
			if first, ok := names[b.Name]; ok {
				return fmt.Errorf("two badges are named %q, at %s and %s; a badge's name is unique across the config, whatever its type",
					b.Name, first, b.DefRange)
			}
			names[b.Name] = b.DefRange
		}
	}
	return nil
}
