package config

import (
	"fmt"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// bootstrapBlockType is the name of the bootstrap block.
const bootstrapBlockType = "bootstrap"

// BootstrapBlock is the bootstrap block of the server config: the auth mounts
// and the groups the cluster creates for itself, and owns, and root's
// auto_auth_path.
//
// It is decoded strictly: an unknown attribute or block inside it is an
// error, where the rest of the config drops one with a warning, since a typo
// in the block that grants operator access must not pass silently. A nil
// *BootstrapBlock is a config without the block; a non-nil one holding
// nothing is an empty block. The two differ.
//
// Values are kept as written: a "file://" or "env://" reference is resolved
// by the checks and the writes that use it (ResolveValue), never here. Labels
// (a method type, a path, a group name) are never references.
type BootstrapBlock struct {
	// AutoAuthPath is root's auto_auth_path, "" when the block sets none.
	AutoAuthPath string
	Auths        []*BootstrapAuth
	Groups       []*BootstrapGroup

	// DefRange is where the block starts, and Attrs its attributes with
	// their source positions, for findings.
	DefRange hcl.Range
	Attrs    hcl.Attributes
}

// BootstrapAuth is an auth block: an auth method of type Type mounted at
// auth/<Path>, configured with Config.
type BootstrapAuth struct {
	Type string
	Path string
	// Config is the body of auth/<Path>/config, in the shapes a handler takes
	// from a JSON body: string, float64, bool, []any and map[string]any. A
	// number, a bool and a string stay what they were written as.
	Config map[string]any

	DefRange hcl.Range
	Attrs    hcl.Attributes
}

// BootstrapGroup is a group block: a virtual group named Name.
type BootstrapGroup struct {
	Name        string
	Roles       []string
	Rules       []map[string][]string
	Description string
	// ValidUntil is the instant, as written (RFC 3339), after which the group
	// grants nothing; "" for none.
	ValidUntil string
	Metadata   map[string]string

	DefRange hcl.Range
	Attrs    hcl.Attributes
}

var (
	bootstrapSchema = &hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "auto_auth_path"}},
		Blocks: []hcl.BlockHeaderSchema{
			{Type: "auth", LabelNames: []string{"type", "path"}},
			{Type: "group", LabelNames: []string{"name"}},
		},
	}
	bootstrapAuthSchema = &hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "config", Required: true}},
	}
	bootstrapGroupSchema = &hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{
			{Name: "roles", Required: true},
			{Name: "rules", Required: true},
			{Name: "description"},
			{Name: "valid_until"},
			{Name: "metadata"},
		},
	}
)

// takeBootstrap removes the bootstrap blocks from body, so that the rest of
// the config decodes as before, and decodes the one it may hold. A second one
// is an error: it must not replace the first.
func takeBootstrap(body *hclsyntax.Body) (*BootstrapBlock, hcl.Diagnostics) {
	var found []*hclsyntax.Block
	kept := body.Blocks[:0]
	for _, blk := range body.Blocks {
		if blk.Type == bootstrapBlockType {
			found = append(found, blk)
			continue
		}
		kept = append(kept, blk)
	}
	body.Blocks = kept
	switch len(found) {
	case 0:
		return nil, nil
	case 1:
		return decodeBootstrap(found[0])
	}
	return nil, hcl.Diagnostics{{
		Severity: hcl.DiagError,
		Summary:  "Duplicate bootstrap block",
		Detail:   fmt.Sprintf("A config holds one bootstrap block; the first is at %s.", found[0].DefRange()),
		Subject:  found[1].DefRange().Ptr(),
	}}
}

func decodeBootstrap(blk *hclsyntax.Block) (*BootstrapBlock, hcl.Diagnostics) {
	var diags hcl.Diagnostics
	if len(blk.Labels) > 0 {
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Extraneous label for bootstrap",
			Detail:   "A bootstrap block takes no label.",
			Subject:  blk.LabelRanges[0].Ptr(),
		})
	}
	content, d := blk.Body.Content(bootstrapSchema)
	diags = append(diags, d...)
	b := &BootstrapBlock{DefRange: blk.DefRange(), Attrs: content.Attributes}
	if attr, ok := content.Attributes["auto_auth_path"]; ok {
		b.AutoAuthPath, d = stringAttr(attr, "bootstrap: auto_auth_path")
		diags = append(diags, d...)
	}
	for _, inner := range content.Blocks {
		switch inner.Type {
		case "auth":
			a, d := decodeBootstrapAuth(inner)
			diags = append(diags, d...)
			b.Auths = append(b.Auths, a)
		case "group":
			g, d := decodeBootstrapGroup(inner)
			diags = append(diags, d...)
			b.Groups = append(b.Groups, g)
		}
	}
	return b, diags
}

func decodeBootstrapAuth(blk *hcl.Block) (*BootstrapAuth, hcl.Diagnostics) {
	a := &BootstrapAuth{Type: blk.Labels[0], Path: blk.Labels[1], DefRange: blk.DefRange}
	content, diags := blk.Body.Content(bootstrapAuthSchema)
	a.Attrs = content.Attributes
	if attr, ok := content.Attributes["config"]; ok {
		at := fmt.Sprintf("bootstrap: auth %q: config", a.Path)
		v, d := attrJSON(attr, at)
		diags = append(diags, d...)
		if v != nil {
			m, ok := v.(map[string]any)
			if !ok {
				diags = append(diags, valueDiag(attr, at, "an object of the mount's config fields"))
			}
			a.Config = m
		}
	}
	return a, diags
}

func decodeBootstrapGroup(blk *hcl.Block) (*BootstrapGroup, hcl.Diagnostics) {
	g := &BootstrapGroup{Name: blk.Labels[0], DefRange: blk.DefRange}
	content, diags := blk.Body.Content(bootstrapGroupSchema)
	g.Attrs = content.Attributes
	at := func(name string) string { return fmt.Sprintf("bootstrap: group %q: %s", g.Name, name) }
	var d hcl.Diagnostics
	if attr, ok := content.Attributes["roles"]; ok {
		g.Roles, d = stringsAttr(attr, at("roles"))
		diags = append(diags, d...)
	}
	if attr, ok := content.Attributes["rules"]; ok {
		g.Rules, d = rulesAttr(attr, at("rules"))
		diags = append(diags, d...)
	}
	if attr, ok := content.Attributes["description"]; ok {
		g.Description, d = stringAttr(attr, at("description"))
		diags = append(diags, d...)
	}
	if attr, ok := content.Attributes["valid_until"]; ok {
		g.ValidUntil, d = stringAttr(attr, at("valid_until"))
		diags = append(diags, d...)
	}
	if attr, ok := content.Attributes["metadata"]; ok {
		g.Metadata, d = stringMapAttr(attr, at("metadata"))
		diags = append(diags, d...)
	}
	return g, diags
}

// attrJSON evaluates attr with no variables and no functions, so "${" in a
// string starts a template only "$${" escapes, and converts it to the shapes
// a handler takes from a JSON body. at names it in findings.
func attrJSON(attr *hcl.Attribute, at string) (any, hcl.Diagnostics) {
	if diags := duplicateKeyDiags(attr.Expr, at); diags.HasErrors() {
		return nil, diags
	}
	v, diags := attr.Expr.Value(nil)
	if diags.HasErrors() {
		return nil, diags
	}
	return jsonValue(v, at, attr)
}

// duplicateKeyDiags refuses an object, at any depth of expr, that gives one
// key twice: evaluated, the last would win in silence, and a second
// dpop_enabled, or a second mount in a rule, would replace the first.
func duplicateKeyDiags(expr hcl.Expression, at string) hcl.Diagnostics {
	var diags hcl.Diagnostics
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		seen := make(map[string]bool, len(e.Items))
		for _, item := range e.Items {
			if k, d := item.KeyExpr.Value(nil); !d.HasErrors() && k.Type() == cty.String && k.IsKnown() && !k.IsNull() {
				key := k.AsString()
				if seen[key] {
					diags = append(diags, &hcl.Diagnostic{
						Severity: hcl.DiagError,
						Summary:  "Duplicate key",
						Detail:   fmt.Sprintf("%s: the key %q is given twice in one object; give it once.", at, key),
						Subject:  item.KeyExpr.Range().Ptr(),
					})
				}
				seen[key] = true
			}
			diags = append(diags, duplicateKeyDiags(item.ValueExpr, at)...)
		}
	case *hclsyntax.TupleConsExpr:
		for _, x := range e.Exprs {
			diags = append(diags, duplicateKeyDiags(x, at)...)
		}
	}
	return diags
}

// jsonValue converts v to string, float64, bool, []any or map[string]any. A
// null, at any depth, is refused: an empty list or map is how a field is
// cleared.
func jsonValue(v cty.Value, at string, attr *hcl.Attribute) (any, hcl.Diagnostics) {
	if v.IsNull() {
		return nil, hcl.Diagnostics{valueDiag(attr, at, "a value: null is not allowed; an empty list or map clears a field")}
	}
	t := v.Type()
	switch {
	case t == cty.String:
		return v.AsString(), nil
	case t == cty.Number:
		f, _ := v.AsBigFloat().Float64()
		return f, nil
	case t == cty.Bool:
		return v.True(), nil
	case t.IsListType() || t.IsTupleType() || t.IsSetType():
		out := make([]any, 0, v.LengthInt())
		var diags hcl.Diagnostics
		i := 0
		for it := v.ElementIterator(); it.Next(); i++ {
			_, ev := it.Element()
			e, d := jsonValue(ev, fmt.Sprintf("%s[%d]", at, i), attr)
			diags = append(diags, d...)
			out = append(out, e)
		}
		return out, diags
	case t.IsMapType() || t.IsObjectType():
		out := map[string]any{}
		var diags hcl.Diagnostics
		for it := v.ElementIterator(); it.Next(); {
			k, ev := it.Element()
			key := k.AsString()
			e, d := jsonValue(ev, at+"."+key, attr)
			diags = append(diags, d...)
			out[key] = e
		}
		return out, diags
	}
	return nil, hcl.Diagnostics{valueDiag(attr, at, "a string, a number, a bool, a list or an object")}
}

func stringAttr(attr *hcl.Attribute, at string) (string, hcl.Diagnostics) {
	v, diags := attrJSON(attr, at)
	if diags.HasErrors() {
		return "", diags
	}
	s, ok := v.(string)
	if !ok {
		return "", hcl.Diagnostics{valueDiag(attr, at, "a string")}
	}
	return s, nil
}

func stringsAttr(attr *hcl.Attribute, at string) ([]string, hcl.Diagnostics) {
	v, diags := attrJSON(attr, at)
	if diags.HasErrors() {
		return nil, diags
	}
	out, ok := stringList(v)
	if !ok {
		return nil, hcl.Diagnostics{valueDiag(attr, at, "a list of strings")}
	}
	return out, nil
}

func stringMapAttr(attr *hcl.Attribute, at string) (map[string]string, hcl.Diagnostics) {
	v, diags := attrJSON(attr, at)
	if diags.HasErrors() {
		return nil, diags
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, hcl.Diagnostics{valueDiag(attr, at, "an object of strings")}
	}
	out := make(map[string]string, len(m))
	for k, e := range m {
		s, ok := e.(string)
		if !ok {
			diags = append(diags, valueDiag(attr, at+"."+k, "a string"))
			continue
		}
		out[k] = s
	}
	return out, diags
}

// rulesAttr decodes a group's rules: a list of objects, each selector a list
// of strings.
func rulesAttr(attr *hcl.Attribute, at string) ([]map[string][]string, hcl.Diagnostics) {
	v, diags := attrJSON(attr, at)
	if diags.HasErrors() {
		return nil, diags
	}
	list, ok := v.([]any)
	if !ok {
		return nil, hcl.Diagnostics{valueDiag(attr, at, "a list of rules")}
	}
	rules := make([]map[string][]string, 0, len(list))
	for i, r := range list {
		ruleAt := fmt.Sprintf("%s[%d]", at, i)
		m, ok := r.(map[string]any)
		if !ok {
			diags = append(diags, valueDiag(attr, ruleAt, "an object of selectors"))
			continue
		}
		rule := make(map[string][]string, len(m))
		for k, sv := range m {
			values, ok := stringList(sv)
			if !ok {
				diags = append(diags, valueDiag(attr, ruleAt+"."+k, "a list of strings"))
				continue
			}
			rule[k] = values
		}
		rules = append(rules, rule)
	}
	return rules, diags
}

// stringList returns v as a list of strings, if it is one.
func stringList(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(list))
	for i, e := range list {
		s, ok := e.(string)
		if !ok {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

func valueDiag(attr *hcl.Attribute, at, want string) *hcl.Diagnostic {
	return &hcl.Diagnostic{
		Severity: hcl.DiagError,
		Summary:  "Invalid bootstrap value",
		Detail:   fmt.Sprintf("%s: want %s.", at, want),
		Subject:  attr.Expr.Range().Ptr(),
	}
}

// nearBootstrap reports whether name, an unknown top-level block, is one or
// two edits away from "bootstrap" (bootstap, boostrap, Bootstrap). Elsewhere
// an unknown block is dropped with a warning; a dropped bootstrap block would
// leave a server that never applies what the operator meant to declare.
func nearBootstrap(name string) bool {
	return name != bootstrapBlockType && editDistance(name, bootstrapBlockType) <= 2
}

// editDistance is the Levenshtein distance between a and b, in bytes.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
