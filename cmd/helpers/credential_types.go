package helpers

import (
	"fmt"
	"strings"

	"github.com/stephnangue/warden/api"
)

// RunCredentialTypes is `warden cred <kind> types [<type>]`, kind being
// "source" or "spec". With no type it lists the types of that kind; with one it
// names the config keys a read of a <kind> of that type masks.
func RunCredentialTypes(kind string, args []string) error {
	c, err := Client()
	if err != nil {
		return err
	}
	sys := c.Sys()

	if len(args) == 0 {
		list := sys.ListCredentialSourceTypes
		if kind == "spec" {
			list = sys.ListCredentialSpecTypes
		}
		keys, err := list()
		if err != nil {
			return fmt.Errorf("error listing credential %s types: %w", kind, err)
		}
		return RenderStrings(keys, func() {
			for _, k := range keys {
				fmt.Fprintln(outWriter, k)
			}
		})
	}

	name := args[0]
	if err := ValidatePath(name); err != nil {
		return err
	}
	get := sys.GetCredentialSourceType
	if kind == "spec" {
		get = sys.GetCredentialSpecType
	}
	info, err := get(name)
	if err != nil {
		return fmt.Errorf("error reading credential %s type %s: %w", kind, name, err)
	}

	PrintWarnings(info.Warnings)
	data := map[string]any{
		"type":                        info.Type,
		"sensitive_fields":            info.SensitiveFields,
		"undeclared_fields_sensitive": info.UndeclaredFieldsSensitive,
		"declared_fields":             info.DeclaredFields,
	}
	if len(info.Warnings) > 0 {
		data["warnings"] = info.Warnings
	}
	return RenderMap(data, func() {
		// Masks names the sensitive fields itself; the declared ones, a long
		// list, go one to a row.
		rows := [][]any{
			{"Type", info.Type},
			{"Masks", MaskedKeysSummary(info)},
		}
		if info.UndeclaredFieldsSensitive {
			for i, field := range info.DeclaredFields {
				label := ""
				if i == 0 {
					label = "Declared Fields"
				}
				rows = append(rows, []any{label, field})
			}
		}
		PrintTable([]string{"Key", "Value"}, rows)
	})
}

// MaskedKeysSummary states in one line which keys a read of the type masks.
func MaskedKeysSummary(info *api.CredentialTypeInfo) string {
	sensitive := strings.Join(info.SensitiveFields, ", ")
	switch {
	case info.UndeclaredFieldsSensitive && sensitive != "":
		return sensitive + ", and every key not declared"
	case info.UndeclaredFieldsSensitive:
		return "every key not declared"
	case sensitive != "":
		return sensitive
	default:
		return "no key"
	}
}
