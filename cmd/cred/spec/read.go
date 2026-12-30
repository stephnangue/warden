package spec

import (
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/stephnangue/warden/cmd/helpers"
)

var ReadCmd = &cobra.Command{
	Use:           "read <name>",
	Short:         "Read a credential specification",
	SilenceUsage:  true,
	SilenceErrors: true,
	Args:          cobra.ExactArgs(1),
	RunE:          runRead,
}

func runRead(cmd *cobra.Command, args []string) error {
	name := args[0]
	if err := helpers.ValidatePath(name); err != nil {
		return err
	}

	c, err := helpers.Client()
	if err != nil {
		return err
	}

	sp, err := c.Sys().GetCredentialSpec(name)
	if err != nil {
		return fmt.Errorf("error reading credential spec %s: %w", name, err)
	}

	data := map[string]any{
		"name":    sp.Name,
		"type":    sp.Type,
		"source":  sp.Source,
		"min_ttl": sp.MinTTL,
		"max_ttl": sp.MaxTTL,
	}
	if sp.RotationPeriod > 0 {
		data["rotation_period"] = sp.RotationPeriod.String()
	}
	if len(sp.StoredSecrets) > 0 {
		data["stored_secrets"] = sp.StoredSecrets
	}
	if len(sp.RotationManaged) > 0 {
		data["rotation_managed"] = sp.RotationManaged
	}
	if len(sp.Config) > 0 {
		cfg := make(map[string]any, len(sp.Config))
		for k, v := range sp.Config {
			cfg[k] = v
		}
		data["config"] = cfg
	}
	if len(sp.Trust) > 0 {
		data["trust"] = sp.Trust
	}

	return helpers.RenderMap(data, func() {
		headers := []string{"Key", "Value"}
		rows := [][]any{
			{"Name", sp.Name},
			{"Type", sp.Type},
			{"Source", sp.Source},
			{"Min TTL", sp.MinTTL},
			{"Max TTL", sp.MaxTTL},
		}
		if sp.RotationPeriod > 0 {
			rows = append(rows, []any{"Rotation Period", sp.RotationPeriod})
		} else {
			rows = append(rows, []any{"Rotation Period", "disabled"})
		}
		if len(sp.StoredSecrets) > 0 {
			rows = append(rows, []any{"Stored Secrets", strings.Join(sp.StoredSecrets, ", ")})
		}
		if len(sp.RotationManaged) > 0 {
			rows = append(rows, []any{"Rotation Managed", strings.Join(sp.RotationManaged, ", ")})
		}
		rows = appendSection(rows, "Config", sp.Config)
		rows = appendSection(rows, "Trust (for the upstream to check)", sp.Trust)
		helpers.PrintTable(headers, rows)
	})
}

// appendSection adds a title row and one indented row per entry of values, in
// key order, or nothing when there are none.
func appendSection(rows [][]any, title string, values map[string]string) [][]any {
	if len(values) == 0 {
		return rows
	}
	rows = append(rows, []any{title, ""})
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rows = append(rows, []any{"  " + k, values[k]})
	}
	return rows
}
