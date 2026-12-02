package auth

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/stephnangue/warden/cmd/helpers"
)

var (
	tuneDescription string
	tunePath        string
	tuneJSON        string

	TuneCmd = &cobra.Command{
		Use:           "tune [PATH]",
		Args:          cobra.MaximumNArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		Short:         "Update an auth method's description",
		Long: `
Usage: warden auth tune [options] [PATH]

  Update the description of the auth method enabled at PATH. The mount is
  changed in place: it keeps its accessor, and with it the native identities
  claimed on it and the settings that name it. The PATH may be supplied
  either positionally or via -path (pick one — combining both is rejected).
  Two input modes:

    Typed flag (human-friendly):

      $ warden auth tune oidc/ -description="Operators, through Entra ID"

    Full JSON payload (agent-friendly):

      $ warden auth tune oidc/ -json @tune.json
      $ echo '{"description":"Operators, through Entra ID"}' | warden auth tune oidc/ -json -

  Tuning is a partial update: omitting -description leaves the current
  description unchanged, while -description="" clears it. -json is mutually
  exclusive with -description. Combine with -dry-run to preview the request
  without applying it.
`,
		RunE: runTune,
	}
)

func init() {
	TuneCmd.Flags().StringVar(&tuneDescription, "description", "", "New description for the auth method")
	TuneCmd.Flags().StringVar(&tunePath, "path", "", "Mount path (alternative to the positional PATH argument)")
	TuneCmd.Flags().StringVarP(&tuneJSON, "json", "j", "", "Full JSON payload — '<json>', '@file.json', or '-' for stdin (mutually exclusive with -description)")
}

func runTune(cmd *cobra.Command, args []string) error {
	path, err := helpers.RequirePath(args, tunePath)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(path, "/") {
		path = path + "/"
	}
	if err := helpers.ValidatePath(path); err != nil {
		return err
	}

	c, err := helpers.Client()
	if err != nil {
		return err
	}

	jsonPayload, err := helpers.ResolveJSONInput(tuneJSON)
	if err != nil {
		return err
	}

	if jsonPayload != nil {
		if err := helpers.RejectFlagsWithJSON(true, map[string]bool{
			"-description": cmd.Flags().Changed("description"),
		}); err != nil {
			return err
		}
		if helpers.ResolveDryRun() {
			return helpers.DryRun(c, "POST", "sys/auth/{path}/tune", jsonPayload)
		}
		resource, err := c.Operator().Post("sys/auth/"+path+"tune", jsonPayload)
		if err != nil {
			return fmt.Errorf("error tuning auth method: %w", err)
		}
		data := map[string]any{}
		var resData map[string]any
		if resource != nil {
			resData = resource.Data
		}
		helpers.MergeServerResponseInto(data, resData, map[string]any{
			"path":  path,
			"tuned": true,
		})
		helpers.PrintWarnings(helpers.ResponseWarnings(resource))
		return helpers.RenderMap(data, func() {
			fmt.Printf("Success! Tuned auth method at: %s\n", path)
		})
	}

	// Typed-flag mode. Send "description" only when the operator actually set
	// the flag, so a bare `tune` is a no-op rather than clearing the field.
	body := map[string]any{}
	if cmd.Flags().Changed("description") {
		body["description"] = tuneDescription
	}

	if helpers.ResolveDryRun() {
		return helpers.DryRun(c, "POST", "sys/auth/{path}/tune", body)
	}

	warnings, err := c.Sys().TuneAuthWithWarnings(context.Background(), path, body)
	if err != nil {
		return fmt.Errorf("error tuning auth method: %w", err)
	}
	helpers.PrintWarnings(warnings)

	data := map[string]any{"path": path, "tuned": true}
	if len(warnings) > 0 {
		data["warnings"] = warnings
	}
	return helpers.RenderMap(data, func() {
		fmt.Printf("Success! Tuned auth method at: %s\n", path)
	})
}
