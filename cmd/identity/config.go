package identity

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
)

var (
	configUnknownAliases string
	configExemptMounts   []string
	configAutoAuthPath   string
	configForce          bool
	configJSON           string
	configResetForce     bool

	ConfigCmd = &cobra.Command{
		Use:   "config",
		Short: "Read or write the namespace's identity verdict settings (sudo)",
		Long: `
Usage: warden identity config <subcommand> [options]

  The identity config decides how the namespace treats a caller by its
  native identity, before any role is considered:

    unknown_aliases  observe (default): callers no entity claims are
                     admitted as before.
                     deny: they are refused, and so is a claimed caller
                     whose entity is not governed, unless their mount is
                     exempt.
    exempt_mounts    auth mounts deny never applies to, e.g. a CI
                     mount whose callers are anonymous by design.
    auto_auth_path   the auth mount that admits a raw credential (a JWT,
                     a certificate) on the namespace's paths off any
                     provider's surface, e.g. auth/ci/ for a pipeline
                     that operates Warden. It must take a raw credential
                     (not oidc) and admit agents.

  A claimed caller whose entity is suspended or retired is refused in
  every mode. People signed in with 'warden login' are never refused for
  their native identity.

      $ warden identity config read
      $ warden identity config write -json '{
          "unknown_aliases": "deny",
          "exempt_mounts": ["auth/github-oidc/"]
        }'
      $ warden identity config reset

  Please see the individual subcommand help for detailed usage information.
`,
	}

	ConfigReadCmd = &cobra.Command{
		Use:           "read",
		SilenceUsage:  true,
		SilenceErrors: true,
		Short:         "Read the namespace's identity config (sudo)",
		Args:          cobra.NoArgs,
		RunE:          runConfigRead,
	}

	ConfigWriteCmd = &cobra.Command{
		Use:           "write",
		SilenceUsage:  true,
		SilenceErrors: true,
		Short:         "Write the namespace's identity config (sudo)",
		Long: `
Usage: warden identity config write [options]

  Write the fields you name; the others keep their value. -exempt-mount
  replaces the whole list (repeat it, or pass -exempt-mount="" to clear
  it); -auto-auth-path="" clears the auto-auth mount. A config that would
  refuse your own requests is refused unless you pass -force. Requires a
  token with sudo on sys/identity/config.

      $ warden identity config write -json '{
          "unknown_aliases": "deny",
          "exempt_mounts": ["auth/github-oidc/"],
          "auto_auth_path": "auth/ci/"
        }'

      $ warden identity config write -unknown-aliases=deny -exempt-mount=auth/github-oidc/
      $ warden identity config write -auto-auth-path=auth/ci/
      $ warden identity config write -unknown-aliases=observe
`,
		Args: cobra.NoArgs,
		RunE: runConfigWrite,
	}

	ConfigResetCmd = &cobra.Command{
		Use:           "reset",
		SilenceUsage:  true,
		SilenceErrors: true,
		Short:         "Restore the defaults of the namespace's identity config (sudo)",
		Long: `
Usage: warden identity config reset [options]

  Restore the defaults: unknown_aliases observe, no exempt mount, no
  auto_auth_path. A reset that would refuse your own requests (they are
  admitted through the auto_auth_path it clears) is refused unless you
  pass -force. Requires a token with sudo on sys/identity/config.

      $ warden identity config reset
`,
		Args: cobra.NoArgs,
		RunE: runConfigReset,
	}
)

func init() {
	fs := ConfigWriteCmd.Flags()
	fs.StringVar(&configUnknownAliases, "unknown-aliases", "", `"observe" or "deny"`)
	fs.StringSliceVar(&configExemptMounts, "exempt-mount", nil,
		"An auth mount deny never applies to, by path (repeatable; replaces the list)")
	fs.StringVar(&configAutoAuthPath, "auto-auth-path", "",
		`The auth mount, by path, that admits a raw credential off any provider's surface ("" clears it)`)
	fs.BoolVar(&configForce, "force", false, "Write a config that would refuse your own requests")
	fs.StringVarP(&configJSON, "json", "j", "",
		"Full JSON payload — '<json>', '@file.json', or '-' for stdin (mutually exclusive with the typed flags)")

	ConfigResetCmd.Flags().BoolVar(&configResetForce, "force", false, "Reset even if it would refuse your own requests")

	ConfigCmd.AddCommand(ConfigReadCmd)
	ConfigCmd.AddCommand(ConfigWriteCmd)
	ConfigCmd.AddCommand(ConfigResetCmd)
}

// configKeys are the fields of a config write's -json payload.
var configKeys = []string{"unknown_aliases", "exempt_mounts", "auto_auth_path", "force"}

func runConfigRead(cmd *cobra.Command, args []string) error {
	c, err := helpers.Client()
	if err != nil {
		return err
	}
	cfg, err := c.Sys().ReadIdentityConfig()
	if err != nil {
		return fmt.Errorf("error reading the identity config: %w", err)
	}
	return renderConfig(cfg)
}

func runConfigWrite(cmd *cobra.Command, args []string) error {
	var input api.IdentityConfigInput
	payload, err := helpers.ResolveJSONInput(configJSON)
	if err != nil {
		return err
	}
	if payload != nil {
		changed := map[string]bool{}
		for _, flag := range []string{"unknown-aliases", "exempt-mount", "auto-auth-path", "force"} {
			changed["-"+flag] = cmd.Flags().Changed(flag)
		}
		if err := helpers.RejectFlagsWithJSON(true, changed); err != nil {
			return err
		}
		for k, v := range payload {
			switch k {
			case "unknown_aliases":
				s, ok := v.(string)
				if !ok {
					return fmt.Errorf("%q must be a string: %w", k, helpers.ErrUsage)
				}
				input.UnknownAliases = s
			case "exempt_mounts":
				list, ok := v.([]any)
				if !ok {
					return fmt.Errorf("%q must be a list of mount paths: %w", k, helpers.ErrUsage)
				}
				input.ExemptMounts = []string{}
				for _, item := range list {
					s, ok := item.(string)
					if !ok {
						return fmt.Errorf("%q must be a list of mount paths: %w", k, helpers.ErrUsage)
					}
					input.ExemptMounts = append(input.ExemptMounts, s)
				}
			case "auto_auth_path":
				s, ok := v.(string)
				if !ok {
					return fmt.Errorf("%q must be a mount path, or \"\" to clear it: %w", k, helpers.ErrUsage)
				}
				input.AutoAuthPath = &s
			case "force":
				b, ok := v.(bool)
				if !ok {
					return fmt.Errorf("%q must be a boolean: %w", k, helpers.ErrUsage)
				}
				input.Force = b
			default:
				return fmt.Errorf("unknown field %q: the payload takes %s: %w", k, strings.Join(configKeys, ", "), helpers.ErrUsage)
			}
		}
	} else {
		input.UnknownAliases, input.Force = configUnknownAliases, configForce
		if cmd.Flags().Changed("exempt-mount") {
			input.ExemptMounts = slices.DeleteFunc(slices.Clone(configExemptMounts), func(s string) bool { return s == "" })
		}
		if cmd.Flags().Changed("auto-auth-path") {
			path := configAutoAuthPath
			input.AutoAuthPath = &path
		}
	}
	if input.UnknownAliases == "" && input.ExemptMounts == nil && input.AutoAuthPath == nil {
		return fmt.Errorf("nothing to write: set unknown_aliases, exempt_mounts or auto_auth_path: %w", helpers.ErrUsage)
	}

	c, err := helpers.Client()
	if err != nil {
		return err
	}
	if helpers.ResolveDryRun() {
		payload := map[string]any{}
		if input.UnknownAliases != "" {
			payload["unknown_aliases"] = input.UnknownAliases
		}
		if input.ExemptMounts != nil {
			payload["exempt_mounts"] = stringsToAny(input.ExemptMounts)
		}
		if input.AutoAuthPath != nil {
			payload["auto_auth_path"] = *input.AutoAuthPath
		}
		if input.Force {
			payload["force"] = true
		}
		return helpers.DryRun(c, "POST", "sys/identity/config", payload)
	}
	cfg, err := c.Sys().WriteIdentityConfig(&input)
	if err != nil {
		return fmt.Errorf("error writing the identity config: %w", err)
	}
	return renderConfig(cfg)
}

func runConfigReset(cmd *cobra.Command, args []string) error {
	c, err := helpers.Client()
	if err != nil {
		return err
	}
	if helpers.ResolveDryRun() {
		return helpers.DryRun(c, "DELETE", "sys/identity/config", nil)
	}
	cfg, err := c.Sys().ResetIdentityConfigWithOptions(context.Background(), &api.ResetIdentityConfigOptions{Force: configResetForce})
	if err != nil {
		return fmt.Errorf("error resetting the identity config: %w", err)
	}
	return renderConfig(cfg)
}

// renderConfig prints cfg, its warnings on stderr.
func renderConfig(cfg *api.IdentityConfig) error {
	helpers.PrintWarnings(cfg.Warnings)
	exempt := make([]any, 0, len(cfg.ExemptMounts))
	for _, m := range cfg.ExemptMounts {
		exempt = append(exempt, map[string]any{"mount": m.Mount, "mount_accessor": m.MountAccessor})
	}
	out := map[string]any{"unknown_aliases": cfg.UnknownAliases, "exempt_mounts": exempt,
		"auto_auth_path": cfg.AutoAuthPath, "auto_auth_mount_accessor": cfg.AutoAuthMountAccessor}
	if len(cfg.Warnings) > 0 {
		out["warnings"] = cfg.Warnings
	}
	return helpers.RenderMap(out, func() {
		rows := [][]any{{"Unknown Aliases", cfg.UnknownAliases}}
		if cfg.AutoAuthPath != "" {
			rows = append(rows, []any{"Auto Auth Path", cfg.AutoAuthPath + " (" + cfg.AutoAuthMountAccessor + ")"})
		}
		for i, m := range cfg.ExemptMounts {
			label := ""
			if i == 0 {
				label = "Exempt Mounts"
			}
			mount := m.Mount
			if mount == "" {
				mount = m.MountAccessor + " (mount gone)"
			}
			rows = append(rows, []any{label, mount})
		}
		helpers.PrintTable([]string{"Key", "Value"}, rows)
	})
}
