package source

import (
	"github.com/spf13/cobra"
	"github.com/stephnangue/warden/cmd/helpers"
)

var TypesCmd = &cobra.Command{
	Use:   "types [<type>]",
	Short: "List the credential source types, or name the config keys one masks",
	Long: `
Usage: warden cred source types [<type>]

  With no type, list the credential source types this server supports. With
  one, name the config keys a read of a source of that type masks: a value
  under one of them reads back as a mask, every other value as written.

      $ warden cred source types
      $ warden cred source types hvault

  A read masks a non-empty value under a key in sensitive_fields. An empty
  value is never masked.
`,
	SilenceUsage:  true,
	SilenceErrors: true,
	Args:          cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return helpers.RunCredentialTypes("source", args)
	},
}
