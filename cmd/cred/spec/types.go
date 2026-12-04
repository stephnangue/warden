package spec

import (
	"github.com/spf13/cobra"
	"github.com/stephnangue/warden/cmd/helpers"
)

var TypesCmd = &cobra.Command{
	Use:   "types [<type>]",
	Short: "List the credential spec types, or name the config keys one masks",
	Long: `
Usage: warden cred spec types [<type>]

  With no type, list the credential spec types this server supports. With
  one, name the config keys a read of a spec of that type masks: a value
  under one of them reads back as a mask, every other value as written.

      $ warden cred spec types
      $ warden cred spec types api_key

  A read masks a non-empty value under a key in sensitive_fields. When
  undeclared_fields_sensitive is true, as for api_key, it also masks every key
  not in declared_fields: a field you add to such a spec reads back masked
  unless the type declares it. An empty value is never masked.
`,
	SilenceUsage:  true,
	SilenceErrors: true,
	Args:          cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return helpers.RunCredentialTypes("spec", args)
	},
}
