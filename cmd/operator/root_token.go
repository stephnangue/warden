package operator

import (
	"bufio"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
)

var (
	revokeRootTokenForce bool

	rootTokenCmd = &cobra.Command{
		Use:   "root-token",
		Short: "Check or revoke the root token a manual init minted",
		Long: `Check whether a root token exists, or revoke it.

A cluster initialized by hand (warden operator init) holds a root token that
never expires. Once operators sign in through the server's bootstrap block,
revoke it: only someone granted warden-admin or warden-root may, so the root
token can't revoke itself.`,
	}

	rootTokenStatusCmd = &cobra.Command{
		Use:           "status",
		Short:         "Show whether a root token exists",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		Example: `  $ warden -role=warden-viewer operator root-token status
  $ warden -role=warden-viewer operator root-token status -o json`,
		RunE: runRootTokenStatus,
	}

	rootTokenRevokeCmd = &cobra.Command{
		Use:   "revoke",
		Short: "Revoke the root token",
		Long: `Revoke every root token the cluster holds.

Run it signed in with warden-admin or warden-root (warden login, then
-role=warden-admin), not with the root token: the server refuses the root token
and any other role, so the token is only dropped by someone who has shown that
another way in works. It is safe to run twice.

It asks for confirmation; -force skips the question, and is required when the
input is not a terminal.`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		Example: `  $ unset WARDEN_TOKEN
  $ warden login
  $ warden -role=warden-admin operator root-token revoke
  $ warden -role=warden-admin operator root-token revoke -force -o json`,
		RunE: runRootTokenRevoke,
	}
)

func init() {
	rootTokenRevokeCmd.Flags().BoolVarP(&revokeRootTokenForce, "force", "f", false, "Skip the confirmation prompt")
	rootTokenCmd.AddCommand(rootTokenStatusCmd, rootTokenRevokeCmd)
}

func runRootTokenStatus(cmd *cobra.Command, args []string) error {
	c, err := helpers.Client()
	if err != nil {
		return err
	}
	exists, err := c.Sys().RootTokenStatus()
	if err != nil {
		return fmt.Errorf("error reading the root token status: %w", err)
	}
	return helpers.RenderMap(map[string]any{"exists": exists}, nil)
}

func runRootTokenRevoke(cmd *cobra.Command, args []string) error {
	c, err := helpers.Client()
	if err != nil {
		return err
	}
	if helpers.ResolveDryRun() {
		return helpers.DryRun(c, http.MethodPut, "sys/root-token/revoke", nil)
	}

	if !revokeRootTokenForce {
		if !isatty.IsTerminal(os.Stdin.Fd()) && !isatty.IsCygwinTerminal(os.Stdin.Fd()) {
			return fmt.Errorf("the input is not a terminal, so revoking the root token can't be confirmed: pass -force: %w", helpers.ErrUsage)
		}
		fmt.Fprintln(os.Stderr, "WARNING: this revokes the root token. Anyone holding it loses access.")
		fmt.Fprint(os.Stderr, "Are you sure you want to continue? (yes/no): ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil {
			return fmt.Errorf("failed to read confirmation: %w", err)
		}
		if s := strings.ToLower(strings.TrimSpace(line)); s != "y" && s != "yes" {
			fmt.Fprintln(os.Stderr, "Aborted.")
			return nil
		}
	}

	n, err := c.Sys().RevokeRootToken()
	if err != nil {
		var respErr *api.ResponseError
		if errors.As(err, &respErr) && respErr.StatusCode == http.StatusConflict {
			return helpers.WithHint(fmt.Errorf("error revoking the root token: %w", err), revokeRootTokenHint())
		}
		return fmt.Errorf("error revoking the root token: %w", err)
	}
	return helpers.RenderMap(map[string]any{"revoked": n}, func() {
		if n == 0 {
			fmt.Println("No root token exists; nothing was revoked.")
			return
		}
		fmt.Printf("Success! Revoked %d root token(s).\n", n)
	})
}

// revokeRootTokenHint says how to call revoke with a role that may: through
// a saved session, which WARDEN_TOKEN would take the place of.
func revokeRootTokenHint() string {
	hint := "sign in with warden login, then run it again with -role=warden-admin"
	if api.ReadWardenVariable(api.EnvWardenToken) != "" {
		hint = "unset WARDEN_TOKEN, which takes the place of your session; then " + hint
	}
	return hint
}
