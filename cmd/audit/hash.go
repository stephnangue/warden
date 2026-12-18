package audit

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
	"github.com/stephnangue/warden/cmd/helpers"
)

// maxHashInput bounds what hash reads from stdin: a value an audit device
// salts, a signed JWT included, is far smaller.
const maxHashInput = 1 << 20

var (
	hashPath string

	HashCmd = &cobra.Command{
		Use:           "hash [PATH]",
		SilenceUsage:  true,
		SilenceErrors: true,
		Short:         "Hash a value as an audit device salts it",
		Long: `
Usage: warden audit hash [PATH] < value

  Hashes the value read from stdin with the key of the audit device enabled
  at PATH, as that device salts the values it records. Search the device's
  log for the result to find the entries that record the value. The PATH may
  be supplied either positionally or via -path (pick one — combining both is
  rejected).

  The value is read from stdin, never from an argument, so that it stays out
  of shell history and process listings. One trailing newline, "\n" or
  "\r\n", is dropped, as echo or a Windows editor adds it; to hash a value
  that ends in a newline, add another.

  Find whether Warden signed a JWT, by the token_hmac of its assertion entry:

      $ printf %s "$JWT" | warden audit hash trail/ -o json

  Find a salted value, a claim of a signed JWT say:

      $ printf %s "engineering" | warden audit hash -path=trail/
`,
		Args: cobra.MaximumNArgs(1),
		RunE: runHash,
	}
)

func init() {
	HashCmd.Flags().StringVar(&hashPath, "path", "", "Mount path (alternative to the positional PATH argument)")
}

func runHash(cmd *cobra.Command, args []string) error {
	path, err := helpers.RequirePath(args, hashPath)
	if err != nil {
		return err
	}
	if err := helpers.ValidatePath(path); err != nil {
		return err
	}

	input, err := readHashInput(cmd.InOrStdin())
	if err != nil {
		return err
	}

	c, err := helpers.Client()
	if err != nil {
		return err
	}

	out, err := c.Sys().AuditHash(path, input)
	if err != nil {
		return fmt.Errorf("error hashing with the audit device at path %s: %w", path, err)
	}

	return helpers.RenderMap(map[string]any{"hash": out.Hash}, func() {
		helpers.PrintTable([]string{"Key", "Value"}, [][]any{{"hash", out.Hash}})
	})
}

// readHashInput reads the value to hash from r, less one trailing newline.
func readHashInput(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxHashInput+1))
	if err != nil {
		return "", fmt.Errorf("failed to read the value from stdin: %w", err)
	}
	if len(b) > maxHashInput {
		return "", fmt.Errorf("the value on stdin is over %d bytes", maxHashInput)
	}
	s := string(b)
	if t, ok := strings.CutSuffix(s, "\n"); ok {
		s, _ = strings.CutSuffix(t, "\r")
	}
	if s == "" {
		return "", fmt.Errorf("no value to hash: pipe it on stdin: %w", helpers.ErrUsage)
	}
	return s, nil
}
