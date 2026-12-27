package policies

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
	"github.com/stephnangue/warden/core"
)

var CheckCmd = &cobra.Command{
	Use:           "check [policy_file ...]",
	SilenceUsage:  true,
	SilenceErrors: true,
	Short:         "List the policy paths written in the deprecated role form",
	Long: `
Usage: warden policy check [policy_file ...] [flags]

  Lists the policy paths, and the conditions on request.path, written in the
  deprecated form <mount>/role/<role>/gateway/..., each with what to write
  instead. The form stops working in v0.25.0. Only the policy path is
  deprecated: clients keep calling the URL /v1/<mount>/role/<role>/gateway/...

  It also lists what to read again because of the change: a path that may stand
  for the role form, a wide path beside a narrower gateway path, and a deny
  condition on request.path.

  Rewrite a policy only once every node runs v0.24.0 or later. On an earlier
  version the path <mount>/gateway/... does not cover the URL with a role.

  With no file, it reads every cbp and mcp policy of the namespace, or those of
  the type -type names. A git policy is never stored in that form. It needs read
  and list on sys/policies/. The policies are examined by this command, not by
  the server, so it also works with a server of an earlier version.

  With files, it reads them and calls no server. "-" is stdin. -type says which
  kind of policy they hold: "cbp" (default), "mcp" or "git".

  Nothing is changed. The command exits with status 3 when it finds the role
  form, or a policy that can't be parsed, and 0 otherwise. In JSON, a policy that
  can't be parsed has "found": "not_parsed" and "deprecated": false.

  Examples:

    Check every policy of the root namespace, then of another one:

      $ warden policy check
      $ warden policy check -n team-a

    Check a policy file before writing it:

      $ warden policy check ./github-access.hcl
      $ warden policy check -type mcp ./github-tools.hcl

    List the paths to rewrite, as JSON:

      $ warden policy check -o json | jq '.[] | select(.deprecated)'
`,
	RunE: runCheck,
}

func init() {
	addTypeFlag(CheckCmd)
}

// rewriteWhen says when what the check advises holds. The check reads earlier
// servers too, whose gateway paths don't cover the URL with a role.
const rewriteWhen = "Rewrite only once every node runs v0.24.0 or later: on an earlier version <mount>/gateway/... does not cover the URL with a role"

// policyText is one policy to check.
type policyText struct {
	name, policyType, body string
}

// checkedPolicy is a policy and what was found in it. err is set when it can't
// be parsed.
type checkedPolicy struct {
	policyText
	notes []core.PolicyNote
	err   error
}

func runCheck(cmd *cobra.Command, args []string) error {
	pType, err := resolvePolicyType()
	if err != nil {
		return err
	}

	var texts []policyText
	if len(args) > 0 {
		texts, err = readPolicyFiles(pType, args)
	} else {
		// Not git: a server refuses to store one in the role form, and an
		// earlier one has no such type to list.
		types := []string{api.PolicyTypeCBP, api.PolicyTypeMCP}
		if cmd.Flags().Changed("type") {
			types = []string{pType}
		}
		texts, err = fetchPolicies(types)
	}
	if err != nil {
		return err
	}

	checked := make([]checkedPolicy, len(texts))
	for i, text := range texts {
		checked[i] = checkPolicy(text)
	}
	if err := helpers.RenderList(checkItems(checked), func() { printChecked(os.Stdout, checked) }); err != nil {
		return err
	}
	return checkResult(checked)
}

func readPolicyFiles(pType string, files []string) ([]policyText, error) {
	texts := make([]policyText, 0, len(files))
	for _, file := range files {
		var body []byte
		var err error
		if file == "-" {
			body, err = io.ReadAll(os.Stdin)
		} else {
			body, err = os.ReadFile(file)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to read policy file: %w", err)
		}
		texts = append(texts, policyText{name: file, policyType: pType, body: string(body)})
	}
	return texts, nil
}

func fetchPolicies(types []string) ([]policyText, error) {
	c, err := helpers.Client()
	if err != nil {
		return nil, err
	}
	var texts []policyText
	for _, pType := range types {
		names, err := c.Sys().ListPoliciesOfType(pType)
		if err != nil {
			return nil, fmt.Errorf("error listing %s policies: %w", pType, err)
		}
		for _, name := range names {
			policy, err := c.Sys().GetPolicyOfType(pType, name)
			var re *api.ResponseError
			if errors.As(err, &re) && re.StatusCode == http.StatusNotFound {
				// Deleted since the list.
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("error reading %s policy %q: %w", pType, name, err)
			}
			if policy == nil {
				continue
			}
			texts = append(texts, policyText{name: name, policyType: pType, body: policy.Policy})
		}
	}
	return texts, nil
}

func checkPolicy(text policyText) checkedPolicy {
	coreType := core.PolicyTypeCBP
	switch text.policyType {
	case api.PolicyTypeMCP:
		coreType = core.PolicyTypeMCP
	case api.PolicyTypeGit:
		coreType = core.PolicyTypeGit
	}
	notes, err := core.CheckPolicy(coreType, text.body)
	return checkedPolicy{policyText: text, notes: notes, err: err}
}

// checkItems is what was found, one record per note, for the structured output.
func checkItems(checked []checkedPolicy) []map[string]any {
	var items []map[string]any
	for _, c := range checked {
		if c.err != nil {
			items = append(items, map[string]any{
				"policy": c.name, "type": c.policyType, "found": "not_parsed", "deprecated": false, "message": c.err.Error(),
			})
		}
		for _, n := range c.notes {
			item := map[string]any{
				"policy": c.name, "type": c.policyType, "path": n.Path, "found": string(n.Kind), "deprecated": n.Deprecated(), "message": n.Message,
			}
			if n.Write != "" {
				item["write"] = n.Write
			}
			if n.Role != "" {
				item["role"] = n.Role
			}
			items = append(items, item)
		}
	}
	return items
}

// printChecked writes what was found, one policy after the other.
func printChecked(w io.Writer, checked []checkedPolicy) {
	found := false
	for _, c := range checked {
		if c.err == nil && len(c.notes) == 0 {
			continue
		}
		if found {
			fmt.Fprintln(w)
		}
		found = true
		fmt.Fprintf(w, "%s (%s)\n", c.name, c.policyType)
		if c.err != nil {
			fmt.Fprintf(w, "  can't be parsed: %s\n", strings.ReplaceAll(strings.TrimSpace(c.err.Error()), "\n", "\n  "))
		}
		for _, n := range c.notes {
			fmt.Fprintf(w, "  %s\n", n.Message)
		}
	}
	if !found {
		fmt.Fprintf(w, "Nothing to rewrite in %s\n", count(len(checked), "policy", "policies"))
		return
	}
	if paths, _, _ := tally(checked); paths > 0 {
		fmt.Fprintf(w, "\nNote: %s\n%s\n", core.RoleFormNotice, rewriteWhen)
	}
}

// tally counts the paths and conditions in the role form, the policies holding
// them, and the policies that can't be parsed.
func tally(checked []checkedPolicy) (deprecated, policies, unparsed int) {
	for _, c := range checked {
		if c.err != nil {
			unparsed++
		}
		before := deprecated
		for _, n := range c.notes {
			if n.Deprecated() {
				deprecated++
			}
		}
		if deprecated > before {
			policies++
		}
	}
	return deprecated, policies, unparsed
}

// checkResult is the error the command ends with: nil when no policy has to
// change.
func checkResult(checked []checkedPolicy) error {
	deprecated, policies, unparsed := tally(checked)
	var found []string
	if deprecated > 0 {
		found = append(found, fmt.Sprintf("%s in the role form, in %s",
			count(deprecated, "path or condition", "paths or conditions"), count(policies, "policy", "policies")))
	}
	if unparsed > 0 {
		found = append(found, count(unparsed, "policy", "policies")+" that can't be parsed")
	}
	if len(found) == 0 {
		return nil
	}
	return fmt.Errorf("found %s: %w", strings.Join(found, ", and "), helpers.ErrInvalidInput)
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
