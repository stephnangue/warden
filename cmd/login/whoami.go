package login

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/session"
	"github.com/stephnangue/warden/cmd/helpers"
)

// whoamiGrantHint answers a 403: a namespace whose built-in policy predates
// sys/introspect/self lacks its grant, since a built-in is never rewritten.
const whoamiGrantHint = "a namespace from before this version lacks the grant in its default-cbp policy: " +
	`an operator adds path "sys/introspect/self" { capabilities = ["read"] } to it`

var WhoamiCmd = &cobra.Command{
	Use:           "whoami",
	SilenceUsage:  true,
	SilenceErrors: true,
	Short:         "Show who the current credential is, as Warden sees it",
	Long: `
Usage: warden whoami [options]

  Shows who the credential warden commands present is, as Warden admits it: a
  warden login session, a JWT in WARDEN_TOKEN, or a client certificate. It
  answers no other token. It prints the
  credential's type, the namespace it belongs to (where its roles are
  granted), its principal, whether it is a human or an agent, and the entity
  that claims it. With a role (-role, WARDEN_ROLE, or the session's), it says
  whether that role is granted. For a session, it prints when the session
  expires and whether its token is bound to a key.

  It names no group, fact or auth mount.

  Examples:

      $ warden whoami
      $ warden whoami -role=warden-admin
      $ warden whoami -o json
`,
	Args: cobra.NoArgs,
	RunE: runWhoami,
}

func runWhoami(_ *cobra.Command, _ []string) error {
	c, err := helpers.Client()
	if err != nil {
		return err
	}
	s, err := c.Sys().IntrospectSelf()
	if err != nil {
		err = fmt.Errorf("error reading who you are: %w", err)
		var re *api.ResponseError
		if errors.As(err, &re) && re.StatusCode == http.StatusForbidden && !session.TicketRefused(err) {
			return helpers.WithHint(err, whoamiGrantHint)
		}
		return err
	}

	out := map[string]any{
		"credential": s.Credential,
		"namespace":  s.Namespace,
		"principal":  s.Principal,
		"kind":       s.Kind,
		"entity":     nil,
	}
	if s.NativeIdentity != "" {
		out["native_identity"] = s.NativeIdentity
	}
	if s.Entity != nil {
		out["entity"] = map[string]any{"name": s.Entity.Name, "id": s.Entity.ID, "state": s.Entity.State, "governed": s.Entity.Governed}
	}
	if s.Role != nil {
		role := map[string]any{"name": s.Role.Name, "granted": s.Role.Granted}
		if s.Role.Undecided {
			role["undecided"] = true
		}
		out["role"] = role
	}
	if s.Credential == "ticket" {
		out["expires_at"] = s.ExpiresAt
		out["key_bound"] = s.KeyBound
	}

	return helpers.RenderMap(out, func() {
		credential := s.Credential
		if s.Credential == "ticket" {
			binding := "bearer"
			if s.KeyBound {
				binding = "bound to a key"
			}
			credential = fmt.Sprintf("ticket (%s), expires %s", binding, s.ExpiresAt.Local().Format("2006-01-02 15:04"))
		}
		rows := [][]any{
			{"Credential", credential},
			{"Namespace", helpers.DisplayNamespace(strings.Trim(s.Namespace, "/"))},
			{"Principal", s.Principal},
		}
		if s.NativeIdentity != "" && s.NativeIdentity != s.Principal {
			rows = append(rows, []any{"Native Identity", s.NativeIdentity})
		}
		rows = append(rows, []any{"Kind", s.Kind})
		// A human is never claimed by an entity: the row would say nothing.
		if s.Kind != "human" {
			entity := "(none claims this identity)"
			if e := s.Entity; e != nil {
				governed := "not governed"
				if e.Governed {
					governed = "governed"
				}
				entity = fmt.Sprintf("%s (%s, %s)", e.Name, e.State, governed)
			}
			rows = append(rows, []any{"Entity", entity})
		}
		if r := s.Role; r != nil {
			granted := "not granted"
			switch {
			case r.Granted:
				granted = "granted"
			case r.Undecided:
				granted = "undecided: an auth mount could not decide"
			}
			rows = append(rows, []any{"Role", fmt.Sprintf("%s (%s)", r.Name, granted)})
		}
		helpers.PrintTable([]string{"Key", "Value"}, rows)
	})
}
