// Package login implements warden login, warden logout and warden print: a
// person signs in through an oidc auth mount in the browser, and the session
// it issues is kept for the commands that follow.
package login

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/dpop"
	"github.com/stephnangue/warden/api/session"
	"github.com/stephnangue/warden/cmd/helpers"
	"github.com/stephnangue/warden/cmd/roles"
)

var (
	flagMethod    string
	flagPath      string
	flagNoBrowser bool
	flagNoStore   bool
	flagTimeout   time.Duration
	flagPort      int
	flagForce     bool

	LoginCmd = &cobra.Command{
		Use:           "login",
		SilenceUsage:  true,
		SilenceErrors: true,
		Short:         "Sign in with your identity provider and choose a role",
		Long: `
Usage: warden login [options]

  Signs you in through the oidc auth mount of the current namespace: the
  browser opens at your identity provider, and once you have signed in Warden
  issues a session (valid for the mount's session_ttl). The session is kept in
  ~/.warden/sessions, one per Warden address and namespace, and used by the
  warden commands that follow.

  WARDEN_SESSION_DIR, an absolute path, keeps sessions in that directory
  instead, and reads them only there: export it in a shell to give that shell,
  and what it starts, sessions of its own. Their keys are kept in the session
  files, never in the OS keystore.

  Then warden login lists the roles your groups grant you and lets you choose
  the one commands run under (arrows to move, type to filter, Enter to
  select). With one role it is chosen for you; with -role (or WARDEN_ROLE) it
  is checked and chosen without asking. Switch later with warden role use.

  A session of the same namespace and mount with more than 5 minutes left is
  kept: no new sign-in, only the role -role names, if any, is applied. -force
  signs in again, which is how a change to your groups at the identity provider
  reaches the session: its claims are fixed when it is issued.

  The mount defaults to auth/oidc/; name another with -path. -namespace signs
  you in to that namespace's mount; a session of a parent namespace also
  serves its children.

  Before opening a browser, warden login asks the identity provider to sign
  you in with no page (prompt=none). One that needs no page, such as dev
  mode's, does, and no browser opens: in a script or a container too. Any
  other answers that it can't, and the browser opens as usual.

  The identity provider sends the browser back to
  http://localhost:8251/oidc/callback: register that redirect URI at the
  provider. -callback-port changes the port; -callback-port=0 picks a free one,
  for a provider that accepts any loopback port.

  Examples:

      $ warden login
      $ warden login -path=oidc-prod
      $ warden login -role=operator
      $ warden login -n team-a
      $ warden login -no-browser
      $ warden login -callback-port=9000
      $ warden login -force
`,
		Args: cobra.NoArgs,
		RunE: runLogin,
	}
)

func init() {
	LoginCmd.Flags().StringVar(&flagMethod, "method", "oidc", "Auth method to sign in with; oidc is the one interactive method")
	LoginCmd.Flags().StringVar(&flagPath, "path", "", "Path of the auth mount, under auth/ (default: the method's name)")
	LoginCmd.Flags().BoolVar(&flagNoBrowser, "no-browser", false, "Print the sign-in URL instead of opening a browser")
	LoginCmd.Flags().BoolVar(&flagNoStore, "no-store", false, "Print the session token on stdout instead of saving the session")
	LoginCmd.Flags().DurationVar(&flagTimeout, "timeout", 5*time.Minute, "How long to wait for the sign-in to finish in the browser")
	LoginCmd.Flags().IntVar(&flagPort, "callback-port", defaultCallbackPort,
		"Port of the sign-in redirect, http://localhost:<port>/oidc/callback; 0 picks a free one")
	LoginCmd.Flags().BoolVar(&flagForce, "force", false, "Sign in again even when a session of this namespace and mount is still valid")
}

// reuseMargin is how much life a session needs left for warden login to keep
// it rather than sign in again.
const reuseMargin = 5 * time.Minute

func runLogin(cmd *cobra.Command, _ []string) error {
	if flagMethod != "oidc" {
		return fmt.Errorf("-method %q: oidc is the one method warden login signs in with: %w", flagMethod, helpers.ErrUsage)
	}
	if flagPort < 0 || flagPort > 65535 {
		return fmt.Errorf("-callback-port %d is not a port: %w", flagPort, helpers.ErrUsage)
	}
	mount := strings.Trim(flagPath, "/")
	if mount == "" {
		mount = flagMethod
	}
	stderr := cmd.ErrOrStderr()

	client, err := helpers.NewClientWithoutSession()
	if err != nil {
		return err
	}
	// The login itself runs with no credential (not even a JWT that
	// WARDEN_TOKEN moved to Authorization) and no role; the role asked for
	// (-role, WARDEN_ROLE) is the one to choose afterwards.
	requested := api.ReadWardenVariable(api.EnvWardenRole)
	helpers.ClearCredentials(client)
	addr, err := session.NormalizeAddr(client.Address())
	if err != nil {
		return err
	}
	ns := session.NormalizeNamespace(client.Namespace())

	// A session that couldn't be saved fails the login before it starts, not
	// once the identity provider has signed the person in and a ticket is
	// issued. -no-store keeps nothing, so it needs no store.
	st := &session.Store{}
	if !flagNoStore {
		if st, err = session.DefaultStore(); err != nil {
			return err
		}
		if err := st.CheckDir(); err != nil {
			return err
		}
	}

	// A valid session of this very namespace and mount is kept: signing in
	// again would only issue another ticket, and the one replaced stays
	// valid until it expires. An ancestor's session does not count (this
	// namespace's mount was asked for), nor does -no-store, which is for a
	// fresh token.
	if !flagForce && !flagNoStore {
		cur, err := st.Load(addr, ns)
		if errors.Is(err, session.ErrNewer) {
			fmt.Fprintf(stderr, "Warning: %v; signing in replaces it with a session this warden reads.\n", err)
		}
		if err == nil && cur != nil && cur.Mount == "auth/"+mount+"/" && time.Until(cur.ExpiresAt) > reuseMargin {
			if err := st.Attach(client, cur); err != nil {
				fmt.Fprintf(stderr, "The saved session cannot be used (%v); signing in again.\n", err)
			} else {
				accepted, err := sessionAccepted(client)
				if err != nil {
					return err
				}
				if accepted {
					return keepSession(cmd, client, st, cur, requested)
				}
				fmt.Fprintln(stderr, "The saved session is no longer accepted; signing in again.")
			}
			helpers.ClearCredentials(client)
		}
	}

	s, key, err := signIn(cmd.Context(), client, mount, stderr)
	if err != nil {
		return err
	}
	s.Addr, s.Namespace = addr, ns
	if key != nil {
		s.SetKey(key)
	}

	// A session the server just issued is expired only on a clock that is
	// wrong: say so, not "run warden login".
	if s.Expired(time.Now()) {
		return fmt.Errorf("the server issued a session that expires at %s, which this machine's clock has already passed: correct the clock",
			s.ExpiresAt.Format(time.RFC3339))
	}
	if err := st.Attach(client, s); err != nil {
		return err
	}
	role, roleErr := roles.ChooseRole(client, requested)
	s.Role = role

	if flagNoStore {
		fmt.Fprintln(cmd.OutOrStdout(), s.Token)
	} else if err := keepNewSession(st, s, key, stderr); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Signed in to namespace %s; session valid until %s (%s).\n",
		helpers.DisplayNamespace(ns), s.ExpiresAt.Local().Format("15:04"), time.Until(s.ExpiresAt).Round(time.Minute))
	if role != "" {
		fmt.Fprintf(stderr, "Using role %q for warden commands. Switch with: warden role use\n", role)
	}
	return roleErr
}

// keepNewSession keeps a new login's session: its key, when its ticket is
// bound to one, then the file. The keystore item replaces the previous
// session's, so it is written only now, when nothing else can stop the file
// from following; it is removed again if the file cannot be written. A session
// that keeps no key in the keystore removes the item a previous session left
// there.
func keepNewSession(st *session.Store, s *session.Session, key *dpop.Key, stderr io.Writer) error {
	if key != nil {
		kerr, err := st.StoreKey(s, key)
		if err != nil {
			return err
		}
		if kerr != nil {
			fmt.Fprintf(stderr, "Warning: the OS keystore could not be written (%v); the session's key is kept in the session file instead.\n", kerr)
		}
	}
	if err := st.Save(s); err != nil {
		if derr := st.DeleteKey(s); derr != nil {
			return fmt.Errorf("%w (and %v)", err, derr)
		}
		return err
	}
	if s.KeyStore != session.KeyStoreOS {
		_ = st.DeleteKey(&session.Session{Addr: s.Addr, Namespace: s.Namespace, KeyStore: session.KeyStoreOS})
	}
	return nil
}

// sessionAccepted asks the server whether the session client presents is still
// accepted: the file says nothing of a mount disabled since (which ends every
// session it issued), a deleted namespace, or a keyring restored without the
// ticket's key. One read of sys/introspect/roles, which takes no role, answers
// it: a refusal (401, 403) means it is not, any other failure is returned. So
// is a proof refused for a clock off the server's, which a new session would
// not cure.
func sessionAccepted(client *api.Client) (bool, error) {
	_, err := client.Operator().ReadWithData("sys/introspect/roles", nil)
	if err == nil {
		return true, nil
	}
	if _, skewed := session.ProofClockSkew(err); skewed {
		return false, helpers.WithHint(fmt.Errorf("checking the saved session: %w", err), helpers.ProofRefusal(err))
	}
	var re *api.ResponseError
	if errors.As(err, &re) && (re.StatusCode == http.StatusUnauthorized || re.StatusCode == http.StatusForbidden) {
		return false, nil
	}
	return false, fmt.Errorf("checking the saved session: %w", err)
}

// keepSession answers warden login when s is still valid: it says so, and
// applies the role requested (-role, WARDEN_ROLE), checked against the roles
// the session can assume, as warden role use <name> would.
func keepSession(cmd *cobra.Command, client *api.Client, st *session.Store, s *session.Session, requested string) error {
	stderr := cmd.ErrOrStderr()
	fmt.Fprintf(stderr, "Already signed in to namespace %s through %s; session valid until %s.\n",
		helpers.DisplayNamespace(s.Namespace), s.Mount, s.ExpiresAt.Local().Format("15:04"))
	fmt.Fprintln(stderr, "Use -force to sign in again (for example after your groups changed).")
	if requested == "" || requested == s.Role {
		return nil
	}
	role, err := roles.ChooseRole(client, requested)
	if err != nil {
		return err
	}
	s.Role = role
	if err := st.Save(s); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Using role %q for warden commands.\n", role)
	return nil
}

// signIn runs the login against the oidc mount at auth/<mount>/: auth_url,
// a silent sign-in or else the browser and the loopback redirect, then
// callback. It returns the session with its token, mount and expiry, and the
// key its ticket is bound to, or nil for a bearer ticket.
//
// It offers a new key (its thumbprint, dpop_jkt) unless -no-store asks for a
// token to hand to another tool, which could not use a bound one, and proves
// it at callback. A server that binds tickets says so (dpop_bound); one that
// does not ignores the offer, and the key is dropped.
func signIn(ctx context.Context, client *api.Client, mount string, stderr io.Writer) (*session.Session, *dpop.Key, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// The redirect URI goes in auth_url. With a fixed port it is known before
	// anything listens, so the port is bound only when the browser is needed:
	// a silent sign-in needs no listener, and parallel ones don't collide.
	// Port 0 binds first, to learn which port it got.
	var l *callbackListener
	redirectURI := callbackRedirectURI(flagPort)
	if flagPort == 0 {
		var err error
		if l, err = newCallbackListener(flagPort); err != nil {
			return nil, nil, err
		}
		defer l.Close()
		redirectURI = l.RedirectURI()
	}

	binding, proof, err := newBinding()
	if err != nil {
		return nil, nil, err
	}
	base := "auth/" + mount + "/"
	start := map[string]any{
		"redirect_uri":  redirectURI,
		"login_binding": binding,
	}
	var key *dpop.Key
	if !flagNoStore {
		if key, err = dpop.GenerateKey(); err != nil {
			return nil, nil, err
		}
		start["dpop_jkt"] = key.Thumbprint()
	}
	res, err := client.Operator().Write(base+"auth_url", start)
	if err != nil {
		var re *api.ResponseError
		if errors.As(err, &re) && re.StatusCode == http.StatusNotFound {
			return nil, nil, fmt.Errorf("no oidc auth mount at %s in this namespace; name it with -path: %w", base, err)
		}
		return nil, nil, fmt.Errorf("starting the sign-in: %w", err)
	}
	authURL, _ := dataString(res, "auth_url")
	state, _ := dataString(res, "state")
	if authURL == "" || state == "" {
		return nil, nil, errors.New("starting the sign-in: the server returned no authorization URL")
	}
	if err := checkAuthURL(authURL); err != nil {
		return nil, nil, err
	}

	r, silent := silentSignIn(ctx, client, authURL, redirectURI, state)
	if !silent {
		if l == nil {
			if l, err = newCallbackListener(flagPort); err != nil {
				return nil, nil, err
			}
			defer l.Close()
		}
		l.Serve(state)

		if flagNoBrowser {
			fmt.Fprintf(stderr, "Open this URL in a browser to sign in through %s:\n\n  %s\n\n", base, authURL)
		} else {
			fmt.Fprintf(stderr, "Opening the browser to sign in through %s…\n", base)
			if err := openBrowser(authURL); err != nil {
				fmt.Fprintf(stderr, "Could not open a browser; open this URL to sign in:\n\n  %s\n\n", authURL)
			}
		}

		waitCtx, cancel := context.WithTimeout(ctx, flagTimeout)
		defer cancel()
		if r, err = l.Wait(waitCtx); err != nil {
			return nil, nil, err
		}
	}

	data := map[string]any{"state": state, "code": r.Code, "login_proof": proof}
	if r.Error != "" {
		data["error"], data["error_description"] = r.Error, r.ErrorDescription
	}
	if key != nil {
		client.SetRequestSigner(session.ProofSigner(client.Address(), key, ""))
	}
	res, err = client.Operator().Write(base+"callback", data)
	client.SetRequestSigner(nil)
	if err != nil {
		err = fmt.Errorf("finishing the sign-in: %w", err)
		// The callback answers 403 only to a sign-in that does not meet the
		// mount's mfa_options: a role or policy has nothing to do with it.
		var re *api.ResponseError
		if errors.As(err, &re) && re.StatusCode == http.StatusForbidden {
			return nil, nil, helpers.WithHint(err, "Sign in again the way the message requires; if your identity "+
				"provider does not offer it, ask an operator what this mount's mfa_options require")
		}
		return nil, nil, err
	}
	inner, _ := res.Data["data"].(map[string]any)
	token, _ := inner["token"].(string)
	if token == "" {
		return nil, nil, errors.New("finishing the sign-in: the server returned no session token")
	}
	expires, _ := dataString(res, "expire_at")
	exp, err := time.Parse(time.RFC3339Nano, expires)
	if err != nil {
		return nil, nil, fmt.Errorf("finishing the sign-in: the session's expiry %q: %w", expires, err)
	}
	if bound, _ := dataString(res, "dpop_bound"); bound != "true" {
		key = nil
	}
	if silent {
		fmt.Fprintf(stderr, "Signed in through %s with no browser: the identity provider needed no page.\n", base)
	}
	if l != nil {
		// Warden issued the session: the browser's page can say so. Every
		// other return leaves it to Close, which says the sign-in failed.
		l.Finish(nil)
	}
	return &session.Session{Mount: base, Token: token, ExpiresAt: exp}, key, nil
}

// newBinding draws the login's secret and returns its binding (base64url of
// its SHA-256, sent to auth_url) and its proof (the secret, sent to callback).
// The secret never leaves this process before callback, so whoever captures
// the redirect cannot finish the login.
func newBinding() (binding, proof string, err error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(secret)
	return base64.RawURLEncoding.EncodeToString(sum[:]), base64.RawURLEncoding.EncodeToString(secret), nil
}

func dataString(res *api.Resource, key string) (string, bool) {
	if res == nil || res.Data == nil {
		return "", false
	}
	s, ok := res.Data[key].(string)
	return s, ok
}
