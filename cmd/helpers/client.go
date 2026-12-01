package helpers

import (
	"errors"
	"fmt"
	"strings"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/session"
)

var (
	c *api.Client

	// attached is the session Client attached, if any.
	attached *session.Session
)

// SetTestClient installs an api.Client that Client() returns instead of
// constructing one from the environment. Pass nil to clear. Intended for tests.
func SetTestClient(client *api.Client) { c = client; attached = nil }

// Client returns the HTTP API client of this command: built from the
// environment (the global -namespace and -role flags set it) and, when
// WARDEN_TOKEN is unset, carrying the session warden login saved for the
// Warden address and namespace (session.Store.Find). Precedence, for the
// credential, the role and the namespace, is flag > environment > session: the
// session's role is sent only with the session's ticket, never with a
// WARDEN_TOKEN.
func Client() (*api.Client, error) {
	// Read the test client if present
	if c != nil {
		return c, nil
	}

	client, err := NewClientWithoutSession()
	if err != nil {
		return nil, err
	}
	if err := attachSession(client); err != nil {
		return nil, err
	}

	c = client

	return client, nil
}

// NewClientWithoutSession builds a client from the environment alone, as
// warden login does before it has a session.
func NewClientWithoutSession() (*api.Client, error) {
	config := api.DefaultConfig()

	if err := config.ReadEnvironment(); err != nil {
		return nil, fmt.Errorf("failed to read environment: %w", err)
	}

	// Build the client
	client, err := api.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create client: %w", err)
	}

	// Turn off retries on the CLI
	if api.ReadWardenVariable(api.EnvWardenMaxRetries) == "" {
		client.SetMaxRetries(0)
	}

	// If WARDEN_TOKEN is a JWT, send it as `Authorization: Bearer` and
	// strip X-Warden-Token. The server's transparent-auth gate fires only
	// when X-Warden-Token is empty (a JWT is not a Warden session token
	// and would fail token-store lookup); routing the credential through
	// the Authorization header lets implicit auth resolve it against the
	// namespace's auto_auth_path. The "eyJ" prefix is the base64 of `{"`,
	// the start of every JWT header — the same heuristic used server-side
	// by provider/aws to detect JWT-shaped tokens.
	if token := client.Token(); strings.HasPrefix(token, "eyJ") {
		h := client.Headers()
		h.Set("Authorization", "Bearer "+token)
		client.SetHeaders(h)
		client.ClearToken()
	}

	return client, nil
}

// attachSession sets client's credential and role from the session for its
// address and namespace, unless a credential is configured explicitly
// (WARDEN_TOKEN, or a client certificate in WARDEN_CLIENT_CERT). A session of
// an ancestor namespace is used when the namespace has none, and said so on
// stderr. An expired session is not sent: the command runs without it, after
// a notice, so commands that need no credential still work. A session store
// that cannot be used (no home directory, an unreadable or tampered file) is
// warned about and skipped, never a reason to fail a command that does not
// need it. A session whose ticket is bound to a key that cannot be loaded (a
// locked keystore, a deleted item) fails the command instead, naming why: its
// ticket is useless without the key.
func attachSession(client *api.Client) error {
	if api.ReadWardenVariable(api.EnvWardenToken) != "" || api.ReadWardenVariable(api.EnvWardenClientCert) != "" {
		return nil
	}
	st, err := session.DefaultStore()
	if err != nil {
		// No home directory, as in many containers, is no session store and
		// no warning; a session directory named wrongly is warned about.
		if api.ReadWardenVariable(session.EnvDir) != "" {
			fmt.Fprintf(errWriter, "Warning: session not used: %v\n", err)
		}
		return nil
	}
	addr, err := session.NormalizeAddr(client.Address())
	if err != nil {
		return nil
	}
	ns := session.NormalizeNamespace(client.Namespace())
	s, err := st.Find(addr, ns)
	if err != nil {
		fmt.Fprintf(errWriter, "Warning: session not used: %v\n", err)
		return nil
	}
	if s == nil {
		return nil
	}
	switch err := st.Attach(client, s); {
	case errors.Is(err, session.ErrInvalid):
		fmt.Fprintf(errWriter, "Warning: session not used: %v\n", err)
		return nil
	case errors.Is(err, session.ErrExpired):
		fmt.Fprintf(errWriter, "Warning: %v\n", err)
		return nil
	case err != nil:
		return err
	}
	noteFallback(s, ns)
	if api.ReadWardenVariable(api.EnvWardenRole) == "" && s.Role != "" {
		client.SetRole(s.Role)
	}
	attached = s
	return nil
}

// RequireSession returns a client carrying the session of its address and
// namespace (or the nearest ancestor's), the store it was found in, and the
// session, for the commands that act on the session itself (warden role use,
// warden print token). It fails when there is none (session.ErrNoSession), it
// has expired (session.ErrExpired), or the store cannot be read. The client
// sends no role and no other credential.
func RequireSession() (*api.Client, *session.Store, *session.Session, error) {
	client, err := NewClientWithoutSession()
	if err != nil {
		return nil, nil, nil, err
	}
	ClearCredentials(client)
	st, err := session.DefaultStore()
	if err != nil {
		return nil, nil, nil, err
	}
	ns := session.NormalizeNamespace(client.Namespace())
	s, err := st.Find(client.Address(), ns)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := st.Attach(client, s); err != nil {
		return nil, nil, nil, err
	}
	noteFallback(s, ns)
	return client, st, s, nil
}

// ClearCredentials removes every credential and the role from client: the
// token, its proof signer, and the Authorization header a JWT in WARDEN_TOKEN
// is moved to.
func ClearCredentials(client *api.Client) {
	client.SetSession("", nil)
	client.ClearRole()
	h := client.Headers()
	h.Del("Authorization")
	client.SetHeaders(h)
}

// noteFallback says on stderr when the session in use is an ancestor
// namespace's.
func noteFallback(s *session.Session, ns string) {
	if s.Namespace != ns {
		fmt.Fprintf(errWriter, "using session from namespace %s\n", DisplayNamespace(s.Namespace))
	}
}

// DisplayNamespace renders a normalized namespace for messages.
func DisplayNamespace(ns string) string {
	if ns == "" {
		return "root"
	}
	return ns
}

// CurrentSession returns the session Client attached, or nil when the
// command's credential is not a session (WARDEN_TOKEN, a client certificate,
// none). Call Client first.
func CurrentSession() *session.Session { return attached }
