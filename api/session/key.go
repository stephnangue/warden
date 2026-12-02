package session

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/dpop"
)

// Where the proof key of a session bound to a key is kept (Session.KeyStore).
const (
	KeyStoreOS   = "keystore"
	KeyStoreFile = "file"
)

// EnvKeystore set to "file" keeps proof keys in session files rather than the
// OS keystore, as when the keystore cannot be written: for CI and end-to-end
// runs, which must not write to a person's own keychain.
const EnvKeystore = "WARDEN_SESSION_KEYSTORE"

// KeystoreService names Warden's items in the OS keystore.
const KeystoreService = "warden"

// KeyItem names the keystore item holding the proof key of the session for
// addr and ns, both normalized: the session file's own name, so a new login
// replaces it. Part of the format Version covers.
func KeyItem(addr, ns string) string {
	return "session-" + id(addr, ns)
}

// ErrKeyNotFound is a Keystore's answer for an item it doesn't hold.
var ErrKeyNotFound = errors.New("the keystore holds no such item")

// ErrKeyUnavailable refuses a session whose ticket is bound to a key that
// cannot be loaded: a locked keystore, a deleted item, a malformed key. The
// ticket is useless without it.
var ErrKeyUnavailable = errors.New("the session's key cannot be loaded")

// Keystore keeps proof keys outside the session files, by item name.
type Keystore interface {
	Get(item string) (string, error)
	Set(item, value string) error
	Delete(item string) error
}

// OSKeystore is the OS keystore (macOS Keychain, Secret Service, Windows
// Credential Manager), its items under KeystoreService.
type OSKeystore struct{}

// Get returns the item, or ErrKeyNotFound.
func (OSKeystore) Get(item string) (string, error) {
	v, err := keyring.Get(KeystoreService, item)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrKeyNotFound
	}
	return v, err
}

// Set writes the item, replacing one of the same name.
func (OSKeystore) Set(item, value string) error { return keyring.Set(KeystoreService, item, value) }

// Delete removes the item, or returns ErrKeyNotFound.
func (OSKeystore) Delete(item string) error {
	err := keyring.Delete(KeystoreService, item)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrKeyNotFound
	}
	return err
}

// SetKey makes k s's proof key in memory only, so Attach signs with it before
// StoreKey keeps it.
func (s *Session) SetKey(k *dpop.Key) { s.key = k }

// StoreKey records k as s's proof key and keeps it: in the Keystore, or in the
// session file when the store has none, keeps new keys in files, or the
// keystore cannot be written. It then returns the keystore's error, and s is
// as usable. The choice is made here only, at login: a session whose keystore
// item cannot be read later fails, and its key is never moved to the file. s's
// address and namespace must be set. The keystore item replaces the previous
// session's, so a login calls it just before Save: the file and the item
// change together.
func (st *Store) StoreKey(s *Session, k *dpop.Key) (keystoreErr, err error) {
	raw, err := k.Bytes()
	if err != nil {
		return nil, err
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	s.key, s.KeyStore, s.Key = k, KeyStoreFile, enc
	if st.Keystore == nil || st.KeysInFiles {
		return nil, nil
	}
	if err := st.Keystore.Set(KeyItem(s.Addr, s.Namespace), enc); err != nil {
		return err, nil
	}
	s.KeyStore, s.Key = KeyStoreOS, ""
	return nil, nil
}

// DeleteKey removes s's proof key from the Keystore, if it is kept there;
// none is not an error. A store with no Keystore, a shell's, removes nothing:
// the item would be the key of the user's own session.
func (st *Store) DeleteKey(s *Session) error {
	if s == nil || s.KeyStore != KeyStoreOS || st.Keystore == nil {
		return nil
	}
	err := st.Keystore.Delete(KeyItem(s.Addr, s.Namespace))
	if err != nil && !errors.Is(err, ErrKeyNotFound) {
		return fmt.Errorf("removing the session's key from the OS keystore: %w", err)
	}
	return nil
}

// loadKey loads s's proof key, if s is bound to one, from where it is kept.
// Every error is ErrKeyUnavailable.
func (st *Store) loadKey(s *Session) error {
	if s.key != nil {
		return nil
	}
	var enc string
	switch s.KeyStore {
	case "":
		return nil
	case KeyStoreFile:
		enc = s.Key
	case KeyStoreOS:
		if st.Keystore == nil {
			if st.PerShell {
				return keyError(fmt.Errorf("the session keeps its key in the OS keystore, which a session directory of %s never reads; run warden login", EnvDir))
			}
			return keyError(errors.New("the session keeps its key in the OS keystore, which this store doesn't read; run warden login"))
		}
		v, err := st.Keystore.Get(KeyItem(s.Addr, s.Namespace))
		if err != nil {
			return keyError(fmt.Errorf("the session's key could not be read from the OS keystore: %w; run warden login", err))
		}
		enc = v
	default:
		return keyError(fmt.Errorf("the session keeps its key in %q, which this version does not know; run warden login", s.KeyStore))
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return keyError(errors.New("the session's key is malformed; run warden login"))
	}
	k, err := dpop.ParseKey(raw)
	if err != nil {
		return keyError(fmt.Errorf("the session's key is malformed: %w; run warden login", err))
	}
	s.key = k
	return nil
}

// keyError marks err as ErrKeyUnavailable, its message unchanged.
func keyError(err error) error { return &unavailableKey{err} }

type unavailableKey struct{ err error }

func (e *unavailableKey) Error() string        { return e.err.Error() }
func (e *unavailableKey) Unwrap() error        { return e.err }
func (e *unavailableKey) Is(target error) bool { return target == ErrKeyUnavailable }

// Bound reports whether s's ticket is bound to a key, so it is accepted only
// with a proof signed by that key.
func (s *Session) Bound() bool { return s.KeyStore != "" }

// Attach makes client present s: its ticket and, when it is bound to a key, a
// proof of that key on every request carrying it. It sets nothing else: the
// session's role is the caller's to use. It writes nothing, and refuses with:
//
//   - ErrNoSession for a nil session;
//   - ErrInvalid for a session of another address than client's, which would
//     send its ticket to another server, and for a ticket or role that cannot
//     be sent as a header;
//   - ErrExpired for an expired ticket;
//   - ErrKeyUnavailable for a key that cannot be loaded, rather than send a
//     ticket that is useless without it.
//
// It loads the session's key into s, so one Session is attached from one
// goroutine at a time; the client it returns is safe for concurrent use.
func (st *Store) Attach(client *api.Client, s *Session) error {
	if s == nil {
		return ErrNoSession
	}
	addr, err := NormalizeAddr(client.Address())
	if err != nil {
		return err
	}
	if s.Addr != addr {
		return fmt.Errorf("%w: it is for %s, not %s", ErrInvalid, s.Addr, addr)
	}
	if err := s.checkHeaders(); err != nil {
		return err
	}
	if s.Expired(time.Now()) {
		return ErrExpired
	}
	if err := st.loadKey(s); err != nil {
		return err
	}
	var signer api.RequestSigner
	if s.key != nil {
		signer = ProofSigner(client.Address(), s.key, s.Token)
	}
	client.SetSession(s.Token, signer)
	return nil
}

// ProofSigner returns the signer that proves k on every request carrying
// ticket on X-Warden-Token, for a client of the Warden at addr: a fresh proof
// per attempt over the request as it is sent, its method, path, selectors,
// content type, query and body. The path is signed relative to addr's own, as
// the server sees it behind a load balancer that strips that prefix. With no
// ticket it signs the login proof of every request carrying none: method and
// path only, as the login's callback takes it. A request carrying another
// token is left unsigned; one whose body can't be read, or that can't be
// signed, is an error, and the client doesn't send it.
func ProofSigner(addr string, k *dpop.Key, ticket string) api.RequestSigner {
	base := ""
	if u, err := url.Parse(addr); err == nil {
		base = strings.TrimRight((&url.URL{Path: u.Path}).EscapedPath(), "/")
	}
	var ath string
	if ticket != "" {
		ath = dpop.Hash([]byte(ticket))
	}
	return func(req *http.Request) error {
		req.Header.Del(dpop.HeaderName)
		if req.Header.Get(api.TokenHeaderName) != ticket {
			return nil
		}
		path := req.URL.EscapedPath()
		if base != "" && (path == base || strings.HasPrefix(path, base+"/")) {
			path = path[len(base):]
		}
		c := dpop.Claims{
			Method:   req.Method,
			URL:      req.URL.Scheme + "://" + req.URL.Host + path,
			IssuedAt: time.Now(),
			ATH:      ath,
		}
		if ticket != "" {
			body, err := requestBody(req)
			if err != nil {
				return err
			}
			h := req.Header
			c.Context = &dpop.Context{
				Role:        h.Get(api.RoleHeaderName),
				Namespace:   h.Get(api.NamespaceHeaderName),
				Provider:    h.Get(api.ProviderHeaderName),
				Request:     h.Get(api.RequestHeaderName),
				ContentType: h.Get("Content-Type"),
				Query:       dpop.Hash([]byte(req.URL.RawQuery)),
				Body:        dpop.Hash(body),
			}
		}
		proof, err := k.Sign(c)
		if err != nil {
			return err
		}
		req.Header.Set(dpop.HeaderName, proof)
		return nil
	}
}

// maxClockSkew is how far the local clock may be from the server's before a
// refused proof is put down to it: within the proof window, with a margin.
const maxClockSkew = dpop.Window - 5*time.Second

// TicketRefused reports whether err is the server refusing the session ticket
// a request presented. The server does not say why: the session's sign-in no
// longer meets what its mount requires (mfa_options were turned on or
// tightened), or the mount or its namespace is gone. Signing in again settles
// every case the session's holder can settle.
func TicketRefused(err error) bool {
	var re *api.ResponseError
	if !errors.As(err, &re) {
		return false
	}
	for _, e := range re.Errors {
		if strings.Contains(e, api.TicketRefusedMessage) {
			return true
		}
	}
	return false
}

// ProofClockSkew returns how far this machine's clock is ahead of the server's
// when err refuses a proof and the server's Date puts the two further apart
// than a proof's window allows.
func ProofClockSkew(err error) (time.Duration, bool) {
	var re *api.ResponseError
	if ProofChallenge(err) != "invalid_dpop_proof" || !errors.As(err, &re) {
		return 0, false
	}
	d, perr := http.ParseTime(re.Header.Get("Date"))
	if perr != nil {
		return 0, false
	}
	skew := time.Since(d)
	return skew, skew > maxClockSkew || skew < -maxClockSkew
}

// ProofChallenge returns the error a 401's DPoP challenge names,
// "invalid_token" or "invalid_dpop_proof", or "".
func ProofChallenge(err error) string {
	var re *api.ResponseError
	if !errors.As(err, &re) || re.StatusCode != http.StatusUnauthorized || re.Header == nil {
		return ""
	}
	challenge := re.Header.Get("WWW-Authenticate")
	if !strings.HasPrefix(challenge, "DPoP ") {
		return ""
	}
	for _, code := range []string{"invalid_token", "invalid_dpop_proof"} {
		if strings.Contains(challenge, `error="`+code+`"`) {
			return code
		}
	}
	return ""
}

// requestBody returns req's body without consuming it, through GetBody.
func requestBody(req *http.Request) ([]byte, error) {
	if req.GetBody == nil {
		if req.Body == nil || req.Body == http.NoBody {
			return nil, nil
		}
		return nil, errors.New("the request body cannot be read twice")
	}
	rc, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}
