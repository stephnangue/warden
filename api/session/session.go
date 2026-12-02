// Package session reads and keeps the sessions warden login saves: one file
// per Warden address and namespace, holding a session ticket and, for a ticket
// bound to a key, the key or the name of the OS keystore item it is kept in.
// A Store finds a session, and Attach makes an api.Client present it, signing
// every request with a proof of its key.
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/stephnangue/warden/api/dpop"
)

// Version is the format of the session files this package writes, and the
// newest it reads. The format covers the file and the OS keystore item a
// session's key is kept in (KeystoreService, KeyItem). A field added to Session
// doesn't change it, since an older reader ignores the field; a change an
// older reader would misread does. A file without a version is format 1,
// written before files carried one.
const Version = 1

// ErrNewer refuses a session file in a format newer than this package reads:
// a newer warden wrote it.
var ErrNewer = errors.New("the session was written by a newer warden; upgrade this one")

// ErrExpired refuses a session whose ticket has expired.
var ErrExpired = errors.New("session expired; run warden login")

// ErrNoSession: no session for the address and namespace, nor an ancestor.
var ErrNoSession = errors.New("no session for this Warden address and namespace; run warden login")

// ErrInvalid refuses a session whose token or role cannot be sent as a header
// (a hand-edited file).
var ErrInvalid = errors.New("the session cannot be sent")

// Session is what warden login keeps between commands: one Warden address and
// namespace's session ticket, the auth mount that issued it, and the role
// commands run under. One file per address and namespace, so several clusters
// and namespaces coexist.
type Session struct {
	// Version is the file's format (the package's Version); Save sets it.
	Version int `json:"version"`

	Addr      string    `json:"addr"`
	Namespace string    `json:"namespace"`
	Mount     string    `json:"mount"`
	Token     string    `json:"token"`
	Role      string    `json:"role,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`

	// KeyStore is where the proof key of a ticket bound to a key is kept
	// (KeyStoreOS, KeyStoreFile); empty for a bearer ticket. Key is the key
	// itself, its private scalar in base64url, when kept in this file.
	KeyStore string `json:"key_store,omitempty"`
	Key      string `json:"key,omitempty"`

	// key is the proof key, once loaded (loadKey).
	key *dpop.Key
}

// Expired reports whether the session's ticket has expired at now.
func (s *Session) Expired(now time.Time) bool {
	return !now.Before(s.ExpiresAt)
}

// EnvDir names the directory sessions are kept and read in, in place of
// ~/.warden/sessions, and the only one: a session per shell rather than per
// user, so a command run from another shell, an agent's, doesn't use this
// one's session. Proof keys are then kept in the session files: the OS
// keystore, whose items are the user's, is never read, written or cleared.
const EnvDir = "WARDEN_SESSION_DIR"

// Store is where sessions are kept. DefaultStore returns the one warden login
// writes; a Store holds no state of its own, so any number can be used at once.
type Store struct {
	// Dir is the directory session files are kept in.
	Dir string

	// PerShell marks Dir as one EnvDir names, a shell's own. Its directory and
	// files must be the user's alone, and are never loosened or tightened.
	PerShell bool

	// Keystore keeps proof keys outside the session files. Nil keeps every new
	// key in its file and reads none from a keystore.
	Keystore Keystore

	// KeysInFiles keeps new keys in their session files, as EnvKeystore set to
	// "file" asks. Keys already in the Keystore are still read.
	KeysInFiles bool
}

// DefaultStore returns the store warden login keeps sessions in, from the
// environment: EnvDir, which must be an absolute path, gives a shell its own
// store and leaves the OS keystore alone; else ~/.warden/sessions, with keys
// in the OS keystore unless EnvKeystore says "file".
func DefaultStore() (*Store, error) {
	st := &Store{
		Keystore:    OSKeystore{},
		KeysInFiles: strings.EqualFold(os.Getenv(EnvKeystore), KeyStoreFile),
	}
	if dir := os.Getenv(EnvDir); dir != "" {
		// A relative one would follow the working directory: a cd would
		// change the session.
		if !filepath.IsAbs(dir) {
			return nil, fmt.Errorf("%s must be an absolute path, not %q", EnvDir, dir)
		}
		st.Dir, st.PerShell, st.Keystore = filepath.Clean(dir), true, nil
		return st, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("cannot locate the home directory for sessions: %w", err)
	}
	st.Dir = filepath.Join(home, ".warden", "sessions")
	return st, nil
}

// CheckDir checks, before a sign-in, that the store can keep its session: a
// shell's directory is the user's alone. A sign-in that could not save its
// session fails before a ticket is issued.
func (st *Store) CheckDir() error {
	return st.checkDirPrivate()
}

// checkDirPrivate refuses a shell's directory that isn't the user's alone:
// another user could plant a session there, which would be presented, or read
// one. One that doesn't exist yet passes, and Save makes it 0700. Any other
// directory, under the user's home, isn't checked here: Save restricts it.
func (st *Store) checkDirPrivate() error {
	if !st.PerShell {
		return nil
	}
	dir := st.Dir
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := refuseSymlink(dir); err != nil {
		return err
	}
	if !privateToUser(fi, true) {
		return fmt.Errorf("%s names %s, which is not yours alone (another user's, or open to others: %v): "+
			"make it yours alone (chmod 700) or name another directory", EnvDir, dir, fi.Mode().Perm())
	}
	return nil
}

// checkFilePrivate refuses a session file, in a shell's directory, that
// another user owns or may write.
func (st *Store) checkFilePrivate(path string) error {
	if !st.PerShell {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !privateToUser(fi, false) {
		return fmt.Errorf("the session file %s is not yours alone (another user's, or writable by others): remove it", path)
	}
	return nil
}

// NormalizeAddr returns addr in the one form a session is keyed by: scheme
// and host lower-cased, the default port made explicit, no trailing slash. So
// HTTPS://Host:443/ and https://host name one session.
func NormalizeAddr(addr string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(addr))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid Warden address %q", addr)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	path := strings.TrimRight(u.Path, "/")
	return scheme + "://" + net.JoinHostPort(host, port) + path, nil
}

// NormalizeNamespace returns ns without leading or trailing slashes; "" is the
// root namespace.
func NormalizeNamespace(ns string) string {
	return strings.Trim(strings.TrimSpace(ns), "/")
}

// id names the session for addr and ns, both normalized: the first 16 hex
// characters of SHA-256(addr|ns).
func id(addr, ns string) string {
	sum := sha256.Sum256([]byte(addr + "|" + ns))
	return hex.EncodeToString(sum[:])[:16]
}

// path returns the file of the session for addr and ns.
func (st *Store) path(addr, ns string) string {
	return filepath.Join(st.Dir, id(addr, ns)+".json")
}

// Save writes s, replacing the session for its address and namespace. The
// directory is created 0700; the file is written 0600 as a new temporary file
// (O_EXCL) in the same directory and renamed over the target, so a reader
// never sees a partial file and no existing file or link is written through.
func (st *Store) Save(s *Session) error {
	dir := st.Dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating the session directory: %w", err)
	}
	if err := refuseSymlink(dir); err != nil {
		return err
	}
	// A shell's directory is refused unless it is the user's alone, never
	// changed: its mode is the user's choice.
	if err := st.checkDirPrivate(); err != nil {
		return err
	}
	// The default directory, if it already existed, keeps its mode through
	// MkdirAll: it is restricted to its owner.
	if fi, err := os.Stat(dir); err == nil && fi.Mode().Perm()&^0o700 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("restricting the session directory to its owner: %w", err)
		}
	}
	s.Version = Version
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := createExclusive(dir)
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(name, st.path(s.Addr, s.Namespace))
	}
	if werr != nil {
		_ = os.Remove(name)
		return fmt.Errorf("writing the session: %w", werr)
	}
	return nil
}

// createExclusive creates a new 0600 temporary file in dir, failing rather
// than opening one that exists.
func createExclusive(dir string) (*os.File, error) {
	for range 10 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		name := filepath.Join(dir, ".session-"+hex.EncodeToString(b[:])+".tmp")
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("creating the session file: %w", err)
		}
	}
	return nil, errors.New("creating the session file: no free temporary name")
}

// Load returns the session for addr and ns, or nil when there is none. It
// normalizes both (NormalizeAddr, NormalizeNamespace). It refuses a session
// file or directory that is a symbolic link, and a file whose address or
// namespace is not the one asked for (a hand-edited file, or a collision), so
// a ticket is never sent to another server.
func (st *Store) Load(addr, ns string) (*Session, error) {
	addr, err := NormalizeAddr(addr)
	if err != nil {
		return nil, err
	}
	ns = NormalizeNamespace(ns)
	dir := st.Dir
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err := refuseSymlink(dir); err != nil {
		return nil, err
	}
	if err := st.checkDirPrivate(); err != nil {
		return nil, err
	}
	path := st.path(addr, ns)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err := refuseSymlink(path); err != nil {
		return nil, err
	}
	if err := st.checkFilePrivate(path); err != nil {
		return nil, err
	}
	data, err := readNoFollow(path)
	if err != nil {
		return nil, fmt.Errorf("reading the session: %w", err)
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("reading the session %s: %w", path, err)
	}
	// The format is checked first: a newer one may give the other fields
	// another meaning.
	switch {
	case s.Version == 0:
		s.Version = 1
	case s.Version < 0:
		return nil, fmt.Errorf("reading the session %s: format %d is none warden writes; run warden login", path, s.Version)
	case s.Version > Version:
		return nil, fmt.Errorf("%w: %s is format %d, and this warden reads up to format %d",
			ErrNewer, path, s.Version, Version)
	}
	if s.Addr != addr || s.Namespace != ns {
		return nil, fmt.Errorf("the session file %s is for %s (namespace %q), not %s (namespace %q); remove it",
			path, s.Addr, s.Namespace, addr, ns)
	}
	return &s, nil
}

// Find returns the session a request to namespace ns at addr uses: that
// namespace's, else the nearest ancestor's (team-a/dev, then team-a, then the
// root), never a sibling's or a descendant's. A parent's ticket is accepted in
// its children. It normalizes addr and ns itself, so https://host and
// HTTPS://host:443/ find one session. It returns nil when none exists.
func (st *Store) Find(addr, ns string) (*Session, error) {
	addr, err := NormalizeAddr(addr)
	if err != nil {
		return nil, err
	}
	for cur := NormalizeNamespace(ns); ; {
		s, err := st.Load(addr, cur)
		if err != nil || s != nil {
			return s, err
		}
		if cur == "" {
			return nil, nil
		}
		if i := strings.LastIndex(cur, "/"); i >= 0 {
			cur = cur[:i]
		} else {
			cur = ""
		}
	}
}

// Delete removes the session for addr and ns, which it normalizes; none is not
// an error.
func (st *Store) Delete(addr, ns string) error {
	addr, err := NormalizeAddr(addr)
	if err != nil {
		return err
	}
	err = os.Remove(st.path(addr, NormalizeNamespace(ns)))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("removing the session: %w", err)
	}
	return nil
}

func refuseSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link; refusing to use it for a session", path)
	}
	return nil
}

// checkHeaders refuses a session whose token or role cannot be sent as a
// header (a hand-edited file): surrounding whitespace, or a control character.
func (s *Session) checkHeaders() error {
	for _, f := range []struct{ name, v string }{{"token", s.Token}, {"role", s.Role}} {
		if strings.TrimSpace(f.v) != f.v {
			return fmt.Errorf("%w: its %s has leading or trailing whitespace", ErrInvalid, f.name)
		}
		for i := 0; i < len(f.v); i++ {
			if b := f.v[i]; b < 0x20 || b == 0x7f {
				return fmt.Errorf("%w: its %s holds a control character (byte 0x%02x at position %d)", ErrInvalid, f.name, b, i)
			}
		}
	}
	return nil
}
