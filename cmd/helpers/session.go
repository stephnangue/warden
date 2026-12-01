package helpers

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

// SessionVersion is the format of the session files this warden writes, and
// the newest it reads. The format covers the file and the OS keystore item a
// session's key is kept in (service "warden", item "session-<id>"). A field
// added to Session doesn't change it, since an older reader ignores the field;
// a change an older reader would misread does. A file without a version is
// format 1, written before files carried one.
const SessionVersion = 1

// ErrSessionNewer refuses a session file in a format newer than this warden
// reads: another, newer warden wrote it.
var ErrSessionNewer = errors.New("the session was written by a newer warden; upgrade this one")

// Session is what warden login keeps between commands: one Warden address and
// namespace's session ticket, the auth mount that issued it, and the role
// commands run under. One file per address and namespace, so several clusters
// and namespaces coexist.
type Session struct {
	// Version is the file's format (SessionVersion); SaveSession sets it.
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

// ErrSessionExpired refuses a command whose only credential is an expired
// session.
var ErrSessionExpired = errors.New("session expired; run warden login")

// EnvSessionDir names the directory sessions are kept and read in, in place
// of ~/.warden/sessions, and the only one: a session per shell rather than
// per user, so a command run from another shell, an agent's, doesn't use this
// one's session. Proof keys are then kept in the session files: the OS
// keystore, whose items are the user's, is never read, written or cleared.
const EnvSessionDir = "WARDEN_SESSION_DIR"

// sessionDirOverride replaces the session directory; tests set it.
var sessionDirOverride string

// SetSessionDir makes dir the session directory, "" restoring the default.
// Intended for tests.
func SetSessionDir(dir string) { sessionDirOverride = dir }

// SessionDir returns the directory sessions are kept in: WARDEN_SESSION_DIR,
// which must be an absolute path, else ~/.warden/sessions.
func SessionDir() (string, error) {
	if sessionDirOverride != "" {
		return sessionDirOverride, nil
	}
	if dir := os.Getenv(EnvSessionDir); dir != "" {
		// A relative one would follow the working directory: a cd would
		// change the session.
		if !filepath.IsAbs(dir) {
			return "", fmt.Errorf("%s must be an absolute path, not %q", EnvSessionDir, dir)
		}
		return filepath.Clean(dir), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot locate the home directory for sessions: %w", err)
	}
	return filepath.Join(home, ".warden", "sessions"), nil
}

// sessionDirFromEnv reports whether WARDEN_SESSION_DIR names the session
// directory.
func sessionDirFromEnv() bool {
	return sessionDirOverride == "" && os.Getenv(EnvSessionDir) != ""
}

// CheckSessionDir checks, before a sign-in, that the session directory can
// keep its session: WARDEN_SESSION_DIR names an absolute path, and a
// directory it names is the user's alone. A sign-in that could not save its
// session fails before a ticket is issued.
func CheckSessionDir() error {
	dir, err := SessionDir()
	if err != nil {
		return err
	}
	return checkSessionDirPrivate(dir)
}

// checkSessionDirPrivate refuses a directory WARDEN_SESSION_DIR names that
// isn't the user's alone: another user could plant a session there, which
// this CLI would present, or read one. One that doesn't exist yet passes,
// and SaveSession makes it 0700. The default directory, under the user's
// home, isn't checked here: SaveSession restricts it.
func checkSessionDirPrivate(dir string) error {
	if !sessionDirFromEnv() {
		return nil
	}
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
			"make it yours alone (chmod 700) or name another directory", EnvSessionDir, dir, fi.Mode().Perm())
	}
	return nil
}

// checkSessionFilePrivate refuses a session file, in a directory
// WARDEN_SESSION_DIR names, that another user owns or may write.
func checkSessionFilePrivate(path string) error {
	if !sessionDirFromEnv() {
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

// sessionID names the session for addr and ns, both normalized: the first 16
// hex characters of SHA-256(addr|ns).
func sessionID(addr, ns string) string {
	sum := sha256.Sum256([]byte(addr + "|" + ns))
	return hex.EncodeToString(sum[:])[:16]
}

// sessionPath returns the file of the session for addr and ns.
func sessionPath(dir, addr, ns string) string {
	return filepath.Join(dir, sessionID(addr, ns)+".json")
}

// SaveSession writes s, replacing the session for its address and namespace.
// The directory is created 0700; the file is written 0600 as a new temporary
// file (O_EXCL) in the same directory and renamed over the target, so a
// reader never sees a partial file and no existing file or link is written
// through.
func SaveSession(s *Session) error {
	dir, err := SessionDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating the session directory: %w", err)
	}
	if err := refuseSymlink(dir); err != nil {
		return err
	}
	// One WARDEN_SESSION_DIR names is refused unless it is the user's alone,
	// never changed: its mode is the user's choice.
	if err := checkSessionDirPrivate(dir); err != nil {
		return err
	}
	// The default directory, if it already existed, keeps its mode through
	// MkdirAll: it is restricted to its owner.
	if fi, err := os.Stat(dir); err == nil && fi.Mode().Perm()&^0o700 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("restricting the session directory to its owner: %w", err)
		}
	}
	s.Version = SessionVersion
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
		werr = os.Rename(name, sessionPath(dir, s.Addr, s.Namespace))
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

// LoadSession returns the session for addr and ns (normalized), or nil when
// there is none. It refuses a session file or directory that is a symbolic
// link, and a file whose address or namespace is not the one asked for (a
// hand-edited file, or a collision), so a ticket is never sent to another
// server.
func LoadSession(addr, ns string) (*Session, error) {
	dir, err := SessionDir()
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err := refuseSymlink(dir); err != nil {
		return nil, err
	}
	if err := checkSessionDirPrivate(dir); err != nil {
		return nil, err
	}
	path := sessionPath(dir, addr, ns)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err := refuseSymlink(path); err != nil {
		return nil, err
	}
	if err := checkSessionFilePrivate(path); err != nil {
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
	case s.Version > SessionVersion:
		return nil, fmt.Errorf("%w: %s is format %d, and this warden reads up to format %d",
			ErrSessionNewer, path, s.Version, SessionVersion)
	}
	if s.Addr != addr || s.Namespace != ns {
		return nil, fmt.Errorf("the session file %s is for %s (namespace %q), not %s (namespace %q); remove it",
			path, s.Addr, s.Namespace, addr, ns)
	}
	return &s, nil
}

// FindSession returns the session a command in namespace ns at addr uses:
// that namespace's, else the nearest ancestor's (team-a/dev, then team-a,
// then the root), never a sibling's or a descendant's. A parent's ticket is
// accepted in its children. It returns nil when none exists.
func FindSession(addr, ns string) (*Session, error) {
	for cur := ns; ; {
		s, err := LoadSession(addr, cur)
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

// DeleteSession removes the session for addr and ns; none is not an error.
func DeleteSession(addr, ns string) error {
	dir, err := SessionDir()
	if err != nil {
		return err
	}
	err = os.Remove(sessionPath(dir, addr, ns))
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

// DisplayNamespace renders a normalized namespace for messages.
func DisplayNamespace(ns string) string {
	if ns == "" {
		return "root"
	}
	return ns
}
