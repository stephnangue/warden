package vaultbadge

import (
	"crypto/tls"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/stephnangue/warden/config"
)

const (
	// maxCertFile bounds the certificate, its chain included, and its key.
	maxCertFile = 256 << 10

	// longLived is the lifetime past which a certificate draws a warning.
	longLived = 90 * 24 * time.Hour
)

// clientCert is a client certificate and its key, in two files that whatever
// issued them replaces before it expires. It keeps nothing of either, and is
// safe for concurrent use.
type clientCert struct {
	certFile string
	keyFile  string
}

// newClientCert checks the two paths, with no I/O. It returns nil when neither
// is given.
func newClientCert(certFile, keyFile string) (*clientCert, error) {
	switch {
	case certFile == "" && keyFile == "":
		return nil, nil
	case certFile == "" || keyFile == "":
		return nil, errors.New("tls_client_cert and tls_client_key go together")
	// Not the value: it may be the key itself.
	case !filepath.IsAbs(certFile):
		return nil, errors.New("tls_client_cert: not an absolute path")
	case !filepath.IsAbs(keyFile):
		return nil, errors.New("tls_client_key: not an absolute path")
	}
	return &clientCert{certFile: certFile, keyFile: keyFile}, nil
}

// read returns the certificate the files hold now, if it is valid now: the
// server would refuse any other with no reason given.
func (c *clientCert) read() (*tls.Certificate, error) {
	pair, err := c.readPair()
	if err != nil {
		// The files may have been replaced between the two reads.
		pair, err = c.readPair()
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if now.After(pair.Leaf.NotAfter) {
		return nil, fmt.Errorf("tls_client_cert %s: expired at %s; nothing renews it any longer",
			c.certFile, pair.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if now.Before(pair.Leaf.NotBefore) {
		return nil, fmt.Errorf("tls_client_cert %s: not valid before %s",
			c.certFile, pair.Leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	return pair, nil
}

func (c *clientCert) readPair() (*tls.Certificate, error) {
	cert, err := config.ReadBoundedFile(c.certFile, maxCertFile)
	if err != nil {
		return nil, fmt.Errorf("tls_client_cert %s: %w", c.certFile, err)
	}
	key, err := config.ReadBoundedFile(c.keyFile, maxCertFile)
	if err != nil {
		return nil, fmt.Errorf("tls_client_key %s: %w", c.keyFile, err)
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("tls_client_cert %s and tls_client_key %s: %w", c.certFile, c.keyFile, err)
	}
	return &pair, nil
}

// check reads the certificate, and warns of one so long-lived that its key
// file is a stored secret under another name.
func (c *clientCert) check() (warnings []string, err error) {
	pair, err := c.read()
	if err != nil {
		return nil, err
	}
	if lifetime := pair.Leaf.NotAfter.Sub(pair.Leaf.NotBefore); lifetime > longLived {
		warnings = append(warnings, fmt.Sprintf("tls_client_cert %s: valid for %d days; its key is a stored secret for as long, so issue one for %d days at most and renew it",
			c.certFile, int(lifetime.Hours()/24), int(longLived.Hours()/24)))
	}
	return warnings, nil
}
