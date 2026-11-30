package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures' addresses need the playground. What else the playground
// can't run with, dev mode's sign-in can't either (TestCheckDevFlags).
func TestCheckPlaygroundFlags(t *testing.T) {
	assert.NoError(t, checkPlaygroundFlags(true, false))
	assert.NoError(t, checkPlaygroundFlags(true, true))
	assert.NoError(t, checkPlaygroundFlags(false, false))
	assert.ErrorContains(t, checkPlaygroundFlags(false, true), "can only be used with -dev-playground")
}

// testCert issues a certificate for 127.0.0.1 and localhost, signed by parent
// (self-signed when parent is nil).
func testCert(t *testing.T, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "test"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Dev mode's oidc mounts and the playground's authorization server trust the
// dev certificate file alone, so the file must verify the listener on its
// own.
func TestCheckDevTrust(t *testing.T) {
	_, _, selfSigned := testCert(t, true, nil, nil)
	ca, caKey, caPEM := testCert(t, true, nil, nil)
	_, _, leafPEM := testCert(t, false, ca, caKey)

	assert.NoError(t, checkDevTrust(selfSigned, "https://127.0.0.1:8400"), "the auto-generated shape")
	assert.NoError(t, checkDevTrust(selfSigned, "https://localhost:8400"))
	assert.NoError(t, checkDevTrust(leafPEM+caPEM, "https://127.0.0.1:8400"), "a leaf with its CA appended")
	assert.NoError(t, checkDevTrust(leafPEM, "https://127.0.0.1:8400"), "a leaf in the pool is pinned, CA or not")

	err := checkDevTrust(selfSigned, "https://10.1.2.3:8400")
	require.Error(t, err, "a name the certificate does not cover")
	assert.Contains(t, err.Error(), "does not verify the dev listener at 10.1.2.3")
	assert.ErrorContains(t, checkDevTrust("not a pem", "https://127.0.0.1:8400"), "holds no certificate")
}
