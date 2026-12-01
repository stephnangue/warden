package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/core"
	"github.com/stephnangue/warden/internal/playground"
)

// devIdPPath is where dev mode serves its identity provider on the dev
// listener. The API answers nothing outside /v1/, so it shadows no route.
const devIdPPath = "/dev/idp"

// devPerson is the one person dev mode's identity provider signs in.
const devPerson = "dev"

// devIdPIssuer is the issuer of dev mode's identity provider: the dev
// listener as a client on this host reaches it, so the server's own discovery
// and the browser use one URL. In a container, -p 127.0.0.1:8400:8400 makes
// that URL the host's too.
func devIdPIssuer(ln config.ListenerBlock) string {
	scheme := "https"
	if ln.TLSDisable {
		scheme = "http"
	}
	return devClientAddr(scheme, ln.Address) + devIdPPath
}

// devMux is the dev listener's handler. It serves dev mode's identity provider
// under /dev/idp/ at once, since the first bootstrap run's discovery reaches
// it, and the API once dev mode has started: until then an API request gets
// 503, so a client that waits for health waits for the whole start.
//
// The provider signs its one person in with no page, prompt=none included, so
// warden login against dev mode needs no browser. Anyone who reaches the dev
// listener can sign in as that person.
type devMux struct {
	api, idp http.Handler
	ready    atomic.Bool
}

func newDevMux(api http.Handler, ln config.ListenerBlock) (*devMux, error) {
	idp, err := playground.NewIdP(devIdPIssuer(ln))
	if err != nil {
		return nil, fmt.Errorf("dev identity provider: %w", err)
	}
	as, err := playground.NewLoginServer(playground.LoginServerConfig{
		IdP: idp, Person: devPerson, Claims: map[string]any{"preferred_username": devPerson}, Silent: true,
	})
	if err != nil {
		return nil, fmt.Errorf("dev identity provider: %w", err)
	}
	return &devMux{api: api, idp: http.StripPrefix(devIdPPath, as.Handler())}, nil
}

func (m *devMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p := r.URL.Path; strings.HasPrefix(p, devIdPPath+"/") {
		// The provider's mux would redirect a path that isn't clean to the
		// cleaned one with /dev/idp stripped: such a path is not found.
		clean := path.Clean(p)
		if strings.HasSuffix(p, "/") && clean != "/" {
			clean += "/"
		}
		if clean != p {
			http.NotFound(w, r)
			return
		}
		m.idp.ServeHTTP(w, r)
		return
	}
	if !m.ready.Load() {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"errors":["dev mode is starting: its bootstrap block is being applied"]}`+"\n")
		return
	}
	m.api.ServeHTTP(w, r)
}

// devBootstrapTimeout bounds the wait for dev mode's first bootstrap run,
// which reaches only the identity provider in this process.
const devBootstrapTimeout = 30 * time.Second

// devStart brings dev mode up once its listeners serve: it initializes the
// core from its bootstrap block, which mints no root token, and unseals it;
// waits for the block's first run to apply it; and sets the playground up
// when there is one. Any error stops the start.
func devStart(ctx context.Context, c *core.Core, pg *playground.Playground) error {
	ai := c.NewAutoInit()
	var err error
	// A pass that initializes can leave the node sealed until the next one.
	for range 2 {
		if err = ai.Pass(ctx); err == nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("dev mode initialization failed: %w", err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, devBootstrapTimeout)
	defer cancel()
	if err := c.WaitBootstrap(waitCtx); err != nil {
		return fmt.Errorf("dev mode: %w", err)
	}
	if pg != nil {
		return bootstrapPlayground(ctx, c, pg)
	}
	return nil
}

// errDevInterrupted is a dev start a signal stopped: the server shuts down
// with no error.
var errDevInterrupted = errors.New("dev mode was stopped while it started")

// runDevStart runs start, and stops it at the first error from a listener,
// which it returns: the first bootstrap run reaches the identity provider
// on the dev listener, so a listener that failed to serve would otherwise
// show only as that run failing, once its request timed out. A start that
// ctx's cancellation, a signal, stopped returns errDevInterrupted.
func runDevStart(ctx context.Context, listenerErrs <-chan error, start func(context.Context) error) error {
	startCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- start(startCtx) }()
	select {
	case err := <-done:
		if err != nil && ctx.Err() != nil {
			return errDevInterrupted
		}
		return err
	case err := <-listenerErrs:
		cancel()
		<-done
		return fmt.Errorf("dev listener failed to serve: %w", err)
	}
}

// devBootstrapBlock is dev mode's bootstrap block, built in code: two oidc
// mounts signing people in at the dev identity provider at issuer, and a group
// on each granting its role to the dev person. auth/oidc/ binds tickets to a
// key (DPoP) and grants warden-admin; auth/oidc-bearer/ issues bearer tickets,
// for tools that can't sign proofs, such as curl, and grants warden-viewer
// only. caPEM is the dev listener's certificate under TLS, "" over http.
func devBootstrapBlock(issuer, caPEM string) *config.BootstrapBlock {
	mount := func(path string, dpop bool) *config.BootstrapAuth {
		cfg := map[string]any{
			"oidc_discovery_url":    issuer,
			"client_id":             playground.HumanClientID,
			"client_auth":           "none",
			"supported_algs":        []any{"ES256"},
			"allowed_redirect_uris": []any{"http://localhost/oidc/callback"},
		}
		if !dpop {
			cfg["dpop_enabled"] = false
		}
		if caPEM != "" {
			cfg["oidc_discovery_ca_pem"] = caPEM
		}
		return &config.BootstrapAuth{Type: "oidc", Path: path, Config: cfg}
	}
	rules := func(path string) []map[string][]string {
		return []map[string][]string{{"mount": {"auth/" + path + "/"}, "sub": {devPerson}}}
	}
	return &config.BootstrapBlock{
		Auths: []*config.BootstrapAuth{mount("oidc", true), mount("oidc-bearer", false)},
		Groups: []*config.BootstrapGroup{
			{Name: "dev-admins", Roles: []string{devAdminRole}, Rules: rules("oidc"),
				Description: "dev mode's person, signed in at auth/oidc/"},
			{Name: "dev-readers", Roles: []string{devViewerRole}, Rules: rules("oidc-bearer"),
				Description: "dev mode's person, signed in at auth/oidc-bearer/ for tools that can't sign proofs"},
		},
	}
}

// devFlags are the server flags that bear on dev mode's sign-in.
type devFlags struct {
	dev               bool
	rootTokenSet      bool // -dev-root-token, gone
	spiffe            bool
	requireClientCert bool
	clientCAFile      string
	listenAddr        string
	tls               bool
}

// checkDevFlags refuses -dev-root-token, gone, and the dev setups dev mode's
// sign-in can't serve: the oidc mount reaches the identity provider on the
// dev listener as a client on this host, with no client certificate, and an
// oidc mount reaches one over plain http on loopback only.
func checkDevFlags(f devFlags) error {
	const wayOut = "; for that setup, run warden server with a config file: in-memory storage and a bootstrap block of your own"
	switch {
	case f.rootTokenSet:
		return fmt.Errorf("-dev-root-token is gone: dev mode mints no root token. Sign in with warden login, " +
			"which needs no browser against dev mode, in a script too")
	case !f.dev:
		return nil
	case f.spiffe:
		return fmt.Errorf("-dev-tls-spiffe: the listener's SVID names no host, so dev mode's sign-in can't verify it" + wayOut)
	case f.requireClientCert && f.clientCAFile != "":
		return fmt.Errorf("-dev-tls-require-client-cert: dev mode's sign-in reaches the dev listener with no client certificate" + wayOut)
	case !f.tls && !isLoopbackListenAddr(strings.TrimPrefix(devClientAddr("http", f.listenAddr), "http://")):
		return fmt.Errorf("-dev-listen-address %s: dev mode's sign-in reaches its identity provider there over plain http, "+
			"which an oidc mount takes on loopback only: listen on loopback or on every interface, or serve TLS with "+
			"-dev-tls, whose certificate names the listen host", f.listenAddr)
	}
	return nil
}

// devListenerCA returns the dev listener's certificate file under TLS, "" over
// http, once it is known to verify the listener on its own: dev mode's oidc
// mounts and the playground's authorization server trust that file alone.
func devListenerCA(ln config.ListenerBlock) (string, error) {
	if ln.TLSDisable || ln.TLSCertFile == "" {
		return "", nil
	}
	pem, err := os.ReadFile(ln.TLSCertFile)
	if err != nil {
		return "", fmt.Errorf("read the dev TLS certificate: %w", err)
	}
	if err := checkDevTrust(string(pem), devClientAddr("https", ln.Address)); err != nil {
		host, _, _ := net.SplitHostPort(strings.TrimPrefix(devClientAddr("https", ln.Address), "https://"))
		return "", fmt.Errorf("%w: give -dev-tls-cert-file a certificate that names %s, its CA in the same file, "+
			"or drop it and let -dev-tls generate one", err, host)
	}
	return string(pem), nil
}

// devListenSANs returns sans with the host dev mode's sign-in dials on the
// dev listener at listenAddr, so a generated certificate verifies it: on
// -dev-listen-address 10.0.0.5:8400, 10.0.0.5. Loopback, which it dials for
// a listener on every interface, is in every generated certificate.
func devListenSANs(listenAddr string, sans []string) []string {
	host, _, err := net.SplitHostPort(strings.TrimPrefix(devClientAddr("https", listenAddr), "https://"))
	if err != nil || host == "" {
		return sans
	}
	return append(slices.Clone(sans), host)
}

// printDevBanner prints the dev mode startup banner: how to sign in, and no
// token or key, since dev mode mints none. scheme is the dev listener's. If
// devTLSCertDir is non-empty, it also prints the paths to the auto-generated
// TLS certificate and key, and how to trust it. It warns when listenAddr binds
// beyond loopback, since anyone who reaches the listener can then sign in.
func printDevBanner(w io.Writer, listenAddr, scheme, devTLSCertDir string) {
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "==> Warden server started in dev mode! <==\n")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "WARNING! dev mode is enabled! In this mode, Warden runs entirely\n")
	fmt.Fprintf(w, "in-memory and starts automatically initialized and unsealed.\n")
	fmt.Fprintf(w, "All data is lost on restart. Do NOT run dev mode in production!\n")
	fmt.Fprintf(w, "\n")

	if !isLoopbackListenAddr(listenAddr) {
		fmt.Fprintf(w, "WARNING! The dev listener binds %s, beyond this host's loopback\n", listenAddr)
		fmt.Fprintf(w, "interface. Anyone who can reach it can sign in as %s, with no\n", devAdminRole)
		fmt.Fprintf(w, "secret. In Docker, publish it on loopback only: -p 127.0.0.1:%s:%s.\n", devListenPort(listenAddr), devListenPort(listenAddr))
		fmt.Fprintf(w, "\n")
	}

	if devTLSCertDir != "" {
		fmt.Fprintf(w, "Dev TLS Certificate:  %s/cert.pem\n", devTLSCertDir)
		fmt.Fprintf(w, "Dev TLS Private Key:  %s/key.pem\n", devTLSCertDir)
		fmt.Fprintf(w, "\n")
		fmt.Fprintf(w, "The certificate is self-signed, clients need to trust it.\n")
		fmt.Fprintf(w, "\n")
	}

	fmt.Fprintf(w, "Sign in: dev mode's identity provider signs you in at once, no\n")
	fmt.Fprintf(w, "browser, as %q with the role %s:\n", devPerson, devAdminRole)
	fmt.Fprintf(w, "\n")
	if devTLSCertDir != "" {
		fmt.Fprintf(w, "  $ export WARDEN_CACERT=%s/cert.pem\n", devTLSCertDir)
	}
	fmt.Fprintf(w, "  $ export WARDEN_ADDR=%s\n", devClientAddr(scheme, listenAddr))
	fmt.Fprintf(w, "  $ warden login\n")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "For curl and other tools that can't sign proofs, a bearer session\n")
	fmt.Fprintf(w, "token granted %s only:\n", devViewerRole)
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "  $ TOKEN=$(warden login -path=oidc-bearer -no-store)\n")
	cacert := ""
	if devTLSCertDir != "" {
		cacert = "--cacert \"$WARDEN_CACERT\" "
	}
	fmt.Fprintf(w, "  $ curl %s-H \"X-Warden-Token: $TOKEN\" -H \"X-Warden-Role: %s\" \\\n", cacert, devViewerRole)
	fmt.Fprintf(w, "      \"$WARDEN_ADDR/v1/sys/bootstrap\"\n")
	fmt.Fprintf(w, "\n")

	fmt.Fprintf(w, "Development mode should NOT be used in production installations!\n")
	fmt.Fprintf(w, "\n")
}

// The roles dev mode's groups grant its person.
const (
	devAdminRole  = "warden-admin"
	devViewerRole = "warden-viewer"
)

// devListenPort is the port of the dev listener's address.
func devListenPort(listenAddr string) string {
	if _, port, err := net.SplitHostPort(listenAddr); err == nil {
		return port
	}
	return "8400"
}

// isLoopbackListenAddr reports whether a listener on addr is reachable only
// from this host. An empty or unspecified host binds every interface.
func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// devClientAddr returns the URL a client on the same host uses to reach the
// dev listener. A listener bound to every interface is reached on loopback.
func devClientAddr(scheme, listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return scheme + "://" + listenAddr
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}
