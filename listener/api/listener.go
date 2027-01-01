package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logger"
)

// Built-in HTTP server deadlines, applied when the corresponding
// ApiListenerConfig field is zero. These are the values the listener carried
// before they became configurable.
const (
	DefaultReadTimeout  = 5 * time.Second
	DefaultWriteTimeout = 10 * time.Second
	DefaultIdleTimeout  = time.Minute
)

type ApiListener struct {
	logger      *logger.GatedLogger
	server      *http.Server
	tlsDisable  bool
	tlsCertFile string
	tlsKeyFile  string
	proxyCerts  listener.CertHeaders
	stopped     atomic.Bool

	// ln is the socket Bind bound, which Start serves; nil until then.
	ln net.Listener
}

type ApiListenerConfig struct {
	Logger               *logger.GatedLogger
	Address              string
	TLSCertFile          string
	TLSKeyFile           string
	TLSClientCAFile      string
	TLSDisable           bool     // default false => TLS on; requires TLSCertFile + TLSKeyFile
	TLSRequireClientCert *bool    // nil = default (true when TLSClientCAFile set)
	TrustedProxies       []string // proxies whose forwarding headers are believed (see listener.NewTrustedProxies)

	// TrustedProxyClientCertHeader and TrustedProxyClientCertFormat name the
	// header a trusted proxy forwards the client certificate in, and its
	// format (see listener.NewCertHeaders). Empty reads no header.
	TrustedProxyClientCertHeader string
	TrustedProxyClientCertFormat string

	// ReadTimeout, WriteTimeout and IdleTimeout override the built-in HTTP
	// server deadlines. Zero means use the default (5s read, 10s write,
	// 1m idle).
	//
	// Read and write are armed when request headers are read and are
	// absolute from that moment, so they cap the handler's whole execution
	// rather than the response write alone. Streaming and proxied paths
	// clear both per-connection via http.ResponseController — see
	// logical.ClearStreamDeadlines — so these values govern the control
	// plane, not gateway traffic.
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	IdleTimeout  time.Duration

	// TLSConfig, when non-nil, is used verbatim as the server's TLS config and
	// supersedes the file-based TLS fields above (TLSCertFile/TLSKeyFile and the
	// client-CA fields are ignored). It is used to inject a dynamically-sourced
	// config — e.g. one whose GetCertificate callback resolves the serving cert
	// at handshake time from an in-memory, auto-rotating source — so no cert or
	// key is ever read from disk. When set, TLSDisable must be false. File-based
	// listeners leave this nil.
	TLSConfig *tls.Config
}

func NewApiListener(cfg ApiListenerConfig, httpHandler http.Handler) (*ApiListener, error) {
	proxies, err := listener.NewTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("listener config: %w", err)
	}
	if err := listener.CertHeadersNeedProxies(cfg.TrustedProxies, cfg.TrustedProxyClientCertHeader, cfg.TrustedProxyClientCertFormat); err != nil {
		return nil, fmt.Errorf("listener config: %w", err)
	}
	certs, err := listener.NewCertHeaders(cfg.TrustedProxyClientCertHeader, cfg.TrustedProxyClientCertFormat)
	if err != nil {
		return nil, fmt.Errorf("listener config: %w", err)
	}

	// No recovery middleware: the server recovers a handler's panic itself. It
	// closes the connection, or resets the HTTP/2 stream, so the client never
	// takes the response of a handler that did not finish for a whole one. A
	// response is aborted that way on purpose, with http.ErrAbortHandler, the one
	// panic the server does not log.
	handler := trustedForwardingMiddleware(proxies, certs)(httpHandler)

	readTimeout := cfg.ReadTimeout
	if readTimeout == 0 {
		readTimeout = DefaultReadTimeout
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout == 0 {
		writeTimeout = DefaultWriteTimeout
	}
	idleTimeout := cfg.IdleTimeout
	if idleTimeout == 0 {
		idleTimeout = DefaultIdleTimeout
	}

	server := &http.Server{
		Addr:         cfg.Address,
		Handler:      handler,
		IdleTimeout:  idleTimeout,
		ReadTimeout:  readTimeout,
		WriteTimeout: writeTimeout,
	}

	switch {
	case cfg.TLSDisable:
		// Plaintext HTTP; nothing to configure.

	case cfg.TLSConfig != nil:
		// Injected dynamic TLS config (e.g. a SPIFFE-sourced config whose
		// GetCertificate resolves the serving cert at handshake time). Use it
		// verbatim and skip the file-based cert/key requirement; Start() serves
		// with empty cert/key paths, which is valid because GetCertificate is set.
		server.TLSConfig = cfg.TLSConfig

	default:
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return nil, fmt.Errorf("TLS is on by default; set tls_disable = true or provide both tls_cert_file and tls_key_file")
		}

		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
		}

		if cfg.TLSClientCAFile != "" {
			caCert, err := os.ReadFile(cfg.TLSClientCAFile)
			if err != nil {
				return nil, fmt.Errorf("failed to read tls_client_ca_file %q: %w", cfg.TLSClientCAFile, err)
			}
			caPool := x509.NewCertPool()
			if !caPool.AppendCertsFromPEM(caCert) {
				return nil, fmt.Errorf("tls_client_ca_file %q contains no valid certificates", cfg.TLSClientCAFile)
			}
			tlsCfg.ClientCAs = caPool
			requireClientCert := cfg.TLSRequireClientCert == nil || *cfg.TLSRequireClientCert
			if requireClientCert {
				tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
			} else {
				tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
			}
		}

		server.TLSConfig = tlsCfg
	}

	return &ApiListener{
		logger:      cfg.Logger,
		server:      server,
		tlsDisable:  cfg.TLSDisable,
		tlsCertFile: cfg.TLSCertFile,
		tlsKeyFile:  cfg.TLSKeyFile,
		proxyCerts:  certs,
	}, nil
}

// ProxyClientCertHeader is the header the listener's trusted proxies forward
// the client certificate in, with its format, or "none".
func (l *ApiListener) ProxyClientCertHeader() string {
	return l.proxyCerts.String()
}

func (l *ApiListener) Addr() string {
	return l.server.Addr
}

func (l *ApiListener) Type() string {
	return "api"
}

// Bind binds the listener's TCP socket now, before Start, which then serves
// it: a connection made in between waits in the backlog until Start serves
// it. Dev mode binds before it initializes, since its first bootstrap run
// reaches the identity provider on the dev listener. Not safe to call
// concurrently with Start.
func (l *ApiListener) Bind() error {
	if l.ln != nil {
		return nil
	}
	ln, err := net.Listen("tcp", l.server.Addr)
	if err != nil {
		return err
	}
	l.ln = ln
	return nil
}

// Start begins the HTTP server and listens for shutdown signal
// Returns an error channel that will receive any startup errors
func (l *ApiListener) Start(ctx context.Context) error {
	// Start server in a goroutine
	errChan := make(chan error, 1)
	go func() {
		var err error
		if l.tlsDisable {
			l.logger.Info("starting HTTP server", logger.String("address", l.server.Addr))
			if l.ln != nil {
				err = l.server.Serve(l.ln)
			} else {
				err = l.server.ListenAndServe()
			}
		} else {
			l.logger.Info("starting HTTPS server", logger.String("address", l.server.Addr))
			if l.ln != nil {
				err = l.server.ServeTLS(l.ln, l.tlsCertFile, l.tlsKeyFile)
			} else {
				err = l.server.ListenAndServeTLS(l.tlsCertFile, l.tlsKeyFile)
			}
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errChan <- err
		}
	}()

	// Wait for context cancellation or server error
	select {
	case <-ctx.Done():
		l.logger.Info("shutdown signal received")
		return l.Stop()
	case err := <-errChan:
		l.logger.Error("HTTP Server error", logger.Err(err))
		// A socket Bind bound is closed: ServeTLS returns before serving it
		// when the certificate won't load, and a client would wait in its
		// backlog rather than be refused.
		if l.ln != nil {
			_ = l.ln.Close()
		}
		return err
	}
}

func (l *ApiListener) Stop() error {
	// Check if already stopped, return early if so
	if !l.stopped.CompareAndSwap(false, true) {
		l.logger.Info("HTTP server already stopped, skipping")
		return nil
	}

	l.logger.Info("shutting down HTTP server")

	// Create a context with timeout for graceful shutdown
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err := l.server.Shutdown(ctx)
	if l.ln != nil {
		// A socket Bind bound and Start never served is not the server's to
		// close; one it served is closed already.
		_ = l.ln.Close()
	}
	if err != nil {
		l.logger.Error("error when shutting down the http server", logger.Err(err))
		return err
	}

	l.logger.Info("HTTP server stopped gracefully")
	return nil
}
