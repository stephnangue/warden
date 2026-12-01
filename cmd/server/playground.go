package server

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"

	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/core"
	"github.com/stephnangue/warden/internal/playground"
)

// startPlayground starts the playground's fixtures for a dev server listening as
// listener describes. The authorization server reaches Warden's JWKS the way a
// client on this host would, trusting wardenCAPEM, the dev listener's
// certificate (devListenerCA), when it serves TLS.
func startPlayground(listener config.ListenerBlock, wardenCAPEM string) (*playground.Playground, error) {
	scheme := "http"
	if !listener.TLSDisable {
		scheme = "https"
	}

	auditDir, err := os.MkdirTemp("", "warden-playground-*")
	if err != nil {
		return nil, fmt.Errorf("dev playground: create the audit directory: %w", err)
	}
	pg, err := playground.Start(playground.Options{
		ASAddr:      flagDevPlaygroundASAddr,
		BankAddr:    flagDevPlaygroundBankAddr,
		WardenAddr:  devClientAddr(scheme, listener.Address),
		WardenCAPEM: wardenCAPEM,
		AuditPath:   filepath.Join(auditDir, "audit.log"),
	})
	if err != nil {
		os.RemoveAll(auditDir)
		return nil, fmt.Errorf("dev playground: %w", err)
	}
	return pg, nil
}

// checkPlaygroundFlags refuses the fixtures' addresses without the
// playground. The dev listener the playground's authorization server reaches
// is one dev mode's sign-in reaches too, which checkDevFlags sees to.
func checkPlaygroundFlags(playground, addrSet bool) error {
	if !playground && addrSet {
		return fmt.Errorf("-dev-playground-as-addr and -dev-playground-bank-addr can only be used with -dev-playground")
	}
	return nil
}

// checkDevTrust fails unless the dev certificate file is, on its own, enough
// to trust the dev listener at wardenAddr: dev mode's oidc mounts trust that
// file and nothing else when they reach the dev identity provider, and so does
// the playground's authorization server when it fetches Warden's keys. A
// certificate for another name, or an expired one, would otherwise fail the
// first bootstrap run, or a scenario midway. (A leaf is pinned by being in the
// pool, so one a CA signed verifies without the CA.)
func checkDevTrust(certPEM, wardenAddr string) error {
	pool := x509.NewCertPool()
	var leaf *x509.Certificate
	rest := []byte(certPEM)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("parse the dev TLS certificate: %w", err)
		}
		if leaf == nil {
			leaf = cert
		}
		pool.AddCert(cert)
	}
	if leaf == nil {
		return fmt.Errorf("the dev TLS certificate file holds no certificate")
	}
	u, err := url.Parse(wardenAddr)
	if err != nil {
		return fmt.Errorf("parse the dev listener address: %w", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: u.Hostname(), Roots: pool}); err != nil {
		return fmt.Errorf("dev mode's sign-in trusts the dev TLS certificate file alone, "+
			"and it does not verify the dev listener at %s: %w", u.Hostname(), err)
	}
	return nil
}

// playgroundRoles are the roles the self-check expects discovery to list.
var playgroundRoles = []string{playground.RoleATM, playground.RoleAssistant, playground.RoleTeller, playground.RoleGitHub}

// bootstrapPlayground wires Warden to the playground, as an in-process caller
// with no token value, then checks discovery shows what the scenarios tell a
// newcomer to expect. Either failing stops startup: a playground that half
// works teaches the wrong thing.
func bootstrapPlayground(ctx context.Context, c *core.Core, pg *playground.Playground) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := c.RunDevBootstrap(ctx, pg.Bootstrap()); err != nil {
		return fmt.Errorf("dev playground: %w", err)
	}
	if err := c.CheckDevPlaygroundDiscovery(ctx, playgroundRoles); err != nil {
		return fmt.Errorf("dev playground self-check: %w", err)
	}
	return nil
}

// printPlaygroundBanner tells a newcomer where things are and where to start.
func printPlaygroundBanner(w io.Writer, pg *playground.Playground, wardenAddr string) {
	fmt.Fprintf(w, "==> Playground\n")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "A bank protected by Warden, and the identity provider that signs your\n")
	fmt.Fprintf(w, "agents and users, are running. Warden also fronts GitHub's MCP server,\n")
	fmt.Fprintf(w, "which waits for your PAT (warden dev scenarios 9):\n")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "  Identity provider:  %s\n", pg.ASURL())
	fmt.Fprintf(w, "  Bank (MCP + REST):  %s\n", pg.BankURL())
	fmt.Fprintf(w, "  GitHub MCP:         %s (needs your PAT)\n", playground.GitHubMCPURL)
	fmt.Fprintf(w, "  Audit log:          %s\n", pg.AuditPath())
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "Try it, keeping this tab's session to this tab:\n")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "  $ export WARDEN_ADDR=%s\n", wardenAddr)
	fmt.Fprintf(w, "  $ WARDEN_SESSION_DIR=$(mktemp -d) && export WARDEN_SESSION_DIR &&\n")
	fmt.Fprintf(w, "      warden login\n")
	fmt.Fprintf(w, "  $ warden dev scenarios\n")
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "The tour's commands are for Claude Code. For another agent, add\n")
	fmt.Fprintf(w, "-client codex, cursor, gemini, opencode, vscode or generic.\n")
	fmt.Fprintf(w, "Start your agent in another terminal tab: this one holds your %s session.\n", devAdminRole)
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "The same tour, written out for each agent: https://wardengateway.com/getting-started/\n")
	fmt.Fprintf(w, "\n")
}
