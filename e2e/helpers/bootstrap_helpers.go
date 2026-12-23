//go:build e2e

package helpers

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The bootstrap cluster is a fresh 3-node cluster whose config holds a
// bootstrap block: it initializes itself, with no root token, and applies the
// block. It has its own Postgres database, ports and seal key, so the cluster
// setup.sh starts, and the operator its suites use, are never touched. The
// test renders each node's config, so a block can name an IdP the test
// started, and a node's file can differ from the others'.
//
// A database, not tables beside the suite's: the Postgres backend names its
// constraints and its index the same for every table (pkey, ha_key,
// parent_path_idx), and those names are the schema's, so a second set of
// tables in the suite's schema can't be created.

// BootstrapPorts are the API ports of the bootstrap cluster's nodes; each
// node's cluster port is the next one, and its second API listener's
// (BootstrapDirectPort) the one after.
var BootstrapPorts = []int{8600, 8610, 8620}

// BootstrapDirectPort is the port of the second API listener of the node
// whose API port is port. The first trusts 127.0.0.1 as a proxy, as a
// listener behind a load balancer does, so a certificate from the handshake
// only names the client there; the second has no trusted_proxies, so it
// proves the client's key.
func BootstrapDirectPort(port int) int { return port + 2 }

// BootstrapDatabase is the bootstrap cluster's database on the suite's server.
const BootstrapDatabase = "warden_bootstrap"

// BootstrapAuth is an auth block of a bootstrap block.
type BootstrapAuth struct {
	Type, Path string
	Config     map[string]any
}

// BootstrapGroup is a group block of a bootstrap block.
type BootstrapGroup struct {
	Name        string
	Description string
	Roles       []string
	Rules       []map[string][]string
	// ValidUntil is an RFC 3339 instant, "" for none.
	ValidUntil string
}

// BootstrapBlock is a bootstrap block. A nil *BootstrapBlock renders as no
// block at all, an empty one as "bootstrap {}": the two differ.
type BootstrapBlock struct {
	AutoAuthPath string
	Auths        []BootstrapAuth
	Groups       []BootstrapGroup
}

// HCL renders b as it goes in the server config.
func (b *BootstrapBlock) HCL() string {
	if b == nil {
		return ""
	}
	var s strings.Builder
	s.WriteString("bootstrap {\n")
	if b.AutoAuthPath != "" {
		fmt.Fprintf(&s, "  auto_auth_path = %s\n", hclValue(b.AutoAuthPath))
	}
	for _, a := range b.Auths {
		fmt.Fprintf(&s, "  auth %q %q {\n    config = %s\n  }\n", a.Type, a.Path, hclValue(a.Config))
	}
	for _, g := range b.Groups {
		fmt.Fprintf(&s, "  group %q {\n", g.Name)
		if g.Description != "" {
			fmt.Fprintf(&s, "    description = %s\n", hclValue(g.Description))
		}
		fmt.Fprintf(&s, "    roles = %s\n", hclValue(g.Roles))
		rules := make([]any, len(g.Rules))
		for i, r := range g.Rules {
			rules[i] = r
		}
		fmt.Fprintf(&s, "    rules = %s\n", hclValue(rules))
		if g.ValidUntil != "" {
			fmt.Fprintf(&s, "    valid_until = %s\n", hclValue(g.ValidUntil))
		}
		s.WriteString("  }\n")
	}
	s.WriteString("}\n")
	return s.String()
}

// hclValue renders v as an HCL expression: strings quoted, lists, and maps as
// objects with their keys sorted.
func hclValue(v any) string {
	switch t := v.(type) {
	case string:
		return strconv.Quote(t)
	case bool:
		return strconv.FormatBool(t)
	case int:
		return strconv.Itoa(t)
	case []string:
		items := make([]string, len(t))
		for i, s := range t {
			items[i] = strconv.Quote(s)
		}
		return "[" + strings.Join(items, ", ") + "]"
	case []any:
		items := make([]string, len(t))
		for i, e := range t {
			items[i] = hclValue(e)
		}
		return "[" + strings.Join(items, ", ") + "]"
	case map[string][]string:
		m := make(map[string]any, len(t))
		for k, vs := range t {
			m[k] = vs
		}
		return hclValue(m)
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		items := make([]string, len(keys))
		for i, k := range keys {
			items[i] = fmt.Sprintf("%s = %s", k, hclValue(t[k]))
		}
		return "{ " + strings.Join(items, ", ") + " }"
	}
	panic(fmt.Sprintf("hclValue: %T", v))
}

// BootstrapCluster is the bootstrap cluster of one test.
type BootstrapCluster struct {
	t       *testing.T
	dir     string
	seal    string
	storage string
	blocks  [3]*BootstrapBlock
	procs   [3]*exec.Cmd
	exited  [3]chan struct{}
}

// NewBootstrapCluster prepares a bootstrap cluster on an empty database, each
// node declaring block, and stops it and drops its database when the test
// ends. No node runs until Start.
func NewBootstrapCluster(t *testing.T, block *BootstrapBlock) *BootstrapCluster {
	t.Helper()
	// A node an earlier run left behind (its test binary killed before its
	// cleanup) would answer on these ports, against the database dropped
	// below, and the nodes started here would fail to bind.
	for _, port := range BootstrapPorts {
		if status, _ := TryRequest(http.MethodGet, NodeURL(port)+"/v1/sys/health", nil, ""); status != 0 {
			t.Fatalf("port %d answers already (health %d): a bootstrap node of an earlier run is still up; stop it first", port, status)
		}
	}
	c := &BootstrapCluster{t: t, dir: t.TempDir(), storage: fmt.Sprintf(`storage "postgres" {
  connection_url = "%s"
  ha_enabled     = "true"
}`, PostgresURL(BootstrapDatabase))}
	bootstrapSQL(t, "DROP DATABASE IF EXISTS "+BootstrapDatabase+" WITH (FORCE)", "CREATE DATABASE "+BootstrapDatabase)
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(c.dir, "seal.key"), key, 0o600))
	c.seal = fmt.Sprintf(`seal "static" {
  current_key_id = "bootstrap-e2e"
  current_key    = %q
}`, "file://"+filepath.Join(c.dir, "seal.key"))
	for i := range c.blocks {
		c.blocks[i] = block
	}
	t.Cleanup(func() {
		for n := 1; n <= 3; n++ {
			c.Kill(n)
		}
		if t.Failed() {
			for n := 1; n <= 3; n++ {
				t.Logf("node %d log (tail):\n%s", n, tail(c.Log(n), 60))
			}
		}
		bootstrapSQL(t, "DROP DATABASE IF EXISTS "+BootstrapDatabase+" WITH (FORCE)")
	})
	return c
}

// bootstrapSQL runs statements, each on its own, against the suite's Postgres
// container, as setup.sh resets the suite's tables. DROP DATABASE can't run in
// a transaction, so each goes alone.
func bootstrapSQL(t *testing.T, statements ...string) {
	t.Helper()
	args := []string{"exec", "e2e-postgres-warden", "psql", "-U", "warden", "-d", "warden", "-v", "ON_ERROR_STOP=1"}
	for _, s := range statements {
		args = append(args, "-c", s)
	}
	out, err := exec.Command("docker", args...).CombinedOutput()
	require.NoError(t, err, "%v: %s", statements, out)
}

// Port is node n's API port (n from 1 to 3).
func (c *BootstrapCluster) Port(n int) int { return BootstrapPorts[n-1] }

// Node is the node whose API port is port.
func (c *BootstrapCluster) Node(port int) int {
	for i, p := range BootstrapPorts {
		if p == port {
			return i + 1
		}
	}
	c.t.Fatalf("no bootstrap node on port %d", port)
	return 0
}

// SetBlock makes block node n's bootstrap block from its next start.
func (c *BootstrapCluster) SetBlock(n int, block *BootstrapBlock) { c.blocks[n-1] = block }

// SetStorage makes blocks every node's storage block, and whatever goes with
// it, from its next start. It must be on BootstrapDatabase.
func (c *BootstrapCluster) SetStorage(blocks string) { c.storage = blocks }

// SetSeal makes blocks every node's seal block, and whatever goes with it, from
// its next start.
func (c *BootstrapCluster) SetSeal(blocks string) { c.seal = blocks }

// ConfigPath is the file node n's config is written to.
func (c *BootstrapCluster) ConfigPath(n int) string {
	return filepath.Join(c.dir, fmt.Sprintf("node%d.hcl", n))
}

// writeConfig writes node n's config: the bootstrap cluster's storage and
// seal; two listeners on the suite's TLS files (whose client CA lets a
// certificate made from it reach a cert mount through the handshake), one
// trusting 127.0.0.1 as a proxy and one not (BootstrapDirectPort); a file
// audit device; and the node's bootstrap block.
func (c *BootstrapCluster) writeConfig(n int) {
	port := c.Port(n)
	certs := filepath.Join(E2EDir(), ".certs")
	cfg := fmt.Sprintf(`log_level  = "debug"
log_format = "json"

api_addr     = "https://127.0.0.1:%d"
cluster_addr = "https://127.0.0.1:%d"

%s

%s

listener "tcp" {
  address                          = "127.0.0.1:%[1]d"
  tls_cert_file                    = %[5]q
  tls_key_file                     = %[6]q
  tls_client_ca_file               = %[7]q
  tls_require_client_cert          = false
  trusted_proxies                  = ["127.0.0.1/32"]
  trusted_proxy_client_cert_header = "x-ssl-client-cert"
}

listener "tcp" {
  address                 = "127.0.0.1:%[10]d"
  tls_cert_file           = %[5]q
  tls_key_file            = %[6]q
  tls_client_ca_file      = %[7]q
  tls_require_client_cert = false
}

audit "file" "default" {
  options = { file_path = %[8]q }
}

%[9]s`, port, port+1, c.seal, c.storage,
		filepath.Join(certs, "server.crt"), filepath.Join(certs, "server.key"), filepath.Join(certs, "client-ca.crt"),
		c.AuditPath(n), c.blocks[n-1].HCL(), BootstrapDirectPort(port))
	require.NoError(c.t, os.WriteFile(c.ConfigPath(n), []byte(cfg), 0o600))
}

// Validate checks node n's config as a CI job would, with -validate-config,
// and returns what it printed.
func (c *BootstrapCluster) Validate(n int) (string, error) {
	c.writeConfig(n)
	out, err := exec.Command(WardenBin(), "server", "-config="+c.ConfigPath(n), "-validate-config").CombinedOutput()
	return string(out), err
}

// Start starts nodes ns (every node when none), each with its config written
// afresh. A node already running is left alone.
func (c *BootstrapCluster) Start(ns ...int) {
	c.t.Helper()
	if len(ns) == 0 {
		ns = []int{1, 2, 3}
	}
	for _, n := range ns {
		if c.Running(n) {
			continue
		}
		c.writeConfig(n)
		logFile, err := os.OpenFile(c.logPath(n), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		require.NoError(c.t, err)
		cmd := exec.Command(WardenBin(), "server", "-config="+c.ConfigPath(n))
		cmd.Dir = c.dir
		cmd.Stdout, cmd.Stderr = logFile, logFile
		require.NoError(c.t, cmd.Start())
		exited := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			logFile.Close()
			close(exited)
		}()
		c.procs[n-1], c.exited[n-1] = cmd, exited
	}
}

// Running reports whether node n's process is running.
func (c *BootstrapCluster) Running(n int) bool {
	if c.exited[n-1] == nil {
		return false
	}
	select {
	case <-c.exited[n-1]:
		return false
	default:
		return true
	}
}

// Stop stops node n with SIGTERM, then SIGKILL if it hasn't exited after 30 s.
func (c *BootstrapCluster) Stop(n int) { c.signal(n, syscall.SIGTERM, 30*time.Second) }

// Kill kills node n with SIGKILL, as a crash would.
func (c *BootstrapCluster) Kill(n int) { c.signal(n, syscall.SIGKILL, 10*time.Second) }

func (c *BootstrapCluster) signal(n int, sig syscall.Signal, wait time.Duration) {
	if !c.Running(n) {
		return
	}
	_ = c.procs[n-1].Process.Signal(sig)
	select {
	case <-c.exited[n-1]:
	case <-time.After(wait):
		_ = c.procs[n-1].Process.Kill()
		<-c.exited[n-1]
	}
}

// Restart stops node n and starts it with its current block.
func (c *BootstrapCluster) Restart(n int) {
	c.t.Helper()
	c.Stop(n)
	c.Start(n)
}

// Health returns node n's sys/health status: 200 active, 429 standby, 503
// sealed, 501 not initialized; 0 when it doesn't answer.
func (c *BootstrapCluster) Health(n int) int {
	status, _ := TryRequest(http.MethodGet, NodeURL(c.Port(n))+"/v1/sys/health", nil, "")
	return status
}

// WaitActive waits for one of nodes ns (every running node when none) to be
// active, and returns its API port.
func (c *BootstrapCluster) WaitActive(ns ...int) int {
	c.t.Helper()
	if len(ns) == 0 {
		for n := 1; n <= 3; n++ {
			if c.Running(n) {
				ns = append(ns, n)
			}
		}
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range ns {
			c.mustRun(n)
			if c.Health(n) == http.StatusOK {
				return c.Port(n)
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	c.t.Fatalf("no active node among %v within 60s", ns)
	return 0
}

// mustRun fails the test at once when node n's process has exited: its
// port would answer for no node of this test, or not at all.
func (c *BootstrapCluster) mustRun(n int) {
	c.t.Helper()
	if !c.Running(n) {
		c.t.Fatalf("node %d has exited; its log (tail):\n%s", n, tail(c.Log(n), 30))
	}
}

// WaitUnsealed waits for nodes ns (every running node when none) to be
// unsealed, active or standby.
func (c *BootstrapCluster) WaitUnsealed(ns ...int) {
	c.t.Helper()
	if len(ns) == 0 {
		for n := 1; n <= 3; n++ {
			if c.Running(n) {
				ns = append(ns, n)
			}
		}
	}
	deadline := time.Now().Add(60 * time.Second)
	for _, n := range ns {
		for {
			c.mustRun(n)
			if s := c.Health(n); s == http.StatusOK || s == http.StatusTooManyRequests {
				break
			}
			if time.Now().After(deadline) {
				c.t.Fatalf("node %d not unsealed within 60s (health %d)", n, c.Health(n))
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
}

func (c *BootstrapCluster) logPath(n int) string {
	return filepath.Join(c.dir, fmt.Sprintf("node%d.log", n))
}

// Log is everything node n has logged, across its starts.
func (c *BootstrapCluster) Log(n int) string {
	data, _ := os.ReadFile(c.logPath(n))
	return string(data)
}

// LogEntries returns node n's log lines whose message starts with msg, each
// as its JSON fields, in order.
func (c *BootstrapCluster) LogEntries(n int, msg string) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(c.Log(n), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		if m, _ := e["message"].(string); strings.HasPrefix(m, msg) {
			out = append(out, e)
		}
	}
	return out
}

// WaitLog waits for node n to log a line whose message starts with msg, more
// than after lines of it, and returns that line's fields.
func (c *BootstrapCluster) WaitLog(n int, msg string, after int) map[string]any {
	c.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if es := c.LogEntries(n, msg); len(es) > after {
			return es[len(es)-1]
		}
		time.Sleep(250 * time.Millisecond)
	}
	c.t.Fatalf("node %d logged no %q within 60s", n, msg)
	return nil
}

// AuditPath is node n's audit file.
func (c *BootstrapCluster) AuditPath(n int) string {
	return filepath.Join(c.dir, fmt.Sprintf("node%d-audit.log", n))
}

// Audit is node n's audit log, one JSON entry per line.
func (c *BootstrapCluster) Audit(n int) string {
	data, _ := os.ReadFile(c.AuditPath(n))
	return string(data)
}

// FreeLoopbackAddr returns a loopback address with a port nothing listens on
// now, for a server a config names before it starts.
func FreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
