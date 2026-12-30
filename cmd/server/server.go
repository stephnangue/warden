package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hashicorp/errwrap"
	"github.com/hashicorp/hcl/v2"
	wrapping "github.com/openbao/go-kms-wrapping/v2"
	aead "github.com/openbao/go-kms-wrapping/v2/aead"
	"github.com/openbao/go-kms-wrapping/wrappers/transit/v2"
	"github.com/openbao/openbao/sdk/v2/logical"
	phy "github.com/openbao/openbao/sdk/v2/physical"
	physInmem "github.com/openbao/openbao/sdk/v2/physical/inmem"
	"github.com/spf13/cobra"
	wardenapi "github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/audit"
	authhelper "github.com/stephnangue/warden/auth/helper"
	"github.com/stephnangue/warden/auth/method/cert"
	"github.com/stephnangue/warden/auth/method/jwt"
	authk8s "github.com/stephnangue/warden/auth/method/kubernetes"
	authoidc "github.com/stephnangue/warden/auth/method/oidc"
	"github.com/stephnangue/warden/auth/method/spiffe"
	"github.com/stephnangue/warden/cmd/helpers"
	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/core"
	wardenseal "github.com/stephnangue/warden/core/seal"
	wardenhttp "github.com/stephnangue/warden/http"
	"github.com/stephnangue/warden/internal/badge"
	vaultbadge "github.com/stephnangue/warden/internal/badge/vault"
	"github.com/stephnangue/warden/internal/configutil"
	"github.com/stephnangue/warden/internal/playground"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/listener/api"
	clusterlistener "github.com/stephnangue/warden/listener/cluster"
	"github.com/stephnangue/warden/listener/spiffetls"
	log "github.com/stephnangue/warden/logger"
	wardenlogical "github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/physical"
	physPebble "github.com/stephnangue/warden/physical/pebbledb"
	physPostgresql "github.com/stephnangue/warden/physical/postgresql"
	"github.com/stephnangue/warden/provider/alicloud"
	ansible_tower "github.com/stephnangue/warden/provider/ansible_tower"
	"github.com/stephnangue/warden/provider/anthropic"
	"github.com/stephnangue/warden/provider/atlassian"
	"github.com/stephnangue/warden/provider/aws"
	"github.com/stephnangue/warden/provider/azure"
	"github.com/stephnangue/warden/provider/cloudflare"
	"github.com/stephnangue/warden/provider/cohere"
	"github.com/stephnangue/warden/provider/datadog"
	"github.com/stephnangue/warden/provider/dynatrace"
	"github.com/stephnangue/warden/provider/elastic"
	"github.com/stephnangue/warden/provider/forgejo"
	"github.com/stephnangue/warden/provider/gcp"
	"github.com/stephnangue/warden/provider/github"
	"github.com/stephnangue/warden/provider/gitlab"
	"github.com/stephnangue/warden/provider/grafana"
	"github.com/stephnangue/warden/provider/gws"
	"github.com/stephnangue/warden/provider/honeycomb"
	"github.com/stephnangue/warden/provider/ibmcloud"
	"github.com/stephnangue/warden/provider/kubernetes"
	"github.com/stephnangue/warden/provider/mcp"
	mcp_aws "github.com/stephnangue/warden/provider/mcp_aws"
	"github.com/stephnangue/warden/provider/mistral"
	"github.com/stephnangue/warden/provider/msgraph"
	"github.com/stephnangue/warden/provider/newrelic"
	"github.com/stephnangue/warden/provider/openai"
	"github.com/stephnangue/warden/provider/ovh"
	"github.com/stephnangue/warden/provider/pagerduty"
	"github.com/stephnangue/warden/provider/prometheus"
	"github.com/stephnangue/warden/provider/rds"
	"github.com/stephnangue/warden/provider/redshift"
	"github.com/stephnangue/warden/provider/rest"
	"github.com/stephnangue/warden/provider/scaleway"
	"github.com/stephnangue/warden/provider/sentry"
	"github.com/stephnangue/warden/provider/servicenow"
	"github.com/stephnangue/warden/provider/slack"
	"github.com/stephnangue/warden/provider/splunk"
	"github.com/stephnangue/warden/provider/tfe"
	"github.com/stephnangue/warden/provider/vault"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

const (
	// Subsystem names for logging
	subsystemCore     = "core"
	subsystemListener = "listener"

	// Listener type names
	listenerTypeTCP  = "tcp"
	listenerTypeUnix = "unix"
)

// buildVersion is the binary version surfaced in /v1/sys/health. Set by
// cmd/warden.SetVersion before the server starts so the value flows into
// http.HandlerProperties below.
var buildVersion string

// SetBuildVersion records the binary version for inclusion in the health
// response. Called from cmd.SetVersion.
func SetBuildVersion(v string) {
	buildVersion = v
}

var (
	configPath string
	configDir  string

	// flagValidateConfig checks the config, its bootstrap block included,
	// and exits, building nothing.
	flagValidateConfig bool

	flagDev              bool
	flagDevRootToken     string
	flagDevListenAddress string

	flagDevTLS                  bool
	flagDevTLSCertDir           string
	flagDevTLSSANs              []string
	flagDevTLSCertFile          string
	flagDevTLSKeyFile           string
	flagDevTLSCACertFile        string
	flagDevTLSRequireClientCert bool
	flagDevTLSSpiffe            bool
	flagDevTLSSpiffeSocket      string

	flagDevPlayground         bool
	flagDevPlaygroundASAddr   string
	flagDevPlaygroundBankAddr string

	ServerCmd = &cobra.Command{
		Use:   "server",
		Short: "This command starts a Warden server that responds to API requests",
		Long: `
Usage: warden server [options]

  This command starts a Warden server that responds to API requests.

  Start a server with a single configuration file:

      $ warden server -config=/etc/warden/config.hcl

  Or merge multiple HCL files from a directory (lexical order, later files
  override earlier ones — useful for splitting a ConfigMap and a Secret in
  Kubernetes):

      $ warden server -config-dir=/etc/warden/conf.d

  Config files may reference environment variables via {{ env "VAR_NAME" }}.

  For a full list of examples, please see the documentation.
  `,
		RunE: func(cmd *cobra.Command, args []string) error {
			return hintUnreachable(run(cmd, args))
		},
	}

	wg sync.WaitGroup

	cleanupGuard sync.Once

	auditDevices = map[string]audit.Factory{
		"file": &audit.FileDeviceFactory{},
	}

	providers = map[string]wardenlogical.Factory{
		"alicloud":      alicloud.Factory,
		"ansible_tower": ansible_tower.Factory,
		"anthropic":     anthropic.Factory,
		"atlassian":     atlassian.Factory,
		"aws":           aws.Factory,
		"azure":         azure.Factory,
		"cloudflare":    cloudflare.Factory,
		"cohere":        cohere.Factory,
		"datadog":       datadog.Factory,
		"dynatrace":     dynatrace.Factory,
		"elastic":       elastic.Factory,
		"forgejo":       forgejo.Factory,
		"kubernetes":    kubernetes.Factory,
		"gcp":           gcp.Factory,
		"grafana":       grafana.Factory,
		"honeycomb":     honeycomb.Factory,
		"ibmcloud":      ibmcloud.Factory,
		"github":        github.Factory,
		"gitlab":        gitlab.Factory,
		"gws":           gws.Factory,
		"mcp":           mcp.Factory,
		"mcp_aws":       mcp_aws.Factory,
		"mistral":       mistral.Factory,
		"msgraph":       msgraph.Factory,
		"newrelic":      newrelic.Factory,
		"openai":        openai.Factory,
		"ovh":           ovh.Factory,
		"pagerduty":     pagerduty.Factory,
		"prometheus":    prometheus.Factory,
		"servicenow":    servicenow.Factory,
		"slack":         slack.Factory,
		"splunk":        splunk.Factory,
		"tfe":           tfe.Factory,
		"vault":         vault.Factory,
		"rds":           rds.Factory,
		"redshift":      redshift.Factory,
		"rest":          rest.Factory,
		"scaleway":      scaleway.Factory,
		"sentry":        sentry.Factory,
	}

	// providerSkills maps provider type → agent-facing skill markdown,
	// shipped alongside each provider's Go code under provider/<type>/skill.md.
	// Only provider packages that ship a skill.md appear here; on first mount
	// of one of these types, the markdown is seeded into the global skill
	// registry. Operator edits to a seeded skill are preserved on subsequent
	// mounts (SkillStore.SeedProviderSkill is a no-op when the name exists).
	providerSkills = map[string]string{
		"ansible_tower": ansible_tower.Skill(),
		"atlassian":     atlassian.Skill(),
		"aws":           aws.Skill(),
		"forgejo":       forgejo.Skill(),
		"github":        github.Skill(),
		"gitlab":        gitlab.Skill(),
		"gws":           gws.Skill(),
		"mcp":           mcp.Skill(),
		"mcp_aws":       mcp_aws.Skill(),
		"msgraph":       msgraph.Skill(),
		"openai":        openai.Skill(),
		"rds":           rds.Skill(),
		"rest":          rest.Skill(),
		"scaleway":      scaleway.Skill(),
		"slack":         slack.Skill(),
		"vault":         vault.Skill(),
	}

	authMethods = map[string]wardenlogical.Factory{
		"jwt":        jwt.Factory,
		"cert":       cert.Factory,
		"kubernetes": authk8s.Factory,
		"spiffe":     spiffe.Factory,
		"oidc":       authoidc.Factory,
	}

	// authMethodDescriptions describe each auth method without a backend:
	// what its config takes and what a bootstrap block's checks read. One
	// for every method in authMethods.
	authMethodDescriptions = map[string]func() authhelper.Description{
		"jwt":        jwt.Description,
		"cert":       cert.Description,
		"kubernetes": authk8s.Description,
		"spiffe":     spiffe.Description,
		"oidc":       authoidc.Description,
	}

	storageBackends = map[string]physical.Factory{
		"inmem_ha": physical.WithoutOptions(physical.NewInmemHA),
		"inmem":    physical.WithoutOptions(physInmem.NewInmem),
		"pebbledb": physical.WithoutOptions(physPebble.NewBackend),
		"postgres": physPostgresql.NewPostgreSQLBackend,
	}

	// custodianTypes are the types a custodian block may have.
	custodianTypes = map[string]badge.CustodianType{
		"vault": vaultbadge.CustodianType{},
	}

	// badgeConsumers are the blocks of the config that may name a badge, as
	// "<block>.<type>", and the badge types each takes.
	badgeConsumers = map[string][]badge.Type{
		"storage.postgres": {badge.TypeDatabase},
		"seal.transit":     {badge.TypeToken},
		"signer.transit":   {badge.TypeToken},
	}
)

// The consumers of a badge, by the name of their block.
const (
	kindStorage = "storage"
	kindSeal    = "seal"
	kindSigner  = "signer"
)

func init() {
	ServerCmd.Flags().StringVarP(&configPath, "config", "c", "", "Path to configuration file (e.g., path/to/warden.hcl)")
	ServerCmd.Flags().StringVar(&configDir, "config-dir", "", "Path to a directory of .hcl configuration files, merged in lexical order")
	ServerCmd.Flags().BoolVar(&flagValidateConfig, "validate-config", false,
		"Check the config, its bootstrap block included, print every finding and exit: 0 when it is valid. "+
			"A reference that doesn't resolve here is a warning")
	ServerCmd.Flags().BoolVar(&flagDev, "dev", false, "Enable dev mode: inmem storage, auto-init, auto-unseal")
	// Gone: dev mode mints no root token. Kept, hidden, so passing it names the
	// way in rather than "unknown flag".
	ServerCmd.Flags().StringVar(&flagDevRootToken, "dev-root-token", "", "Gone: sign in with warden login")
	_ = ServerCmd.Flags().MarkHidden("dev-root-token")
	ServerCmd.Flags().StringVar(&flagDevListenAddress, "dev-listen-address", "", "Address the dev mode listener binds (default 127.0.0.1:8400, or "+envDevListenAddress+" when set)")
	ServerCmd.Flags().BoolVar(&flagDevTLS, "dev-tls", false, "Enable TLS for dev mode listener (auto-generates self-signed cert)")
	ServerCmd.Flags().StringVar(&flagDevTLSCertDir, "dev-tls-cert-dir", "", "Directory to write the auto-generated dev TLS cert and key to, kept after shutdown (default: a temp dir removed on exit)")
	ServerCmd.Flags().StringSliceVar(&flagDevTLSSANs, "dev-tls-san", nil, "Extra DNS name or IP for the auto-generated dev TLS cert (repeatable)")
	ServerCmd.Flags().StringVar(&flagDevTLSCertFile, "dev-tls-cert-file", "", "Path to TLS certificate file for dev mode")
	ServerCmd.Flags().StringVar(&flagDevTLSKeyFile, "dev-tls-key-file", "", "Path to TLS private key file for dev mode")
	ServerCmd.Flags().StringVar(&flagDevTLSCACertFile, "dev-tls-ca-cert-file", "", "Path to CA certificate for client verification in dev mode")
	ServerCmd.Flags().BoolVar(&flagDevTLSRequireClientCert, "dev-tls-require-client-cert", false, "Require client certificates when CA cert is configured in dev mode")
	ServerCmd.Flags().BoolVar(&flagDevTLSSpiffe, "dev-tls-spiffe", false, "Serve dev-mode TLS using a SPIFFE Workload API X509-SVID (server-auth, auto-rotating)")
	ServerCmd.Flags().StringVar(&flagDevTLSSpiffeSocket, "dev-tls-spiffe-socket", "", "Workload API socket for -dev-tls-spiffe (default: SPIFFE_ENDPOINT_SOCKET env var)")
	// Dev mode's sign-in refuses these in every combination (checkDevFlags).
	// Kept, hidden, so passing one names the way out rather than "unknown
	// flag".
	for _, name := range []string{"dev-tls-require-client-cert", "dev-tls-spiffe", "dev-tls-spiffe-socket"} {
		_ = ServerCmd.Flags().MarkHidden(name)
	}
	ServerCmd.Flags().BoolVar(&flagDevPlayground, "dev-playground", false, "Start a dev server with a playground: an identity provider, a protected bank and scenarios to try Warden with (implies -dev)")
	ServerCmd.Flags().StringVar(&flagDevPlaygroundASAddr, "dev-playground-as-addr", playground.DefaultASAddr, "Address the playground's identity provider and authorization server listen on")
	ServerCmd.Flags().StringVar(&flagDevPlaygroundBankAddr, "dev-playground-bank-addr", playground.DefaultBankAddr, "Address the playground's bank listens on")
}

// hintUnreachable gives a network error of the server's a hint of its own: the
// CLI's is that of a client, which doesn't reach the server. A listener that
// can't open is another matter, which its error says.
func hintUnreachable(err error) error {
	var netErr net.Error
	var opErr *net.OpError
	if !errors.As(err, &netErr) || errors.As(err, &opErr) && opErr.Op == "listen" {
		return err
	}
	return helpers.WithHint(err, "Check that this machine reaches what the server's config names: a custodian, a seal, the storage")
}

func run(cmd *cobra.Command, args []string) error {
	// The playground is a dev server with fixtures.
	if flagDevPlayground {
		flagDev = true
	}

	// Validate flag combinations
	if cmd.Flags().Changed("dev-root-token") {
		return checkDevFlags(devFlags{rootTokenSet: true})
	}
	if flagDev && configPath != "" {
		return fmt.Errorf("-config cannot be used with -dev (dev mode always uses inmem storage)")
	}
	if flagDev && configDir != "" {
		return fmt.Errorf("-config-dir cannot be used with -dev (dev mode always uses inmem storage)")
	}
	if configPath != "" && configDir != "" {
		return fmt.Errorf("-config and -config-dir are mutually exclusive")
	}

	devListenAddr, err := resolveDevListenAddress(flagDev, flagDevListenAddress, os.Getenv(envDevListenAddress))
	if err != nil {
		return err
	}

	if err := validateDevTLSGenFlags(flagDev, flagDevTLSCertDir, flagDevTLSSANs, flagDevTLSCertFile, flagDevTLSKeyFile); err != nil {
		return err
	}

	// Infer -dev-tls from explicit cert file flags and the generated-cert flags
	if flagDevTLSCertFile != "" || flagDevTLSKeyFile != "" || flagDevTLSCACertFile != "" ||
		flagDevTLSCertDir != "" || len(flagDevTLSSANs) > 0 {
		flagDevTLS = true
	}

	// Validate dev-tls flags require -dev
	if flagDevTLS && !flagDev {
		return fmt.Errorf("-dev-tls can only be used with -dev")
	}
	if flagDevTLSRequireClientCert && !flagDev {
		return fmt.Errorf("-dev-tls-require-client-cert can only be used with -dev")
	}

	// Validate cert and key must be provided together
	if (flagDevTLSCertFile != "") != (flagDevTLSKeyFile != "") {
		return fmt.Errorf("-dev-tls-cert-file and -dev-tls-key-file must be provided together")
	}

	// Validate require-client-cert needs a CA cert
	if flagDevTLSRequireClientCert && flagDevTLSCACertFile == "" {
		return fmt.Errorf("-dev-tls-require-client-cert requires -dev-tls-ca-cert-file")
	}

	// SPIFFE dev TLS: a socket implies the flag; both require -dev and are
	// mutually exclusive with the file-based dev-TLS flags.
	resolvedSpiffe, err := resolveDevSpiffeTLS(flagDev, flagDevTLSSpiffe, flagDevTLSSpiffeSocket, flagDevTLS, flagDevTLSCertFile, flagDevTLSKeyFile, flagDevTLSCACertFile)
	if err != nil {
		return err
	}
	flagDevTLSSpiffe = resolvedSpiffe

	if err := checkPlaygroundFlags(flagDevPlayground,
		cmd.Flags().Changed("dev-playground-as-addr") || cmd.Flags().Changed("dev-playground-bank-addr")); err != nil {
		return err
	}
	if err := checkDevFlags(devFlags{
		dev:               flagDev,
		spiffe:            flagDevTLSSpiffe,
		requireClientCert: flagDevTLSRequireClientCert,
		clientCAFile:      flagDevTLSCACertFile,
		listenAddr:        cmp.Or(devListenAddr, config.DevConfig().Listeners[0].Address),
		tls:               flagDevTLS,
	}); err != nil {
		return err
	}

	// Load configuration: dev mode builds defaults, otherwise requires config file or dir
	var conf *config.Config
	switch {
	case flagDev:
		conf = config.DevConfig()
		if devListenAddr != "" {
			conf.Listeners[0].Address = devListenAddr
		}
	case configDir != "":
		var err error
		conf, err = config.LoadConfigDirWithLogger(configDir, config.StderrWarner{})
		if err != nil {
			return fmt.Errorf("failed to load config dir: %w", err)
		}
	case configPath != "":
		if _, err := os.Stat(configPath); os.IsNotExist(err) {
			return fmt.Errorf("config file not found: %s", configPath)
		}
		var err error
		conf, err = config.LoadConfigWithLogger(configPath, config.StderrWarner{})
		if err != nil {
			return fmt.Errorf("failed to load config: %w", err)
		}
	default:
		return fmt.Errorf("a config file path or config dir is required. Use -c/-config or -config-dir")
	}

	if flagValidateConfig {
		return validateConfig(conf, cmd.OutOrStdout())
	}

	// Configure TLS for dev mode
	var devTLSCertDir string
	if flagDevTLS {
		certFile, keyFile := flagDevTLSCertFile, flagDevTLSKeyFile
		if certFile == "" && keyFile == "" {
			// Auto-generate self-signed certificate
			var err error
			certFile, keyFile, devTLSCertDir, err = generateDevTLSCert(flagDevTLSCertDir,
				devListenSANs(conf.Listeners[0].Address, flagDevTLSSANs))
			if err != nil {
				return fmt.Errorf("failed to generate dev TLS certificate: %w", err)
			}
			// Only a temp dir is removed: a -dev-tls-cert-dir is kept so the
			// certificate stays trustable from outside the process.
			if flagDevTLSCertDir == "" {
				defer func() {
					if devTLSCertDir != "" {
						os.RemoveAll(devTLSCertDir)
					}
				}()
			}
		}
		conf.Listeners[0].TLSDisable = false
		conf.Listeners[0].TLSCertFile = certFile
		conf.Listeners[0].TLSKeyFile = keyFile
		if flagDevTLSCACertFile != "" {
			conf.Listeners[0].TLSClientCAFile = flagDevTLSCACertFile
			requireClientCert := flagDevTLSRequireClientCert
			conf.Listeners[0].TLSRequireClientCert = &requireClientCert
		}
	}

	// Dev mode declares its bootstrap block in code: people sign in at the
	// identity provider it serves on the dev listener, and no root token is
	// minted. The block goes through the same preflight and apply as one read
	// from a file. Under TLS, the oidc mounts trust the listener's certificate.
	var devCA string
	if flagDev {
		var err error
		if devCA, err = devListenerCA(conf.Listeners[0]); err != nil {
			return err
		}
		conf.Bootstrap = devBootstrapBlock(devIdPIssuer(conf.Listeners[0]), devCA)
	}

	// The playground's fixtures start before the core, which serves its sys/dev
	// paths from them; the bootstrap that wires Warden to them runs after unseal.
	var pg *playground.Playground
	if flagDevPlayground {
		var err error
		pg, err = startPlayground(conf.Listeners[0], devCA)
		if err != nil {
			return err
		}
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = pg.Close(shutdownCtx)
			_ = os.RemoveAll(filepath.Dir(pg.AuditPath()))
		}()
	}

	// construct the logger with gate closed during initialization
	logger := buildGatedLogger(conf)

	infoKeys := make([]string, 0, 10)
	info := make(map[string]string)
	info["log level"] = conf.LogLevel
	infoKeys = append(infoKeys, "log level")
	info["log file"] = conf.LogFile
	infoKeys = append(infoKeys, "log file")
	info["log format"] = conf.LogFormat
	infoKeys = append(infoKeys, "log format")
	info["log rotate max files"] = fmt.Sprintf("%d", conf.LogRotateMaxFiles)
	infoKeys = append(infoKeys, "log rotate max files")
	info["log rotate max size"] = fmt.Sprintf("%d", conf.LogRotateMegabytes)
	infoKeys = append(infoKeys, "log rotate max size")
	info["log rotation period"] = fmt.Sprintf("%d", conf.LogRotationPeriod)
	infoKeys = append(infoKeys, "log rotation period")

	// returns a slice of env vars formatted as "key=value"
	envVars := os.Environ()
	var envVarKeys []string
	for _, v := range envVars {
		splitEnvVars := strings.Split(v, "=")
		envVarKeys = append(envVarKeys, splitEnvVars[0])
	}

	sort.Strings(envVarKeys)

	key := "environment variables"
	info[key] = strings.Join(envVarKeys, ", ")
	infoKeys = append(infoKeys, key)

	// Before the seal and the storage, which sign in with a badge: a custodian
	// that can't work stops the start before either is touched.
	badges, err := buildBadges(conf, logger.WithSystem("badge"))
	if err != nil {
		return err
	}
	warnings, err := badges.Check(cmd.Context())
	for _, msg := range append(badgeWarnings(conf, badges), warnings...) {
		logger.Warn(msg)
	}
	if err != nil {
		return err
	}
	// Deferred before the storage's and the seals' own, so it runs after them:
	// they may use a badge until they are closed.
	defer badges.Forget()
	// The signer's signs in when the node becomes active: a standby holds no
	// token for it.
	warnings, err = badges.SignIn(cmd.Context(), kindSeal, kindStorage)
	for _, msg := range warnings {
		logger.Warn(msg)
	}
	if err != nil {
		return err
	}
	infoKeys = append(infoKeys, badgeInfo(badges, info)...)

	// The signer's token is read when a node becomes active, so a later edit
	// of its file is picked up; it must resolve on every node at start, as
	// the seals' references do, or a standby missing it fails only once it
	// takes over.
	if conf.Signer != nil {
		if _, err := conf.Signer.ResolvedToken(); err != nil {
			return err
		}
	}

	// The seal blocks as written: setSeal adds the Shamir seal a config with
	// none implies.
	writtenSeals := slices.Clone(conf.Seals)
	barrierSeal, barrierWrapper, unwrapSeal, seals, sealConfigError, err := setSeal(cmd.Context(), conf, badges, logger, &infoKeys, info)
	// Check error here
	if err != nil {
		return fmt.Errorf("failed to set seal: %w", err)
	}
	// Before the bootstrap preflight, which reads the barrier seal's type.
	if barrierSeal == nil {
		return fmt.Errorf("could not create barrier seal! Most likely proper Seal configuration information was not set, but no error was generated")
	}
	if msg := shamirDeprecation(writtenSeals, barrierSeal.BarrierType() == wardenseal.WrapperTypeShamir); msg != "" {
		logger.Warn(msg)
	}
	for _, msg := range staticSecretWarnings(conf) {
		logger.Warn(msg)
	}

	// The bootstrap block is checked against the seal just built, before
	// storage is touched or a listener starts. The active node applies the
	// block as checked: its non-sensitive references resolved, once.
	var bootstrap *config.BootstrapBlock
	if conf.Bootstrap != nil {
		pf := preflightBootstrap(conf, barrierSeal.BarrierType() == wardenseal.WrapperTypeShamir, false, flagDev)
		for _, f := range pf.Findings {
			if f.Warning {
				logger.Warn(f.String())
			}
		}
		if err := pf.Err(); err != nil {
			return err
		}
		bootstrap = pf.Checked
	}

	// craft the storage
	storage, err := buildStorage(conf, badges, logger)
	if err != nil {
		return fmt.Errorf("failed to construct the storage: %w", err)
	}
	// Deferred first, so it runs last, once the core and the seals are done
	// with it, and however the server stops.
	defer closeStorage(storage, cmd.OutOrStdout())

	for _, seal := range seals {
		// There is always one nil seal. We need to skip it so we don't start an empty Finalize-Seal-Shamir
		// section.
		if seal == nil {
			continue
		}
		seal := seal // capture range variable
		// Ensure that the seal finalizer is called, even if using verify-only
		defer func(seal *core.Seal) {
			err = (*seal).Finalize(context.Background())
			if err != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "error finalizing seals: %v\n", err)
			}
		}(&seal)
	}

	// prepare a secure random reader for core
	// TODO : improve this, because it uses rand.Reader
	secureRandomReader, err := configutil.CreateSecureRandomReaderFunc(barrierWrapper)
	if err != nil {
		return fmt.Errorf("failed to create the secure random reader: %w", err)
	}

	// Validate HA configuration: cluster_addr and api_addr are required
	// when the storage backend supports HA and clustering is not disabled.
	if ha, ok := storage.(phy.HABackend); ok && ha.HAEnabled() && !conf.DisableClustering {
		if conf.APIAddr == "" {
			return fmt.Errorf("api_addr is required when HA is enabled")
		}
		if conf.ClusterAddr == "" {
			return fmt.Errorf("cluster_addr is required when HA is enabled")
		}
	}

	coreConfig := createCoreConfig(logger, conf, storage, barrierSeal, unwrapSeal, secureRandomReader)
	if pg != nil {
		coreConfig.DevPlayground = pg
	}
	coreConfig.Bootstrap = bootstrap
	coreConfig.Badges = badges
	if s := conf.Signer; s != nil && s.Badge != "" {
		if coreConfig.SignerSession, err = lookupToken(badges, s.Badge, kindSigner, s.Type); err != nil {
			return err
		}
	}

	newCore, newCoreError := core.NewCore(&coreConfig)
	if newCoreError != nil {
		if core.IsFatalError(newCoreError) {
			return fmt.Errorf("error initializing core: %w", newCoreError)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "A non-fatal error occurred during initialization. Please check the logs for more information: %v\n", newCoreError)
	}

	// Compile server information for output later
	info["storage"] = conf.Storage.Type
	infoKeys = append(infoKeys, "storage")

	// Surface the OIDC issuer external signer (never the token) so an operator can
	// confirm the signer stanza was loaded and the issuer key will live in the KMS.
	if conf.Signer != nil {
		prefix := conf.Signer.KeyNamePrefix
		if prefix == "" {
			prefix = "warden-oidc"
		}
		info["oidc signer"] = fmt.Sprintf("%s (mount: %s, key_prefix: %s)",
			conf.Signer.Type, conf.Signer.MountPath, prefix)
		infoKeys = append(infoKeys, "oidc signer")
	}

	if conf.APIAddr != "" {
		info["api address"] = conf.APIAddr
		infoKeys = append(infoKeys, "api address")
	}
	if coreConfig.HAPhysical != nil {
		info["HA enabled"] = "true"
		infoKeys = append(infoKeys, "HA enabled")
	} else {
		info["HA enabled"] = "false"
		infoKeys = append(infoKeys, "HA enabled")
	}

	// Create HTTP handler from core
	httpHandler := wardenhttp.Handler(&wardenhttp.HandlerProperties{
		Core:                 newCore,
		Logger:               logger,
		Version:              buildVersion,
		ClusterTLSConfigFunc: newCore.ClusterTLSConfig,
		ForwardingTimeout:    newCore.ClusterConfig().ForwardingTimeout,
	})

	// Build SPIFFE serving sources for any listener that requests one. Sources
	// are process-scoped (alive regardless of seal state, since the API listener
	// serves the unseal endpoint) and shared across listeners that use the same
	// Workload API socket. Fails closed if a configured socket is unreachable.
	spiffeSources, closeSpiffeSources, err := buildSpiffeSources(cmd.Context(), conf)
	if err != nil {
		return err
	}
	defer closeSpiffeSources()

	// Dev mode serves its identity provider on the dev listener, beside the
	// API, which it opens once it has started; production builds no such route.
	apiHandler := httpHandler
	var devHandler *devMux
	if flagDev {
		if devHandler, err = newDevMux(httpHandler, conf.Listeners[0]); err != nil {
			return err
		}
		apiHandler = devHandler
		info["dev identity provider"] = devIdPIssuer(conf.Listeners[0])
		infoKeys = append(infoKeys, "dev identity provider")
	}

	// init the listeners
	lns, err := initListeners(apiHandler, httpHandler, newCore, conf, logger, &infoKeys, &info, spiffeSources)
	if err != nil {
		// Error already logged in initListeners
		return err
	}

	// Shutdown error tracking
	var shutdownErrs []error
	var shutdownErrsMu sync.Mutex

	// Make sure we close all listeners from this point on
	listenerCloseFunc := func() {
		fmt.Fprintf(cmd.OutOrStdout(), "Stopping all listeners\n")
		for _, ln := range lns {
			if err := ln.Stop(); err != nil {
				shutdownErrsMu.Lock()
				shutdownErrs = append(shutdownErrs, fmt.Errorf("failed to stop %s listener at %s: %w", ln.Type(), ln.Addr(), err))
				shutdownErrsMu.Unlock()
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Listener stopped successfully: type=%s, address=%s\n", ln.Type(), ln.Addr())
			}
		}
	}

	// Use sync.Once to ensure listeners are stopped exactly once, even if called
	// both via defer (on panic/error) and explicitly before core shutdown
	defer cleanupGuard.Do(listenerCloseFunc)

	sort.Strings(infoKeys)
	fmt.Fprintf(cmd.OutOrStdout(), "\n==> Warden server configuration:\n\n")

	titleCaser := cases.Title(language.English, cases.NoLower)

	for _, k := range infoKeys {
		fmt.Fprintf(cmd.OutOrStdout(), "%24s: %s\n", titleCaser.String(k), info[k])
	}

	// Attempt unsealing in a background goroutine. This is needed for a
	// cluster of several servers with auto-unseal that is not initialized yet:
	// once one server initializes the storage backend, this goroutine picks up
	// the unseal keys and unseals this instance.
	// Dev mode initializes and unseals in order instead, once its listener
	// serves (devStart).
	if !flagDev {
		go runUnseal(cmd.Context(), newCore, context.Background())
	}

	if sealConfigError != nil {
		init, err := newCore.InitializedLocally(context.Background())
		if err != nil {
			return fmt.Errorf("error checking if core is initialized: %w", err)
		}
		if init {
			return fmt.Errorf("warden is initialized but no Seal key could be loaded")
		}
	}

	// start the servers (HTTP and Database)
	// Use signal.NotifyContext to cancel on SIGINT/SIGTERM for graceful shutdown
	ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Channel to collect all listener errors
	errChan := make(chan error, len(lns))
	var listenerErrs []error
	var listenerErrsMu sync.Mutex
	totalListeners := len(lns)

	// Dev mode binds its listeners first, so a bind error stops the start and
	// the identity provider answers the first bootstrap run.
	if flagDev {
		for _, ln := range lns {
			if b, ok := ln.(interface{ Bind() error }); ok {
				if err := b.Bind(); err != nil {
					return fmt.Errorf("dev listener %s: %w", ln.Addr(), err)
				}
			}
		}
	}

	for _, ln := range lns {
		wg.Go(func() {
			if err := ln.Start(ctx); err != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "failed to start listener: %v\n", err)
				errChan <- err
			}
		})
	}

	// Dev mode starts in order, then opens the API and prints its banner,
	// before the log gate opens. A failed start stops the listeners, then the
	// core, before the deferred cleanup removes the playground's audit
	// directory, so the audit device closes its file first. A listener that
	// fails to serve stops the start; a signal ends it with no error.
	if flagDev {
		err := runDevStart(ctx, errChan, func(ctx context.Context) error { return devStart(ctx, newCore, pg) })
		if err != nil {
			cancel()
			cleanupGuard.Do(listenerCloseFunc)
			wg.Wait()
			_ = newCore.Shutdown()
			logger.OpenGate()
			if errors.Is(err, errDevInterrupted) {
				fmt.Fprintf(cmd.OutOrStdout(), "Warden shutdown triggered\n")
				return nil
			}
			return err
		}
		devHandler.ready.Store(true)
		scheme := "http"
		if !conf.Listeners[0].TLSDisable {
			scheme = "https"
		}
		printDevBanner(cmd.OutOrStdout(), conf.Listeners[0].Address, scheme, devTLSCertDir)
		if pg != nil {
			printPlaygroundBanner(cmd.OutOrStdout(), pg, devClientAddr(scheme, conf.Listeners[0].Address))
		}
	}

	fmt.Fprintf(cmd.OutOrStdout(), "\n==> Warden server started! Log data will stream in below:\n")
	logger.OpenGate()

	// Write out the PID to the file now that server has successfully started

	// Notify systemd that the server is ready (if applicable)

	// Wait for shutdown
	shutdownTriggered := false

	for !shutdownTriggered {
		select {
		case err := <-errChan:
			// Aggregate listener errors
			listenerErrsMu.Lock()
			listenerErrs = append(listenerErrs, err)
			failedCount := len(listenerErrs)
			listenerErrsMu.Unlock()

			fmt.Fprintf(cmd.OutOrStdout(), "Listener error occurred: failed_count=%d, total_listeners=%d\n", failedCount, totalListeners)

			// Only trigger shutdown if ALL listeners have failed
			if failedCount >= totalListeners {
				fmt.Fprintf(cmd.OutOrStdout(), "All listeners have failed, triggering shutdown: failed_count=%d\n", failedCount)
				shutdownTriggered = true
				cancel()
			}
		case <-ctx.Done():
			fmt.Fprintf(cmd.OutOrStdout(), "Warden shutdown triggered\n")
			shutdownTriggered = true
			cancel()
		}
	}

	// Notify systemd that the server is shutting down

	// Stop the listeners so that we don't process further client requests
	cleanupGuard.Do(listenerCloseFunc)

	// Wait for all listener goroutines to finish and collect any remaining errors
	wg.Wait()

	// Collect any remaining errors from errChan (non-blocking)
	close(errChan)
	for err := range errChan {
		listenerErrsMu.Lock()
		listenerErrs = append(listenerErrs, err)
		listenerErrsMu.Unlock()
	}

	// Log aggregated listener errors if any
	if len(listenerErrs) > 0 {
		aggregatedErr := errors.Join(listenerErrs...)
		fmt.Fprintf(cmd.OutOrStdout(), "Listener errors occurred during runtime: %v, error_count=%d\n", aggregatedErr, len(listenerErrs))
	}

	// Shutdown the core
	if err := newCore.Shutdown(); err != nil {
		fmt.Fprintf(cmd.OutOrStdout(), "core shutdown failed: %v\n", err)
		shutdownErrsMu.Lock()
		shutdownErrs = append(shutdownErrs, fmt.Errorf("core shutdown failed: %w", err))
		shutdownErrsMu.Unlock()
	}

	// Report aggregated shutdown errors
	if len(shutdownErrs) > 0 {
		aggregatedShutdownErr := errors.Join(shutdownErrs...)
		fmt.Fprintf(cmd.OutOrStdout(), "Shutdown completed with errors: %v, error_count=%d\n", aggregatedShutdownErr, len(shutdownErrs))
		return aggregatedShutdownErr
	}

	fmt.Fprintf(cmd.OutOrStdout(), "Server shutdown completed successfully\n")
	return nil
}

func buildGatedLogger(config *config.Config) *log.GatedLogger {
	logConfig := &log.Config{
		Level:     log.ParseLogLevel(config.LogLevel),
		Subsystem: subsystemCore,
		FileConfig: &log.FileConfig{
			Filename:   config.LogFile,
			MaxSize:    config.LogRotateMegabytes,
			MaxAge:     config.LogRotationPeriod,
			MaxBackups: config.LogRotateMaxFiles,
		},
		Format:  log.ParseOutPutFormat(config.LogFormat),
		Outputs: []io.Writer{os.Stdout},
	}

	gateConfig := log.GatedWriterConfig{
		Underlying:    os.Stdout,
		InitialState:  log.GateClosed,
		MaxBufferSize: 10 * 1024 * 1024, // 10MB buffer for initialization logs
	}

	gatedLogger, _ := log.NewGatedLogger(logConfig, gateConfig)

	return gatedLogger
}

// buildBadges builds the custodians conf declares, and their badges, and checks
// each block that names one. It does no I/O: -validate-config calls it too,
// with no logger. The error joins every finding.
func buildBadges(conf *config.Config, logger *log.GatedLogger) (*badge.Set, error) {
	var uses []badge.Use
	var errs []error
	use := func(kind, typ, name string, at hcl.Range, replaced []string) {
		if name == "" {
			return
		}
		c := badgeConsumer(kind, typ)
		uses = append(uses, badge.Use{Consumer: c, Badge: name, DefRange: at})
		if len(replaced) > 0 {
			errs = append(errs, fmt.Errorf("%s: %s: %s can't be set beside badge: the custodian says how to reach the server and signs in to it",
				at, c, strings.Join(replaced, ", ")))
		}
	}
	if s := conf.Storage; s != nil {
		use(kindStorage, s.Type, s.Badge, s.DefRange, nil)
	}
	for _, s := range effectiveSeals(conf) {
		use(kindSeal, s.Type, s.Badge, s.DefRange, s.ReplacedByBadge())
	}
	if s := conf.Signer; s != nil {
		use(kindSigner, s.Type, s.Badge, s.DefRange, s.ReplacedByBadge())
	}
	badges, err := badge.NewSet(conf.Custodians, uses, custodianTypes, badge.Options{Log: logger})
	if err != nil {
		errs = append(joinedErrors(err), errs...)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return badges, nil
}

// tokenBadge is a badge of type token.
type tokenBadge interface {
	badge.Badge
	badge.TokenSession
}

// lookupToken returns the token badge named name for the consumer of that kind
// and type, or nil when name is empty.
func lookupToken(badges *badge.Set, name, kind, typ string) (tokenBadge, error) {
	if name == "" {
		return nil, nil
	}
	b, err := badges.Lookup(name, badgeConsumer(kind, typ))
	if err != nil {
		return nil, err
	}
	return b.(tokenBadge), nil
}

// badgeConsumer is the block of the config of that kind and type, as a
// consumer of a badge.
func badgeConsumer(kind, typ string) badge.Consumer {
	return badge.Consumer{Kind: kind, Type: typ, Takes: badgeConsumers[kind+"."+typ]}
}

// badgeWarnings returns the warnings of badges, given the badge types that
// the config's own blocks take, and those of the blocks that name one.
func badgeWarnings(conf *config.Config, badges *badge.Set) []string {
	var inConfig []badge.Type
	for _, types := range badgeConsumers {
		inConfig = append(inConfig, types...)
	}
	warnings := badges.Warnings(inConfig)
	if s := conf.Storage; s != nil && s.Badge != "" && s.MaxIdleConnections == 0 {
		warnings = append(warnings, fmt.Sprintf(
			"%s: storage %q: max_idle_connections is not set, so 2 connections are kept open; a new one may need the custodian, and a larger pool rides out its outage",
			s.DefRange, s.Type))
	}
	return warnings
}

// badgeInfo adds a banner line for each custodian and each of its badges to
// info, and returns their keys.
func badgeInfo(badges *badge.Set, info map[string]string) []string {
	var keys []string
	add := func(key, value string) {
		info[key] = value
		keys = append(keys, key)
	}
	for _, d := range badges.Describe() {
		key := "custodian " + d.Type
		add(key, d.Custodian)
		for i, b := range d.Badges {
			add(fmt.Sprintf("%s badge %d", key, i+1), b)
		}
	}
	return keys
}

// joinedErrors returns the errors that err joins, or err alone.
func joinedErrors(err error) []error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return joined.Unwrap()
	}
	return []error{err}
}

// preflightBootstrap checks conf's bootstrap block against the registered
// auth methods, the config's listeners and audit devices, and the seal.
// validateOnly is -validate-config, where a reference that doesn't resolve is
// a warning; dev is dev mode's own block.
func preflightBootstrap(conf *config.Config, sealShamir, validateOnly, dev bool) *core.BootstrapPreflight {
	return core.PreflightBootstrap(core.BootstrapPreflightInput{
		Block:        conf.Bootstrap,
		Methods:      describeAuthMethods(),
		Listeners:    conf.Listeners,
		Audits:       len(conf.Audits),
		SealShamir:   sealShamir,
		ValidateOnly: validateOnly,
		Dev:          dev,
	})
}

// describeAuthMethods returns the description of every registered auth
// method, by type: what preflight checks a block against, and what the run
// reads to tell a method's secrets and stored config.
func describeAuthMethods() map[string]authhelper.Description {
	methods := make(map[string]authhelper.Description, len(authMethodDescriptions))
	for typ, describe := range authMethodDescriptions {
		methods[typ] = describe()
	}
	return methods
}

// configSealShamir reports whether the barrier seal setSeal would build from
// conf is Shamir, without building it, through the same two rules setSeal
// follows: the seals with the default added, and each seal's type.
// -validate-config reads it; a real start reads the seal it built.
func configSealShamir(conf *config.Config) bool {
	barrier := ""
	for _, s := range effectiveSeals(conf) {
		if !s.IsDisabled() {
			barrier = s.Type
		}
	}
	return barrier == wardenseal.WrapperTypeShamir.String()
}

// shamirDeprecation is the warning a start and -validate-config give when the
// barrier seal is Shamir, which is deprecated, and "" otherwise. seals are the
// config's seal blocks as written: with none, the warning says so, since the
// release that removes Shamir refuses a config without one.
func shamirDeprecation(seals []config.KMS, shamir bool) string {
	switch {
	case !shamir:
		return ""
	case len(seals) == 0:
		return "no seal block: the server uses the Shamir seal, which is deprecated; " +
			"the next release refuses to start without a seal block. Declare an auto-unseal seal"
	default:
		return "the Shamir seal is deprecated and goes in the next release. Declare an auto-unseal seal"
	}
}

// staticSecretWarnings are the warnings a start and -validate-config give, but
// under keyless_enforcement_level "off", for each static secret that the
// storage, a transit seal or the signer signs in with and a badge would replace.
// They say where it is, never what it is. No level refuses the start.
func staticSecretWarnings(conf *config.Config) []string {
	if conf.KeylessEnforcementLevel == string(core.KeylessEnforcementOff) {
		return nil
	}
	var warnings []string
	warn := func(rng hcl.Range, kind, typ, secret, in string, takes badge.Type) {
		if in != "" {
			warnings = append(warnings, fmt.Sprintf(
				`%s: %s %q signs in with the static %s that %q holds; %s takes its place (keyless_enforcement_level = "off" silences this)`,
				rng, kind, typ, secret, in, badge.ABadge(takes)))
		}
	}
	if s := conf.Storage; s != nil && s.Type == "postgres" && s.Badge == "" {
		// What doesn't resolve is reported where it is resolved for use.
		if storageConfig, err := s.ResolvedConfig(); err == nil {
			warn(s.DefRange, kindStorage, s.Type, "password", physPostgresql.PasswordIn(storageConfig), badge.TypeDatabase)
		}
	}
	for _, s := range effectiveSeals(conf) {
		if s.Type == "transit" && s.Badge == "" {
			warn(s.DefRange, kindSeal, s.Type, "token",
				transitTokenIn(s.Token, transit.EnvTransitWrapperToken, transit.EnvVaultTransitSealToken), badge.TypeToken)
		}
	}
	if s := conf.Signer; s != nil && s.Badge == "" {
		warn(s.DefRange, kindSigner, s.Type, "token", transitTokenIn(s.Token), badge.TypeToken)
	}
	return warnings
}

// transitTokenIn says where the token is that a transit client signs in with,
// "" when it has none. token is the block's own; the variables in overrides come
// before it, and those that every client of the server reads after it.
func transitTokenIn(token string, overrides ...string) string {
	for _, name := range overrides {
		if os.Getenv(name) != "" {
			return name
		}
	}
	if token != "" {
		return "token"
	}
	// The first that is set decides, even when it is empty.
	for _, name := range []string{"BAO_TOKEN", "VAULT_TOKEN"} {
		if value, ok := os.LookupEnv(name); ok {
			if value == "" {
				return ""
			}
			return name
		}
	}
	return ""
}

// withDefaultSeal returns seals with the Shamir seal a config implies added:
// none, or only a disabled one, which is a migration to Shamir whose
// destination wasn't written.
func withDefaultSeal(seals []config.KMS) []config.KMS {
	if len(seals) == 0 || (len(seals) == 1 && seals[0].IsDisabled()) {
		seals = append(seals, config.KMS{Type: wardenseal.WrapperTypeShamir.String()})
	}
	return seals
}

// effectiveSeals returns conf's seals as setSeal builds them: with the default
// added, each of its effective type. conf is left as it is.
func effectiveSeals(conf *config.Config) []config.KMS {
	seals := withDefaultSeal(slices.Clone(conf.Seals))
	types := make([]string, len(seals))
	for i, s := range seals {
		types[i] = effectiveSealType(seals, s)
	}
	for i := range seals {
		seals[i].Type = types[i]
	}
	return seals
}

// effectiveSealType is the type s is built as: WARDEN_SEAL_TYPE overrides
// every seal's type, unless the first seal is disabled (a migration).
func effectiveSealType(seals []config.KMS, s config.KMS) string {
	if !seals[0].IsDisabled() {
		if v := wardenapi.ReadWardenVariable("WARDEN_SEAL_TYPE"); v != "" {
			return v
		}
	}
	return s.Type
}

// validateConfig is -validate-config: it checks conf, its custodians and their
// badges, the references of its storage, seals and signer, and its bootstrap
// block, prints every finding once, and fails on an error.
// It builds nothing: no storage, no seal, no listener. A reference that
// doesn't resolve here is a warning, as in the block: CI holds no secret.
func validateConfig(conf *config.Config, out io.Writer) error {
	errs := 0
	// A reference that resolves to nothing, to another reference, or names a
	// relative path is wrong wherever it is checked; one that doesn't resolve
	// here may resolve where the server runs.
	checkReference := func(err error) {
		switch {
		case err == nil:
		case config.ReferenceWrongEverywhere(err):
			errs++
			fmt.Fprintf(out, "error: %v\n", err)
		default:
			fmt.Fprintf(out, "warning: %v; it is resolved at start\n", err)
		}
	}
	badges, err := buildBadges(conf, nil)
	if err != nil {
		for _, e := range joinedErrors(err) {
			errs++
			fmt.Fprintf(out, "error: %v\n", e)
		}
	} else {
		warnings, err := badges.Check(context.Background())
		for _, msg := range append(badgeWarnings(conf, badges), warnings...) {
			fmt.Fprintf(out, "warning: %s\n", msg)
		}
		// What a custodian signs in with is on the server, not in CI.
		if err != nil {
			for _, e := range joinedErrors(err) {
				fmt.Fprintf(out, "warning: %v; it is checked again at start\n", e)
			}
		}
	}
	if conf.Storage != nil {
		storageConfig, err := conf.Storage.ResolvedConfig()
		checkReference(err)
		if err == nil && conf.Storage.Type == "postgres" && conf.Storage.Badge != "" {
			if err := physPostgresql.CheckLoginURL(storageConfig); err != nil {
				errs++
				fmt.Fprintf(out, "error: %s: storage \"postgres\": %v\n", conf.Storage.DefRange, err)
			}
		}
	}
	// Each seal as a start builds it: its effective type picks the fields
	// resolved.
	for _, s := range effectiveSeals(conf) {
		_, err := s.ResolvedConfig()
		checkReference(err)
	}
	if conf.Signer != nil {
		_, err := conf.Signer.ResolvedToken()
		checkReference(err)
	}
	if msg := shamirDeprecation(conf.Seals, configSealShamir(conf)); msg != "" {
		fmt.Fprintf(out, "warning: %s\n", msg)
	}
	for _, msg := range staticSecretWarnings(conf) {
		fmt.Fprintf(out, "warning: %s\n", msg)
	}
	if conf.Bootstrap != nil {
		pf := preflightBootstrap(conf, configSealShamir(conf), true, false)
		for _, f := range pf.Findings {
			fmt.Fprintln(out, f.String())
			if !f.Warning {
				errs++
			}
		}
	}
	if errs > 0 {
		return fmt.Errorf("the config is not valid: %d errors, printed above", errs)
	}
	fmt.Fprintln(out, "the config is valid")
	return nil
}

// buildStorage builds the storage config declares. badges, which may be nil
// when the storage names none, holds the badge it signs in with.
func buildStorage(config *config.Config, badges *badge.Set, logger *log.GatedLogger) (phy.Backend, error) {
	// Ensure that a storage is provided
	if config.Storage == nil {
		return nil, errors.New("a storage backend must be specified")
	}

	factory, exists := storageBackends[config.Storage.Type]
	if !exists {
		return nil, fmt.Errorf("unknown storage type %s", config.Storage.Type)
	}

	// Resolved before the backend is built: a reference that doesn't resolve
	// stops the start before any connection.
	storageConfig, err := config.Storage.ResolvedConfig()
	if err != nil {
		return nil, err
	}

	var opts physical.Options
	if config.Storage.Badge != "" {
		b, err := badges.Lookup(config.Storage.Badge, badgeConsumer(kindStorage, config.Storage.Type))
		if err != nil {
			return nil, err
		}
		opts.Login = databaseLogin(b.(badge.DatabaseLogin))
	}

	hclogLogger := log.NewHCLogAdapter(logger.WithSubsystem("storage." + config.Storage.Type))

	storage, err := factory(storageConfig, hclogLogger, opts)

	if err != nil {
		return nil, fmt.Errorf("error initializing storage of type %s: %w", config.Storage.Type, err)
	}

	// The core loads and persists its mount tables in transactions. Refused
	// here, rather than at the first unseal.
	if _, ok := storage.(phy.TransactionalBackend); !ok {
		return nil, fmt.Errorf("storage of type %s does not support transactions", config.Storage.Type)
	}

	return storage, nil
}

// databaseLogin gives a storage the logins of b: a storage knows nothing of
// badges.
func databaseLogin(b badge.DatabaseLogin) func(context.Context, *physical.Login) (physical.Login, error) {
	return func(ctx context.Context, refused *physical.Login) (physical.Login, error) {
		if refused == nil {
			login, err := b.Login(ctx)
			return physical.Login(login), err
		}
		login, err := b.LoginRefused(ctx, badge.Login(*refused))
		return physical.Login(login), err
	}
}

// closeStorage closes a storage that can be: it holds a directory's lock, or
// connections.
func closeStorage(storage phy.Backend, out io.Writer) {
	closer, ok := storage.(io.Closer)
	if !ok {
		return
	}
	if err := closer.Close(); err != nil {
		fmt.Fprintf(out, "failed to close the storage: %v\n", err)
	}
}

// initListeners builds the configured API listeners, serving apiHandler, and
// the cluster listener, serving clusterHandler.
func initListeners(apiHandler, clusterHandler http.Handler, c *core.Core, conf *config.Config, logger *log.GatedLogger, infoKeys *[]string, info *map[string]string, spiffeSources map[string]*spiffetls.Source) ([]listener.Listener, error) {
	lns := make([]listener.Listener, 0, len(conf.Listeners)+1)

	for _, lnConfig := range conf.Listeners {
		switch lnConfig.Type {
		case listenerTypeTCP, listenerTypeUnix:
			readTimeout, writeTimeout, idleTimeout := lnConfig.HTTPTimeouts()
			apiCfg := api.ApiListenerConfig{
				Logger:                       logger.WithSystem(subsystemListener),
				Address:                      lnConfig.Address,
				TLSDisable:                   lnConfig.TLSDisable,
				TrustedProxies:               lnConfig.TrustedProxies,
				TrustedProxyClientCertHeader: lnConfig.TrustedProxyClientCertHeader,
				TrustedProxyClientCertFormat: lnConfig.TrustedProxyClientCertFormat,
				ReadTimeout:                  readTimeout,
				WriteTimeout:                 writeTimeout,
				IdleTimeout:                  idleTimeout,
			}

			typeLabel := lnConfig.Type
			if lnConfig.TLSSPIFFE {
				// SPIFFE serving identity: source the cert from the Workload API
				// and request (capture, but never verify) the client cert so the
				// SPIFFE/cert auth method can authenticate the peer.
				src := spiffeSources[lnConfig.TLSSPIFFESocket]
				if src == nil {
					return nil, fmt.Errorf("internal error: missing SPIFFE source for listener %s", lnConfig.Address)
				}
				apiCfg.TLSConfig = spiffetls.BuildServerTLSConfig(src, true)
				typeLabel = lnConfig.Type + " (spiffe)"
			} else {
				apiCfg.TLSCertFile = lnConfig.TLSCertFile
				apiCfg.TLSKeyFile = lnConfig.TLSKeyFile
				apiCfg.TLSClientCAFile = lnConfig.TLSClientCAFile
				apiCfg.TLSRequireClientCert = lnConfig.TLSRequireClientCert
			}

			ln, err := api.NewApiListener(apiCfg, apiHandler)
			if err != nil {
				return nil, fmt.Errorf("error initializing listener of type %s: %s", lnConfig.Type, err)
			}
			lns = append(lns, ln)

			infoKey := fmt.Sprintf("listener %d", len(lns))
			(*info)[infoKey] = fmt.Sprintf("%s (addr: %q)", typeLabel, lnConfig.Address)
			if len(lnConfig.TrustedProxies) > 0 {
				(*info)[infoKey] = fmt.Sprintf("%s (addr: %q, proxy client cert header: %s)",
					typeLabel, lnConfig.Address, ln.ProxyClientCertHeader())
			}
			*infoKeys = append(*infoKeys, infoKey)
		default:
			return nil, fmt.Errorf("unknown listener type: %s", lnConfig.Type)
		}
	}

	// Start a dedicated cluster listener when cluster_addr is configured.
	// This listener uses auto-generated mTLS certificates from the Core's
	// cluster identity for securing inter-node request forwarding.
	if conf.ClusterAddr != "" {
		clusterAddr, err := parseListenAddress(conf.ClusterAddr)
		if err != nil {
			return nil, fmt.Errorf("error parsing cluster_addr %q: %w", conf.ClusterAddr, err)
		}

		cc := c.ClusterConfig()
		clusterLn, err := clusterlistener.NewClusterListener(clusterlistener.ClusterListenerConfig{
			Logger:        logger.WithSystem("cluster"),
			Address:       clusterAddr,
			Handler:       clusterHandler,
			TLSConfigFunc: c.ClusterTLSConfig,
			ReadTimeout:   cc.ClusterListenerReadTimeout,
			WriteTimeout:  cc.ClusterListenerWriteTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("error initializing cluster listener: %w", err)
		}
		lns = append(lns, clusterLn)

		(*info)["cluster address"] = conf.ClusterAddr
		*infoKeys = append(*infoKeys, "cluster address")
		(*info)["cluster listener"] = clusterAddr + " (mTLS auto)"
		*infoKeys = append(*infoKeys, "cluster listener")
	}

	return lns, nil
}

// resolveDevSpiffeTLS validates the -dev-tls-spiffe flag combination and returns
// whether SPIFFE serving is enabled for dev mode. Supplying a socket implies the
// flag; either requires -dev and is mutually exclusive with the file-based
// dev-TLS flags.
func resolveDevSpiffeTLS(dev, spiffe bool, spiffeSocket string, devTLS bool, certFile, keyFile, caFile string) (bool, error) {
	if spiffeSocket != "" {
		spiffe = true
	}
	if !spiffe {
		return false, nil
	}
	if !dev {
		return false, fmt.Errorf("-dev-tls-spiffe can only be used with -dev")
	}
	if devTLS || certFile != "" || keyFile != "" || caFile != "" {
		return false, fmt.Errorf("-dev-tls-spiffe is mutually exclusive with -dev-tls and the -dev-tls-cert-file/-key-file/-ca-cert-file/-cert-dir/-san flags")
	}
	return true, nil
}

// envDevListenAddress sets the dev listener address when -dev-listen-address
// is not given. The container image sets it to all interfaces so a dev server
// is reachable through a published port.
const envDevListenAddress = "WARDEN_DEV_LISTEN_ADDRESS"

// resolveDevListenAddress returns the address the dev listener binds: the
// -dev-listen-address flag, else the env var, else "" to keep the loopback
// default. The env var is ignored outside dev mode, so an image that sets it
// still runs from a config file; the flag outside dev mode is an error.
func resolveDevListenAddress(dev bool, flagAddr, envAddr string) (string, error) {
	if flagAddr != "" && !dev {
		return "", fmt.Errorf("-dev-listen-address can only be used with -dev")
	}
	if !dev {
		return "", nil
	}
	addr, source := flagAddr, "-dev-listen-address"
	if addr == "" {
		addr, source = envAddr, envDevListenAddress
	}
	if addr == "" {
		return "", nil
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid %s %q: %w", source, addr, err)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("invalid %s %q: port must be a number between 1 and 65535", source, addr)
	}
	return addr, nil
}

// buildSpiffeSources constructs one SPIFFE Workload API source per distinct
// socket used by a tls_spiffe listener, sharing a source across listeners on the
// same socket. When several listeners share a socket, the largest configured
// startup timeout wins. It returns the sources keyed by socket and a close func
// that tears them all down; on any error it closes whatever was built and
// returns the error (fail closed). The returned map is nil-safe to index.
func buildSpiffeSources(ctx context.Context, conf *config.Config) (map[string]*spiffetls.Source, func(), error) {
	sources := make(map[string]*spiffetls.Source)
	closeAll := func() {
		for _, s := range sources {
			_ = s.Close()
		}
	}

	// Resolve the (max) startup timeout per distinct socket.
	timeouts := make(map[string]time.Duration)
	for _, ln := range conf.Listeners {
		if !ln.TLSSPIFFE {
			continue
		}
		d := spiffetls.DefaultStartupTimeout
		if ln.TLSSPIFFEStartupTimeout != "" {
			// Already validated to parse as a positive duration in config.
			if parsed, err := time.ParseDuration(ln.TLSSPIFFEStartupTimeout); err == nil && parsed > 0 {
				d = parsed
			}
		}
		if cur, ok := timeouts[ln.TLSSPIFFESocket]; !ok || d > cur {
			timeouts[ln.TLSSPIFFESocket] = d
		}
	}

	for socket, timeout := range timeouts {
		src, err := spiffetls.NewSource(ctx, socket, timeout)
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("error initializing SPIFFE serving identity: %w", err)
		}
		sources[socket] = src
	}
	return sources, closeAll, nil
}

// parseListenAddress extracts the host:port from a URL string.
// e.g., "https://127.0.0.1:8401" → "127.0.0.1:8401"
func parseListenAddress(addr string) (string, error) {
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil {
			return "", err
		}
		return u.Host, nil
	}
	return addr, nil
}

// setSeal return barrierSeal, barrierWrapper, unwrapSeal, and all the created seals from the configs so we can close them in run
// The two errors are the sealConfigError and the regular error
// badges, which may be nil when no seal names one, holds the badges they sign
// in with.
func setSeal(ctx context.Context, conf *config.Config, badges *badge.Set, logger *log.GatedLogger, infoKeys *[]string, info map[string]string) (core.Seal, wrapping.Wrapper, core.Seal, []core.Seal, error, error) {
	var barrierSeal core.Seal
	var unwrapSeal core.Seal

	var sealConfigError error
	var wrapper wrapping.Wrapper
	var barrierWrapper wrapping.Wrapper
	if flagDev {
		var err error
		access, _ := core.NewTestSeal(nil)
		barrierSeal, err = core.NewAutoSeal(access)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		return barrierSeal, nil, nil, nil, nil, nil
	}

	// No seal, or only a disabled one: the Shamir seal it implies.
	conf.Seals = withDefaultSeal(conf.Seals)
	createdSeals := make([]core.Seal, len(conf.Seals))
	for _, configSeal := range conf.Seals {
		sealType := effectiveSealType(conf.Seals, configSeal)
		configSeal.Type = sealType

		var seal core.Seal
		sealLogger := logger.WithSystem(fmt.Sprintf("seal.%s", sealType))
		defaultSeal := core.NewDefaultSeal(wardenseal.NewAccess(aead.NewWrapper()))
		var sealInfoKeys []string
		sealInfoMap := map[string]string{}
		b, err := lookupToken(badges, configSeal.Badge, kindSeal, sealType)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		wrapper, sealConfigError = configutil.ConfigureWrapper(ctx, &configSeal, b, &sealInfoKeys, &sealInfoMap, sealLogger)
		if sealConfigError != nil {
			if !errwrap.ContainsType(sealConfigError, new(logical.KeyNotFoundError)) {
				return barrierSeal, barrierWrapper, unwrapSeal, createdSeals, sealConfigError, fmt.Errorf(
					"Error parsing Seal configuration: %w", sealConfigError)
			}
		}
		if wrapper == nil {
			seal = defaultSeal
		} else {
			var err error
			seal, err = core.NewAutoSeal(wardenseal.NewAccess(wrapper))
			if err != nil {
				return nil, nil, nil, nil, nil, err
			}
		}
		infoPrefix := ""
		if configSeal.IsDisabled() {
			unwrapSeal = seal
			infoPrefix = "Old "
		} else {
			barrierSeal = seal
			barrierWrapper = wrapper
		}
		for _, k := range sealInfoKeys {
			*infoKeys = append(*infoKeys, infoPrefix+k)
			info[infoPrefix+k] = sealInfoMap[k]
		}
		createdSeals = append(createdSeals, seal)
	}
	return barrierSeal, barrierWrapper, unwrapSeal, createdSeals, sealConfigError, nil
}

func createCoreConfig(logger *log.GatedLogger, conf *config.Config, backend phy.Backend, barrierSeal, unwrapSeal core.Seal, secureRandomReader io.Reader,
) core.CoreConfig {
	// Detect HA capability from the physical backend
	var haPhysical phy.HABackend
	if ha, ok := backend.(phy.HABackend); ok && ha.HAEnabled() {
		haPhysical = ha
	}

	// ClusterAddr is required when HA is enabled (validated in run()).
	// When HA is not enabled, it may be empty — setupCluster handles
	// that case by skipping cluster TLS setup.
	clusterAddr := conf.ClusterAddr

	coreConfig := &core.CoreConfig{
		RawConfig:               conf,
		Physical:                backend,
		RedirectAddr:            conf.APIAddr,
		ClusterAddr:             clusterAddr,
		StorageType:             conf.Storage.Type,
		HAPhysical:              haPhysical,
		Seal:                    barrierSeal,
		UnwrapSeal:              unwrapSeal,
		AuditDevices:            auditDevices,
		DeclarativeAuditDevices: auditConfigToMountEntries(conf.Audits),
		Providers:               providers,
		ProviderSkills:          providerSkills,
		AuthMethods:             authMethods,
		AuthMethodDescriptions:  describeAuthMethods(),
		Logger:                  logger,
		SecureRandomReader:      secureRandomReader,
	}
	return *coreConfig
}

// auditConfigToMountEntries translates HCL audit blocks into the MountEntry
// shape Core operates on. Accessor, namespace, and per-device defaults
// (HMAC salt) are filled in by Core.loadAudits — this function only does
// the mechanical translation.
func auditConfigToMountEntries(blocks []config.AuditBlock) []*core.MountEntry {
	if len(blocks) == 0 {
		return nil
	}
	out := make([]*core.MountEntry, 0, len(blocks))
	for i := range blocks {
		b := &blocks[i]
		out = append(out, &core.MountEntry{
			Type:        b.Type,
			Path:        b.Path,
			Description: b.Description,
			Config:      b.Config(),
			Declarative: true,
		})
	}
	return out
}

// runUnseal unseals c from its stored key, retrying every 5 s. A server whose
// config holds a bootstrap block also initializes uninitialized storage,
// with no root token, and treats every error as "try again on the next
// pass": nothing else would ever initialize it.
func runUnseal(cmdContext context.Context, c *core.Core, ctx context.Context) {
	var autoInit *core.AutoInit
	if c.BootstrapConfigured() {
		autoInit = c.NewAutoInit()
	}
	for {
		var err error
		if autoInit != nil {
			err = autoInit.Pass(ctx)
		} else {
			err = c.UnsealWithStoredKeys(ctx)
		}
		if err == nil {
			return
		}

		if autoInit == nil && core.IsFatalError(err) {
			c.Logger().Error("error unsealing core",
				log.Err(err),
			)
			return
		}
		c.Logger().Warn("failed to unseal core",
			log.Err(err),
		)

		timer := time.NewTimer(5 * time.Second)
		select {
		case <-cmdContext.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
