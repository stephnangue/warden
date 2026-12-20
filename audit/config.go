package audit

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

type FileDeviceConfig struct {
	// Sink params
	Path        string `json:"file_path" default:"warden_audit.log"`
	RotateSize  int64  `json:"rotate_size" default:"1048576000"`
	RotateDaily bool   `json:"rotate_daily" default:"true"`
	MaxBackups  int    `json:"max_backups" default:"5"`

	// Device params
	Enabled bool   `json:"enabled" default:"true"`
	Format  string `json:"format" default:"json"`
	Prefix  string `json:"prefix,omitempty"`

	// Performance options
	BufferSize  int           `json:"buffer_size" default:"100"`
	FlushPeriod time.Duration `json:"flush_period" default:"5s"`

	Mode string `json:"file_mode" default:"0600"`

	// Salting options
	HMACKey    string   `json:"hmac_key,omitempty"`
	SaltFields []string `json:"salt_fields,omitempty"`

	// Omission options
	OmitFields []string `json:"omit_fields,omitempty"`

	SkipTest bool `json:"skip_test" default:"false"`

	// unknownFieldPaths describes the operator's salt and omit paths that name
	// no field, left out of SaltFields and OmitFields.
	unknownFieldPaths []string
}

// Configuration validation limits
const (
	MinBufferSize  = 1
	MaxBufferSize  = 100000
	MinFlushPeriod = 100 * time.Millisecond
	MaxFlushPeriod = 1 * time.Hour
	MinRotateSize  = 0                        // 0 means no size-based rotation
	MaxRotateSize  = 100 * 1024 * 1024 * 1024 // 100GB
	MinMaxBackups  = 1
	MaxMaxBackups  = 1000
)

// defaultSaltFields are salted on every device, whatever its salt_fields
// says: an operator's list adds to them and can never remove one. They cover
// every secret Warden issues (access keys, tokens, passwords), and the claims
// of the JWTs it signs that no field of the entry holds: projected metadata
// and user claims, whose values are the operator's and the IdP's to keep.
var defaultSaltFields = []string{"response.credential.data", "assertion.claims"}

func mapToFileDeviceConfig(data map[string]any) (*FileDeviceConfig, error) {
	// Set defaults first. The salt and omit lists are not pre-filled: an
	// operator's list would replace them.
	config := FileDeviceConfig{
		Path:        "warden_audit.log",
		RotateSize:  104857600, // 100MB (more reasonable default)
		RotateDaily: true,
		MaxBackups:  5,
		Enabled:     true,
		Format:      "json",
		BufferSize:  100,
		FlushPeriod: 5 * time.Second,
		Mode:        "0600",
		SkipTest:    false,
	}

	jsonData, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal map: %w", err)
	}

	// Unmarshal JSON to struct
	if err := json.Unmarshal(jsonData, &config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal to FileDeviceConfig: %w", err)
	}

	// The operator's paths are checked before the floor is merged in, so a
	// path it would absorb (a misspelt key under response.credential.data) is
	// still reported. Nothing is omitted by default: request and response
	// headers and bodies are not fields of an entry.
	salt, unknownSalt := knownFieldPaths(config.SaltFields, true, "salt_fields")
	omit, unknownOmit := knownFieldPaths(config.OmitFields, false, "omit_fields")
	config.unknownFieldPaths = append(unknownSalt, unknownOmit...)
	config.SaltFields = fieldPaths(defaultSaltFields, salt)
	config.OmitFields = fieldPaths(nil, omit)

	// Validate configuration
	if err := config.Validate(); err != nil {
		return nil, err
	}

	return &config, nil
}

// fieldPaths returns a new list holding floor, then the operator's paths in
// their order, each once and empty ones dropped. It never appends to floor,
// which is shared by every device being created.
//
// A path below another listed path is kept. It used to be dropped from the
// salt paths, when a value was hashed once for each path that reached it:
// response.credential.data.secret_key under the floor's
// response.credential.data gave a hash that matched nothing. A value is
// salted once now, whatever reaches it. And "below" was read off the text of
// the path, which says nothing for the inputs of a condition: their keys are
// dotted, so inputs.agent.metadata.env is not below inputs.agent, it is
// another key, and dropping it left its value in clear.
func fieldPaths(floor, operator []string) []string {
	// Sized from the operator's list alone: no arithmetic on a length that
	// comes from configuration; the floor is a path or two.
	out := make([]string, 0, len(operator))
	for _, list := range [2][]string{floor, operator} {
		for _, p := range list {
			if p != "" && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// knownFieldPaths keeps the paths that name a field an entry records, and
// describes each one left out. A path that matched nothing used to be ignored
// without a word, leaving a value its operator believed hashed or dropped in
// clear.
func knownFieldPaths(paths []string, salt bool, option string) (known, unknown []string) {
	known = make([]string, 0, len(paths))
	for _, p := range paths {
		if err := checkFieldPath(salt, p); err != nil {
			unknown = append(unknown, fmt.Sprintf("%s %q: %v", option, p, err))
			continue
		}
		known = append(known, p)
	}
	return known, unknown
}

// Validate checks the configuration for invalid values
func (c *FileDeviceConfig) Validate() error {
	// Validate file path is provided
	if c.Path == "" {
		return fmt.Errorf("file_path is required")
	}

	// Validate buffer size
	if c.BufferSize < MinBufferSize || c.BufferSize > MaxBufferSize {
		return fmt.Errorf("buffer_size must be between %d and %d, got %d", MinBufferSize, MaxBufferSize, c.BufferSize)
	}

	// Validate flush period
	if c.FlushPeriod < MinFlushPeriod || c.FlushPeriod > MaxFlushPeriod {
		return fmt.Errorf("flush_period must be between %v and %v, got %v", MinFlushPeriod, MaxFlushPeriod, c.FlushPeriod)
	}

	// Validate rotate size
	if c.RotateSize < MinRotateSize || c.RotateSize > MaxRotateSize {
		return fmt.Errorf("rotate_size must be between %d and %d, got %d", MinRotateSize, MaxRotateSize, c.RotateSize)
	}

	// Validate max backups
	if c.MaxBackups < MinMaxBackups || c.MaxBackups > MaxMaxBackups {
		return fmt.Errorf("max_backups must be between %d and %d, got %d", MinMaxBackups, MaxMaxBackups, c.MaxBackups)
	}

	// Validate file mode format (must be valid octal)
	if c.Mode != "" {
		for _, ch := range c.Mode {
			if ch < '0' || ch > '7' {
				return fmt.Errorf("file_mode must be a valid octal string (e.g., '0600'), got '%s'", c.Mode)
			}
		}
	}

	// Validate format
	if c.Format != "json" {
		return fmt.Errorf("only 'json' format is supported, got '%s'", c.Format)
	}

	return nil
}
