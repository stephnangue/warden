package physical

import (
	"context"

	log "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/physical"
)

// Factory is the factory function to create a storage.
type Factory func(config map[string]string, logger log.Logger, opts Options) (physical.Backend, error)

// Options are what the server gives a storage beside its config. The zero
// value is a storage that signs in with what its config holds.
type Options struct {
	// Login returns what the next connection to the database signs in with.
	// refused is nil, or the login the database just refused, which comes back
	// as it is when there is none better. It is safe for concurrent use.
	Login func(ctx context.Context, refused *Login) (Login, error)
}

// Login is a database user and its password.
type Login struct{ User, Password string }

// String leaves the password out, for whatever prints a Login.
func (l Login) String() string { return l.User }

// GoString is String, for %#v.
func (l Login) GoString() string { return l.User }

// WithoutOptions is the Factory of a storage that takes no options.
func WithoutOptions(create func(config map[string]string, logger log.Logger) (physical.Backend, error)) Factory {
	return func(config map[string]string, logger log.Logger, _ Options) (physical.Backend, error) {
		return create(config, logger)
	}
}
