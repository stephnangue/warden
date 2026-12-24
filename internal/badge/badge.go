// Package badge is how the server signs in to what it runs on (its storage,
// its seal, its signer, its publishers) without a stored secret.
//
// A custodian is the service that keeps the server's keys and issues it
// badges; a badge is one named sign-in, for one job. Both are declared in the
// server config and nowhere else: never in storage, never through the API.
// Each custodian type is a package under this one and one line in the
// server's registry.
//
// Nothing in the credential layer may import this package, so no source, spec,
// provider or auth method can act with the server's own identity
// (guard_test.go).
package badge

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/stephnangue/warden/logger"
)

// Type is a badge's type: what its consumer gets.
type Type string

const (
	TypeToken    Type = "token"
	TypeDatabase Type = "database"
	TypeKV       Type = "kv"
	TypeAWS      Type = "aws"
	TypeGCP      Type = "gcp"
	TypeAzure    Type = "azure"
)

// allTypes are the badge types there are.
var allTypes = []Type{TypeToken, TypeDatabase, TypeKV, TypeAWS, TypeGCP, TypeAzure}

// reservedCustodians are the custodian types kept for later releases.
var reservedCustodians = []string{"aws", "gcp", "azure", "bearer"}

// CustodianType makes the custodians of one type.
type CustodianType interface {
	// Issues lists the badge types a custodian of this type issues.
	Issues() []Type

	// NewCustodian checks the custodian block's own attributes, refusing any
	// it doesn't know. It does no I/O: a check of the config calls it too.
	NewCustodian(attrs map[string]string, opts Options) (Custodian, error)
}

// Options are what the server gives every custodian it builds.
type Options struct {
	// Log may be nil: a check of the config logs nothing.
	Log *logger.GatedLogger
}

// Custodian is one custodian block, checked.
type Custodian interface {
	// Describe says in one line how the server signs in and where, for the
	// banner. It holds no secret.
	Describe() string

	// Check runs the local checks on what the server proves itself with, and
	// returns what is likely a mistake as warnings. It uses no network.
	Check(ctx context.Context) (warnings []string, err error)

	// NewBadge checks a badge block's attributes for its type, refusing any it
	// doesn't know. typ is one the custodian's type issues. It does no I/O.
	NewBadge(typ Type, name string, attrs map[string]string) (Badge, error)
}

// Badge is one named sign-in. A consumer asserts it to the interface of its
// type, which says what it yields.
type Badge interface {
	Type() Type
	Name() string

	// Describe says in a few words what the badge signs in as and obtains, for
	// the banner. It holds no secret.
	Describe() string

	// SignIn signs in and obtains once what the badge yields, to prove that it
	// works, and returns what is likely a mistake as warnings. Its error names
	// the badge.
	SignIn(ctx context.Context) (warnings []string, err error)

	// Forget drops what the badge holds, and revokes it when it can. The badge
	// signs in again at its next use.
	Forget()
}

// TokenSession is what a token badge yields: a way to call the custodian's
// server, signed in. The token stays behind it, so a consumer's client neither
// holds one nor sends it elsewhere.
type TokenSession interface {
	Address() string
	Namespace() string

	// Transport returns what the consumer's HTTP client sends its requests to
	// Address with. It signs in when it has to, gives each request the current
	// token, replaces once a token the server refuses, and follows no redirect.
	// A request whose context has ended signs in no more.
	Transport() (http.RoundTripper, error)
}

// DatabaseLogin is what a database badge yields: the user and the password of
// one database user, whose password the custodian rotates. The user never
// changes: once the custodian answers with another, both methods fail.
type DatabaseLogin interface {
	// Login returns what a new connection signs in with.
	Login(ctx context.Context) (Login, error)

	// LoginRefused reports that the database refused a login, and returns the
	// one to try instead: refused itself when there is none better.
	LoginRefused(ctx context.Context, refused Login) (Login, error)
}

// Login is a database user and its password.
type Login struct{ User, Password string }

// String leaves the password out, for whatever prints a Login.
func (l Login) String() string { return l.User }

// GoString is String, for %#v.
func (l Login) GoString() string { return l.User }

// KVEntry is what a kv badge yields: the fields of one entry of a key-value
// store. The badge holds nothing between two reads.
type KVEntry interface {
	// Entry reads the entry and returns the fields named, and no other, without
	// the space around their values. A field that is missing, empty or not text
	// is an error, which holds no value.
	Entry(ctx context.Context, fields ...string) (map[string]string, error)
}

// AWSCredentials is what an aws badge yields: a short-lived session. The badge
// asks for a new one at each call, and holds none.
type AWSCredentials interface {
	Keys(ctx context.Context) (AWSKeys, error)
}

// AWSKeys is one AWS session.
type AWSKeys struct{ AccessKeyID, SecretAccessKey, SessionToken string }

// String leaves the secrets out, for whatever prints an AWSKeys.
func (k AWSKeys) String() string { return k.AccessKeyID }

// GoString is String, for %#v.
func (k AWSKeys) GoString() string { return k.AccessKeyID }

// GCPToken is what a gcp badge yields: an access token of a service account,
// whose scopes the custodian fixes. The badge asks for one at each call, and
// holds none.
type GCPToken interface {
	// AccessToken returns a token that is valid for some time yet, and when it
	// expires.
	AccessToken(ctx context.Context) (token string, expiry time.Time, err error)
}

// AzureClientSecret is what an azure badge yields: a client secret of an
// application, new at each call, which the custodian has deleted minutes later.
// Entra ID may refuse it for up to a minute.
type AzureClientSecret interface {
	ClientSecret(ctx context.Context) (AzureSecret, error)
}

// AzureSecret is an application and one of its client secrets.
type AzureSecret struct{ ClientID, ClientSecret string }

// String leaves the secret out, for whatever prints an AzureSecret.
func (s AzureSecret) String() string { return s.ClientID }

// GoString is String, for %#v.
func (s AzureSecret) GoString() string { return s.ClientID }

// yields reports whether b implements the interface of typ, so that a consumer
// may assert it without a check.
func yields(typ Type, b Badge) bool {
	switch typ {
	case TypeToken:
		_, ok := b.(TokenSession)
		return ok
	case TypeDatabase:
		_, ok := b.(DatabaseLogin)
		return ok
	case TypeKV:
		_, ok := b.(KVEntry)
		return ok
	case TypeAWS:
		_, ok := b.(AWSCredentials)
		return ok
	case TypeGCP:
		_, ok := b.(GCPToken)
		return ok
	case TypeAzure:
		_, ok := b.(AzureClientSecret)
		return ok
	default:
		return false
	}
}

// Consumer is one of the server's own parts that signs in with a badge.
type Consumer struct {
	// Kind is the part ("storage", "seal", "signer", "publisher"), and Type
	// the type it is configured as ("postgres", "transit", "s3").
	Kind string
	Type string

	// Takes are the badge types it can use.
	Takes []Type
}

func (c Consumer) String() string { return fmt.Sprintf("%s %q", c.Kind, c.Type) }

// ABadge names a badge of one of types, for a message: "a token badge", "an aws
// or a kv badge", "a token, a database or a kv badge".
func ABadge(types ...Type) string {
	names := make([]string, len(types))
	for i, t := range types {
		article := "a"
		if t == TypeAWS || t == TypeAzure {
			article = "an"
		}
		names[i] = article + " " + string(t)
	}
	if last := len(names) - 1; last > 0 {
		names = []string{strings.Join(names[:last], ", "), names[last]}
	}
	return strings.Join(names, " or ") + " badge"
}
