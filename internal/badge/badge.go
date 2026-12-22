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
	"strings"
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
	NewCustodian(attrs map[string]string) (Custodian, error)
}

// Custodian is one custodian block, checked.
type Custodian interface {
	// Check runs the local checks on what the server proves itself with. It
	// uses no network.
	Check(ctx context.Context) error

	// NewBadge checks a badge block's attributes for its type, refusing any it
	// doesn't know. typ is one the custodian's type issues. It does no I/O.
	NewBadge(typ Type, name string, attrs map[string]string) (Badge, error)
}

// Badge is one named sign-in. A consumer asserts it to the interface of its
// type, which says what it yields.
type Badge interface {
	Type() Type
	Name() string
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

// aBadge names a badge of one of types: "a token badge", "an aws or a kv badge".
func aBadge(types ...Type) string {
	names := make([]string, len(types))
	for i, t := range types {
		article := "a"
		if t == TypeAWS || t == TypeAzure {
			article = "an"
		}
		names[i] = article + " " + string(t)
	}
	return strings.Join(names, " or ") + " badge"
}
