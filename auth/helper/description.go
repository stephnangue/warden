package helper

import (
	"github.com/stephnangue/warden/framework"
)

// Description is what an auth method says about itself without a backend:
// what its config takes, which of it is secret, and what the trust rules of a
// bootstrap block read. A method's factory can't be called without a logger
// and, for some, a sealer, so the description stands apart from it.
//
// A method builds its config path from ConfigFields and returns
// SensitiveFields from its SensitiveConfigFields, so the path, the masking of
// reads and the checks of a bootstrap block can't disagree. A Description is
// built fresh by each call of the method's Description function: its maps and
// slices are the caller's.
type Description struct {
	// ConfigFields are the fields of the method's config path.
	ConfigFields map[string]*framework.FieldSchema

	// SensitiveFields are the config fields holding a secret: never read
	// back, masked in a mount's own config, and given in a bootstrap block by
	// reference only.
	SensitiveFields []string

	// StoredConfigKey is the key, in the mount's own storage, of the config
	// a config write stores.
	StoredConfigKey string

	// PeopleOnly says the method admits people only, whatever its config
	// says.
	PeopleOnly bool

	// ConfigDecidesAdmission says the config alone decides whom a mount
	// admits. A method that also reads other paths (a spiffe mount's trust
	// domains) can't be declared by a bootstrap block, which writes only
	// the config.
	ConfigDecidesAdmission bool

	// BuiltinFacts are the facts the method publishes without a mapping in
	// its config's facts.
	BuiltinFacts []string

	// TakesRawCredential says the method admits a raw credential presented
	// on a request (a bearer or a certificate), so a mount of it can be a
	// namespace's auto_auth_path.
	TakesRawCredential bool

	// ProvesKey says the method's credential can prove its holder's key: a
	// ticket bound to a key (DPoP), or a certificate from the TLS handshake.
	ProvesKey bool

	// AliasPolicy is the method's alias policy: the default alias source and
	// the sources a config may name.
	AliasPolicy AliasPolicy

	// PinFields are the config fields a mount must set before a bootstrap
	// group may trust it: those that bind its credentials to one issuer, one
	// audience and a bounded age.
	PinFields []string

	// SingleWorkloadAliases are the alias sources that name one workload,
	// not a class of them: a bootstrap group may trust a mount only when its
	// alias comes from one of them.
	SingleWorkloadAliases []string

	// ExactlyOneOf are config fields of which a mount sets exactly one, its
	// key source: with none it admits nobody, and its config write refuses
	// two.
	ExactlyOneOf []string

	// KeyChannel is how a mount learns whom to trust from a server: the
	// URLs it fetches keys or verdicts from. A bootstrap group may trust a
	// mount only when that channel is authenticated (ChannelPinningGaps).
	KeyChannel KeyChannel
}

// KeyChannel names the config fields of a mount's key channel.
type KeyChannel struct {
	// URLFields hold the URLs the method fetches keys or verdicts from.
	URLFields []string

	// SkipVerifyField, when set, is the bool field that turns off the
	// verification of those servers' certificates.
	SkipVerifyField string
}
