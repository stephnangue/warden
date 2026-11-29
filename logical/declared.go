package logical

import (
	"slices"
	"time"
)

// DeclaredMark is the mark the server's bootstrap block leaves on an object it
// wrote: the object is as the block last left it. It sits beside the object's
// Declarative flag, which alone says whether the block owns the object now:
//
//	Declarative  Declared                the object is
//	true         set                     owned
//	true         nil (auth mounts only)  owned, to be configured again
//	false        set, with ReleasedAt    released, and untouched since
//	false        nil                     an API object
//
// The first write through the API to a released object removes the mark: the
// block never takes that object back. Neither the flag nor the mark is part of
// an object's content hash, and a read shows the flag alone.
type DeclaredMark struct {
	// Hash is the hash of the declaration the block last applied.
	Hash string `json:"hash"`

	// Salt keys ConfigDigest and SecretsHMAC: 32 random bytes drawn when the
	// mark is first written. Auth mounts only.
	Salt []byte `json:"salt,omitempty"`

	// ConfigDigest is HMAC-SHA256, keyed with Salt, over the bytes of the auth
	// mount's stored config entry; SecretsHMAC is the same over the resolved
	// values of its references, in field order. Auth mounts only.
	ConfigDigest string `json:"config_digest,omitempty"`
	SecretsHMAC  string `json:"secrets_hmac,omitempty"`

	// ReleasedAt is when the block stopped declaring the object, zero while it
	// owns it.
	ReleasedAt time.Time `json:"released_at,omitzero"`
}

// Clone returns a copy of m that shares nothing with it, or nil for nil.
func (m *DeclaredMark) Clone() *DeclaredMark {
	if m == nil {
		return nil
	}
	out := *m
	out.Salt = slices.Clone(m.Salt)
	return &out
}
