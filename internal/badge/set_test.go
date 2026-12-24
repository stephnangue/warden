package badge

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/config"
)

// fakeType is a custodian type that issues the types in it.
type fakeType []Type

func (f fakeType) Issues() []Type { return f }

func (f fakeType) NewCustodian(attrs map[string]string, _ Options) (Custodian, error) {
	if attrs["address"] == "bad" {
		return nil, errors.New("address: not a URL")
	}
	return fakeCustodian{checkErr: attrs["check"], warning: attrs["warn"]}, nil
}

type fakeCustodian struct{ checkErr, warning string }

func (f fakeCustodian) Describe() string { return "https://vault.example.com" }

func (f fakeCustodian) Check(context.Context) (warnings []string, err error) {
	if f.warning != "" {
		warnings = append(warnings, f.warning)
	}
	if f.checkErr != "" {
		err = errors.New(f.checkErr)
	}
	return warnings, err
}

func (f fakeCustodian) NewBadge(typ Type, name string, attrs map[string]string) (Badge, error) {
	if attrs["auth_role"] == "" {
		return nil, errors.New("auth_role is required")
	}
	if attrs["yields"] == "nothing" {
		return bareBadge{typ: typ, name: name}, nil
	}
	return fakeBadge{bareBadge: bareBadge{typ: typ, name: name}}, nil
}

// bareBadge yields nothing.
type bareBadge struct {
	typ  Type
	name string
}

func (b bareBadge) Type() Type   { return b.typ }
func (b bareBadge) Name() string { return b.name }
func (b bareBadge) Forget()      { forgotten.Store(b.name, true) }

func (b bareBadge) Describe() string { return "auth role: " + b.name }

func (b bareBadge) SignIn(context.Context) ([]string, error) {
	if strings.HasPrefix(b.name, "refused-") {
		return nil, fmt.Errorf("badge %q: sign-in failed", b.name)
	}
	return []string{"signed in"}, nil
}

// forgotten holds the names of the badges forgotten.
var forgotten sync.Map

// fakeBadge has the methods of every type's interface, which no test here
// calls.
type fakeBadge struct {
	bareBadge
	TokenSession
	DatabaseLogin
	KVEntry
	AWSCredentials
	GCPToken
	AzureClientSecret
}

var (
	fakeTypes = map[string]CustodianType{
		"vault": fakeType{TypeToken, TypeDatabase, TypeKV},
		"other": fakeType{TypeAWS},
	}

	storage   = Consumer{Kind: "storage", Type: "postgres", Takes: []Type{TypeDatabase}}
	seal      = Consumer{Kind: "seal", Type: "transit", Takes: []Type{TypeToken}}
	signer    = Consumer{Kind: "signer", Type: "transit", Takes: []Type{TypeToken}}
	publisher = Consumer{Kind: "publisher", Type: "s3", Takes: []Type{TypeAWS, TypeKV}}
)

// at is the position of line in the config.
func at(line int) hcl.Range {
	pos := hcl.Pos{Line: line, Column: 1}
	return hcl.Range{Filename: "warden.hcl", Start: pos, End: pos}
}

func badgeBlock(line int, typ Type, name string) config.BadgeBlock {
	return config.BadgeBlock{Type: string(typ), Name: name, Attrs: map[string]string{"auth_role": name}, DefRange: at(line)}
}

func custodianBlock(line int, typ string, badges ...config.BadgeBlock) config.CustodianBlock {
	return config.CustodianBlock{Type: typ, Badges: badges, DefRange: at(line)}
}

func use(line int, c Consumer, name string) Use {
	return Use{Consumer: c, Badge: name, DefRange: at(line)}
}

// Each consumer gets the badge it names, and no other consumer does.
func TestSet_Lookup(t *testing.T) {
	blocks := []config.CustodianBlock{
		custodianBlock(1, "vault",
			badgeBlock(2, TypeDatabase, "warden-storage"),
			badgeBlock(3, TypeToken, "warden-seal"),
			badgeBlock(4, TypeKV, "warden-jwks")),
		custodianBlock(6, "other", badgeBlock(7, TypeAWS, "warden-bucket")),
	}
	s, err := NewSet(blocks, []Use{use(10, storage, "warden-storage"), use(20, seal, "warden-seal")}, fakeTypes, Options{})
	require.NoError(t, err)

	b, err := s.Lookup("warden-storage", storage)
	require.NoError(t, err)
	assert.Equal(t, fakeBadge{bareBadge: bareBadge{typ: TypeDatabase, name: "warden-storage"}}, b)
	_, err = s.Lookup("warden-seal", seal)
	require.NoError(t, err)

	// A consumer outside the config may name a badge that no use names, of
	// any type it takes, whichever custodian issues it.
	for _, name := range []string{"warden-jwks", "warden-bucket"} {
		b, err = s.Lookup(name, publisher)
		require.NoError(t, err)
		assert.Equal(t, name, b.Name())
	}

	for _, tc := range []struct {
		name string
		c    Consumer
		want string
	}{
		{"nope", seal, `seal "transit": no badge named "nope" in this server's config; declared: warden-bucket, warden-jwks, warden-seal, warden-storage`},
		{"warden-storage", publisher, `publisher "s3": badge "warden-storage" is a database badge; this publisher takes an aws or a kv badge`},
		{"warden-seal", signer, `signer "transit": badge "warden-seal" is already named by seal "transit" at warden.hcl:20,1-1; a badge has one consumer`},
	} {
		b, err := s.Lookup(tc.name, tc.c)
		assert.EqualError(t, err, tc.want)
		assert.Nil(t, b)
	}

	// A consumer outside the config that takes a type the config's own do is
	// still kept off a badge one of them names.
	greedy := Consumer{Kind: "publisher", Type: "http", Takes: []Type{TypeToken}}
	_, err = s.Lookup("warden-seal", greedy)
	assert.ErrorContains(t, err, "a badge has one consumer")

	s, err = NewSet(nil, nil, nil, Options{})
	require.NoError(t, err)
	_, err = s.Lookup("x", seal)
	assert.EqualError(t, err, `seal "transit": no badge named "x" in this server's config; declared: none`)
}

// What is wrong in a custodian or a badge is an error that says where.
func TestNewSet_Blocks(t *testing.T) {
	noRole := badgeBlock(2, TypeToken, "x")
	noRole.Attrs = nil
	bare := badgeBlock(2, TypeToken, "x")
	bare.Attrs["yields"] = "nothing"
	bareDatabase := badgeBlock(2, TypeDatabase, "x")
	bareDatabase.Attrs["yields"] = "nothing"
	bareKV := badgeBlock(2, TypeKV, "x")
	bareKV.Attrs["yields"] = "nothing"
	for typ, what := range map[Type]string{TypeAWS: "an aws", TypeGCP: "a gcp", TypeAzure: "an azure"} {
		bare := badgeBlock(2, typ, "x")
		bare.Attrs["yields"] = "nothing"
		_, err := NewSet([]config.CustodianBlock{custodianBlock(1, "clouds", bare)}, nil, map[string]CustodianType{"clouds": fakeType{TypeAWS, TypeGCP, TypeAzure}}, Options{})
		assert.EqualError(t, err, fmt.Sprintf(`warden.hcl:2,1-1: custodian "clouds": badge %q "x": internal: badge.bareBadge doesn't yield what %s badge does`, typ, what))
	}
	badAddress := custodianBlock(1, "vault")
	badAddress.Attrs = map[string]string{"address": "bad"}
	for name, tc := range map[string]struct {
		block config.CustodianBlock
		want  string
	}{
		"an unknown type":  {custodianBlock(1, "valut"), `warden.hcl:1,1-1: custodian "valut": unknown custodian type; this release has: other, vault`},
		"a reserved type":  {custodianBlock(1, "gcp"), `warden.hcl:1,1-1: custodian "gcp": this custodian type is reserved for a later release; this release has: other, vault`},
		"its attributes":   {badAddress, `warden.hcl:1,1-1: custodian "vault": address: not a URL`},
		"an unknown badge": {custodianBlock(1, "vault", badgeBlock(2, "tokn", "x")), `warden.hcl:2,1-1: custodian "vault": badge "tokn" "x": unknown badge type; this custodian issues a token, a database or a kv badge`},
		"a badge it doesn't issue": {custodianBlock(1, "vault", badgeBlock(2, TypeAWS, "x")),
			`warden.hcl:2,1-1: custodian "vault": badge "aws" "x": this custodian issues no badge of that type; it issues a token, a database or a kv badge`},
		"a badge that yields nothing": {custodianBlock(1, "vault", bare),
			`warden.hcl:2,1-1: custodian "vault": badge "token" "x": internal: badge.bareBadge doesn't yield what a token badge does`},
		"a database badge that yields nothing": {custodianBlock(1, "vault", bareDatabase),
			`warden.hcl:2,1-1: custodian "vault": badge "database" "x": internal: badge.bareBadge doesn't yield what a database badge does`},
		"a kv badge that yields nothing": {custodianBlock(1, "vault", bareKV),
			`warden.hcl:2,1-1: custodian "vault": badge "kv" "x": internal: badge.bareBadge doesn't yield what a kv badge does`},
		"a badge's attributes": {custodianBlock(1, "vault", noRole), `warden.hcl:2,1-1: custodian "vault": badge "token" "x": auth_role is required`},
	} {
		s, err := NewSet([]config.CustodianBlock{tc.block}, nil, fakeTypes, Options{})
		assert.EqualError(t, err, tc.want, name)
		assert.Nil(t, s, name)
	}

	_, err := NewSet([]config.CustodianBlock{custodianBlock(1, "vault")}, nil, nil, Options{})
	assert.ErrorContains(t, err, "unknown custodian type; this release has none")

	// Every finding, in one pass; the uses wait for the badges to be right.
	_, err = NewSet([]config.CustodianBlock{
		custodianBlock(1, "vault", noRole, badgeBlock(3, TypeAWS, "y")),
		custodianBlock(5, "gcp"),
	}, []Use{use(9, seal, "x")}, fakeTypes, Options{})
	var joined interface{ Unwrap() []error }
	require.ErrorAs(t, err, &joined)
	assert.Len(t, joined.Unwrap(), 3)
}

// Each use names a declared badge of a type its consumer takes, and a badge
// has one consumer.
func TestNewSet_Uses(t *testing.T) {
	blocks := []config.CustodianBlock{custodianBlock(1, "vault",
		badgeBlock(2, TypeToken, "warden-seal"),
		badgeBlock(3, TypeDatabase, "warden-storage"))}

	_, err := NewSet(blocks, []Use{
		use(10, storage, "warden-seal"),
		use(20, seal, "warden-seal"),
		use(30, signer, "warden-seal"),
		use(40, signer, "nope"),
		use(50, Consumer{Kind: "storage", Type: "inmem"}, "warden-storage"),
	}, fakeTypes, Options{})
	assert.EqualError(t, err, `warden.hcl:10,1-1: storage "postgres": badge "warden-seal" is a token badge; this storage takes a database badge
warden.hcl:30,1-1: signer "transit": badge "warden-seal" is already named by seal "transit" at warden.hcl:20,1-1; a badge has one consumer
warden.hcl:40,1-1: signer "transit": no badge named "nope" in this server's config; declared: warden-seal, warden-storage
warden.hcl:50,1-1: storage "inmem" takes no badge`)

	// The two seal blocks of a migration are one consumer.
	_, err = NewSet(blocks, []Use{use(20, seal, "warden-seal"), use(25, seal, "warden-seal")}, fakeTypes, Options{})
	require.NoError(t, err)
}

func TestSet_Warnings(t *testing.T) {
	s, err := NewSet([]config.CustodianBlock{
		custodianBlock(1, "vault",
			badgeBlock(2, TypeToken, "warden-seal"),
			badgeBlock(3, TypeToken, "warden-signer"),
			badgeBlock(4, TypeKV, "warden-jwks")),
		custodianBlock(6, "other"),
	}, []Use{use(20, seal, "warden-seal")}, fakeTypes, Options{})
	require.NoError(t, err)

	unnamed := `warden.hcl:3,1-1: custodian "vault": badge "token" "warden-signer": nothing names it`
	noBadge := `warden.hcl:6,1-1: custodian "other": it holds no badge, so nothing signs in through it`
	assert.Equal(t, []string{unnamed, noBadge}, s.Warnings([]Type{TypeToken, TypeDatabase}),
		"the kv badge may be named by a consumer the config doesn't show")
	assert.Equal(t, []string{noBadge}, s.Warnings(nil))
}

func TestSet_Check(t *testing.T) {
	blocks := []config.CustodianBlock{custodianBlock(1, "vault"), custodianBlock(3, "other")}
	s, err := NewSet(blocks, nil, fakeTypes, Options{})
	require.NoError(t, err)
	warnings, err := s.Check(t.Context())
	require.NoError(t, err)
	assert.Empty(t, warnings)

	for i := range blocks {
		blocks[i].Attrs = map[string]string{"check": fmt.Sprintf("no token file %d", i)}
	}
	blocks[1].Attrs["warn"] = "its key lives long"
	s, err = NewSet(blocks, nil, fakeTypes, Options{})
	require.NoError(t, err)
	warnings, err = s.Check(t.Context())
	assert.EqualError(t, err,
		"warden.hcl:1,1-1: custodian \"vault\": no token file 0\nwarden.hcl:3,1-1: custodian \"other\": no token file 1")
	assert.Equal(t, []string{`warden.hcl:3,1-1: custodian "other": its key lives long`}, warnings)
}

// Only the badges of the kinds asked for sign in, and each finding says which.
func TestSet_SignIn(t *testing.T) {
	s, err := NewSet([]config.CustodianBlock{custodianBlock(1, "vault",
		badgeBlock(2, TypeDatabase, "warden-storage"),
		badgeBlock(3, TypeToken, "refused-seal"),
		badgeBlock(4, TypeKV, "refused-jwks"))},
		[]Use{use(10, storage, "warden-storage"), use(20, seal, "refused-seal")}, fakeTypes, Options{})
	require.NoError(t, err)

	want := []string{`warden.hcl:2,1-1: custodian "vault": badge "database" "warden-storage": signed in`}
	warnings, err := s.SignIn(t.Context(), "storage")
	require.NoError(t, err)
	assert.Equal(t, want, warnings)

	warnings, err = s.SignIn(t.Context(), "storage", "seal")
	assert.EqualError(t, err, `badge "refused-seal": sign-in failed`, "a badge no use names isn't signed in with")
	assert.Equal(t, want, warnings)
}

func TestSet_Describe(t *testing.T) {
	s, err := NewSet([]config.CustodianBlock{
		custodianBlock(1, "vault", badgeBlock(2, TypeDatabase, "warden-storage"), badgeBlock(3, TypeKV, "warden-jwks")),
		custodianBlock(5, "other"),
	}, []Use{use(10, storage, "warden-storage")}, fakeTypes, Options{})
	require.NoError(t, err)
	assert.Equal(t, []Description{
		{Type: "vault", Custodian: "https://vault.example.com", Badges: []string{
			`database "warden-storage" (auth role: warden-storage, used by: storage "postgres")`,
			`kv "warden-jwks" (auth role: warden-jwks, used by: nothing in this config)`,
		}},
		{Type: "other", Custodian: "https://vault.example.com"},
	}, s.Describe())
}

// Whatever prints what a badge yields leaves its secrets out.
func TestYields_PrintNoSecret(t *testing.T) {
	login := Login{User: "warden", Password: "s3cret"}
	keys := AWSKeys{AccessKeyID: "warden", SecretAccessKey: "s3cret", SessionToken: "s3cret"}
	secret := AzureSecret{ClientID: "warden", ClientSecret: "s3cret"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, value := range []any{login, &login, keys, &keys, secret, &secret} {
			printed := fmt.Sprintf(verb, value)
			assert.NotContains(t, printed, "s3cret", verb)
			assert.Contains(t, printed, "warden", verb)
		}
	}
}

func TestSet_Forget(t *testing.T) {
	s, err := NewSet([]config.CustodianBlock{
		custodianBlock(1, "vault", badgeBlock(2, TypeToken, "forget-a"), badgeBlock(3, TypeKV, "forget-b")),
		custodianBlock(5, "other", badgeBlock(6, TypeAWS, "forget-c")),
	}, nil, fakeTypes, Options{})
	require.NoError(t, err)
	s.Forget()
	for _, name := range []string{"forget-a", "forget-b", "forget-c"} {
		_, ok := forgotten.Load(name)
		assert.True(t, ok, name)
	}
}

// The set hands out badges only: with a custodian, a consumer could make
// itself any badge.
func TestSet_HandsOutNoCustodian(t *testing.T) {
	custodian := reflect.TypeFor[Custodian]()
	set := reflect.TypeFor[*Set]()
	for i := range set.NumMethod() {
		m := set.Method(i)
		for j := range m.Type.NumOut() {
			out := m.Type.Out(j)
			assert.False(t, out == custodian || out.Implements(custodian), "%s returns a custodian", m.Name)
		}
	}
	for i := range set.Elem().NumField() {
		assert.False(t, set.Elem().Field(i).IsExported(), set.Elem().Field(i).Name)
	}
}
