package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/internal/badge"
)

// kvBadges is a custodian whose badges read the entry of their own name: a kv
// badge any field, one of a cloud those that make its credential.
type kvBadges struct {
	mu      sync.Mutex
	entries map[string]map[string]string
	fail    error
	reads   int
}

func (k *kvBadges) Issues() []badge.Type {
	return []badge.Type{badge.TypeKV, badge.TypeToken, badge.TypeAWS, badge.TypeGCP, badge.TypeAzure}
}
func (k *kvBadges) NewCustodian(map[string]string, badge.Options) (badge.Custodian, error) {
	return k, nil
}
func (k *kvBadges) Describe() string                        { return "" }
func (k *kvBadges) Check(context.Context) ([]string, error) { return nil, nil }
func (k *kvBadges) NewBadge(typ badge.Type, name string, _ map[string]string) (badge.Badge, error) {
	return kvBadge{custodian: k, typ: typ, name: name}, nil
}

// set makes entry what the badge named name reads.
func (k *kvBadges) set(name string, entry map[string]string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.entries == nil {
		k.entries = map[string]map[string]string{}
	}
	k.entries[name] = entry
}

func (k *kvBadges) failWith(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.fail = err
}

func (k *kvBadges) readCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.reads
}

type kvBadge struct {
	badge.TokenSession // for the interface of a token badge; not called
	custodian          *kvBadges
	typ                badge.Type
	name               string
}

func (b kvBadge) Type() badge.Type                         { return b.typ }
func (b kvBadge) Name() string                             { return b.name }
func (b kvBadge) Describe() string                         { return "" }
func (b kvBadge) SignIn(context.Context) ([]string, error) { return nil, nil }
func (b kvBadge) Forget()                                  {}

func (b kvBadge) Entry(_ context.Context, fields ...string) (map[string]string, error) {
	b.custodian.mu.Lock()
	defer b.custodian.mu.Unlock()
	b.custodian.reads++
	if b.custodian.fail != nil {
		return nil, b.custodian.fail
	}
	out := map[string]string{}
	for _, field := range fields {
		value := b.custodian.entries[b.name][field]
		if value == "" {
			return nil, fmt.Errorf("the entry has no field %s", field)
		}
		out[field] = value
	}
	return out, nil
}

func (b kvBadge) Keys(ctx context.Context) (badge.AWSKeys, error) {
	e, err := b.Entry(ctx, "access_key_id", "secret_access_key", "session_token")
	return badge.AWSKeys{AccessKeyID: e["access_key_id"], SecretAccessKey: e["secret_access_key"], SessionToken: e["session_token"]}, err
}

func (b kvBadge) AccessToken(ctx context.Context) (string, time.Time, error) {
	e, err := b.Entry(ctx, "token")
	return e["token"], time.Now().Add(time.Hour), err
}

func (b kvBadge) ClientSecret(ctx context.Context) (badge.AzureSecret, error) {
	e, err := b.Entry(ctx, "client_id", "client_secret")
	return badge.AzureSecret{ClientID: e["client_id"], ClientSecret: e["client_secret"]}, err
}

// badgeSet is the badges of a config whose custodian is k: the kv badges named,
// or those of another type, as "<type>:<name>", and two token badges, of which
// the seal names one.
func badgeSet(t *testing.T, k *kvBadges, names ...string) BadgeSet {
	t.Helper()
	block := config.CustodianBlock{Type: "vault", Badges: []config.BadgeBlock{{Type: "token", Name: "free"}, {Type: "token", Name: "warden-seal"}}}
	for _, name := range names {
		typ := "kv"
		if before, after, ok := strings.Cut(name, ":"); ok {
			typ, name = before, after
		}
		block.Badges = append(block.Badges, config.BadgeBlock{Type: typ, Name: name})
	}
	uses := []badge.Use{{Consumer: badge.Consumer{Kind: "seal", Type: "transit", Takes: []badge.Type{badge.TypeToken}}, Badge: "warden-seal"}}
	set, err := badge.NewSet([]config.CustodianBlock{block}, uses, map[string]badge.CustodianType{"vault": k}, badge.Options{})
	require.NoError(t, err)
	return set
}

// upstream is the origin, the stores and their token endpoints in one. It keeps
// what each request signed in with.
type upstream struct {
	*httptest.Server
	mu   sync.Mutex
	with []string
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		with := r.Header.Get("Authorization")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			with = r.PostForm.Get("client_id") + " " + r.PostForm.Get("client_secret")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`)
		} else {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
		}
		if session := r.Header.Get("X-Amz-Security-Token"); session != "" {
			with = "session " + session + " " + with
		}
		u.mu.Lock()
		defer u.mu.Unlock()
		u.with = append(u.with, r.Method+" "+with)
	}))
	t.Cleanup(u.Close)
	return u
}

// taken returns what the requests since the last call signed in with.
func (u *upstream) taken() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	with := u.with
	u.with = nil
	return with
}

// A publisher of each type reads its credentials through its badge at each
// publish, so one made after they were replaced uses the new ones.
func TestBadgePublisher_ReadsAtEachPublish(t *testing.T) {
	u := newUpstream(t)
	withAzureFake(t, u.URL)
	key := func(id string) string { return genTestSAKeyJSON(t, u.URL, "proj", "sa@proj", id) }

	// By the publisher's type, and the badge's after a space, kv for none.
	for name, tc := range map[string]struct {
		config        publisherConfig
		first, second map[string]string
		// want are what the requests of each publish sign in with, by prefix.
		want [2][]string
	}{
		"s3 aws": {
			publisherConfig{Bucket: "b", Region: "eu-west-1", Endpoint: u.URL},
			map[string]string{"access_key_id": "ASIA1", "secret_access_key": "s1", "session_token": "t1"},
			map[string]string{"access_key_id": "ASIA2", "secret_access_key": "s2", "session_token": "t2"},
			[2][]string{
				{"PUT session t1 AWS4-HMAC-SHA256 Credential=ASIA1/", "PUT session t1 AWS4-HMAC-SHA256 Credential=ASIA1/"},
				{"PUT session t2 AWS4-HMAC-SHA256 Credential=ASIA2/", "PUT session t2 AWS4-HMAC-SHA256 Credential=ASIA2/"},
			},
		},
		"gcs gcp": {
			publisherConfig{Bucket: "b", Endpoint: u.URL},
			map[string]string{"token": "ya29.1"}, map[string]string{"token": "ya29.2"},
			[2][]string{{"PUT Bearer ya29.1", "PUT Bearer ya29.1"}, {"PUT Bearer ya29.2", "PUT Bearer ya29.2"}},
		},
		"azure_blob azure": {
			publisherConfig{AccountName: "a", Container: "c", TenantID: "t", Endpoint: u.URL},
			map[string]string{"client_id": "app1", "client_secret": "s1"}, map[string]string{"client_id": "app1", "client_secret": "s2"},
			[2][]string{{"POST app1 s1", "PUT Bearer tok", "PUT Bearer tok"}, {"POST app1 s2", "PUT Bearer tok", "PUT Bearer tok"}},
		},
		"http_put": {
			publisherConfig{BaseURL: u.URL},
			map[string]string{"auth_value": "Bearer 1"}, map[string]string{"auth_value": "Bearer 2"},
			[2][]string{{"PUT Bearer 1", "PUT Bearer 1"}, {"PUT Bearer 2", "PUT Bearer 2"}},
		},
		"s3": {
			publisherConfig{Bucket: "b", Region: "auto", Endpoint: u.URL},
			map[string]string{"access_key_id": "ID1", "secret_access_key": "s1"}, map[string]string{"access_key_id": "ID2", "secret_access_key": "s2"},
			[2][]string{
				{"PUT AWS4-HMAC-SHA256 Credential=ID1/", "PUT AWS4-HMAC-SHA256 Credential=ID1/"},
				{"PUT AWS4-HMAC-SHA256 Credential=ID2/", "PUT AWS4-HMAC-SHA256 Credential=ID2/"},
			},
		},
		"azure_blob": {
			publisherConfig{AccountName: "a", Container: "c", TenantID: "t", Endpoint: u.URL},
			map[string]string{"client_id": "app1", "client_secret": "s1"}, map[string]string{"client_id": "app2", "client_secret": "s2"},
			[2][]string{{"POST app1 s1", "PUT Bearer tok", "PUT Bearer tok"}, {"POST app2 s2", "PUT Bearer tok", "PUT Bearer tok"}},
		},
		"gcs": {
			publisherConfig{Bucket: "b", Endpoint: u.URL},
			map[string]string{"credentials_json": key("K1")}, map[string]string{"credentials_json": key("K2")},
			[2][]string{{"POST ", "PUT Bearer tok", "PUT Bearer tok"}, {"POST ", "PUT Bearer tok", "PUT Bearer tok"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			typ, badgeType, ok := strings.Cut(name, " ")
			if !ok {
				badgeType = "kv"
			}
			k := &kvBadges{}
			gate, log := testGate()
			c := &Core{badges: badgeSet(t, k, badgeType+":jwks"), assertionGate: gate}
			cfg := tc.config
			cfg.Type, cfg.Badge = typ, "jwks"
			p, err := c.newPublisher(cfg, "")
			require.NoError(t, err)
			assert.Equal(t, typ, p.Type())
			assert.NotImplements(t, (*RotatablePublisher)(nil), p)
			assert.Zero(t, k.readCount(), "building it reads nothing")

			for i, entry := range []map[string]string{tc.first, tc.second} {
				k.set("jwks", entry)
				require.NoError(t, p.Publish(t.Context(), []byte("{}"), []byte("{}")))
				got := u.taken()
				require.Len(t, got, len(tc.want[i]))
				for n, want := range tc.want[i] {
					assert.True(t, strings.HasPrefix(got[n], want), "%s, want %s", got[n], want)
				}
				assert.Equal(t, i+1, k.readCount())
			}
			if name == "gcs" {
				assert.Len(t, log.recorded(), 2, "a grant signed with a key read is recorded like any other")
			} else {
				assert.Empty(t, log.recorded())
			}
			_, err = p.(*badgePublisher).keyed(t.Context())
			require.NoError(t, err)
			assert.Empty(t, u.taken(), "obtaining the credentials sends nothing")
			assert.Equal(t, 3, k.readCount())

			k.failWith(errors.New("the server answered 403"))
			assert.EqualError(t, p.Publish(t.Context(), []byte("{}"), []byte("{}")), "oidc publisher: the server answered 403")
			assert.Empty(t, u.taken(), "nothing is sent without the credentials")
		})
	}
}

// An entry whose credentials can't be used is an error that doesn't quote them.
func TestBadgePublisher_BadCredentials(t *testing.T) {
	k := &kvBadges{}
	k.set("jwks", map[string]string{"credentials_json": `{"type":"external_account","private_key":"s3cr3t"}`})
	c := &Core{badges: badgeSet(t, k, "jwks")}
	p, err := c.newPublisher(publisherConfig{Type: "gcs", Bucket: "b", Badge: "jwks"}, "")
	require.NoError(t, err)
	err = p.Publish(t.Context(), []byte("{}"), []byte("{}"))
	assert.ErrorContains(t, err, "oidc publisher: gcs credentials: ")
	assert.NotContains(t, err.Error(), "s3cr3t")
}

// A publisher gets the badge it names only if it takes one of that type, and no
// block of the config names it. All but its credentials are checked with that.
func TestNewPublisher_Badge(t *testing.T) {
	c := &Core{badges: badgeSet(t, &kvBadges{}, "jwks", "spare")}
	clouds := &Core{badges: badgeSet(t, &kvBadges{}, "aws:amazon", "gcp:google", "azure:microsoft")}
	for typ, takes := range map[string]string{"s3": "amazon", "gcs": "google", "azure_blob": "microsoft", "http_put": ""} {
		for _, name := range []string{"amazon", "google", "microsoft"} {
			cfg := publisherConfig{Type: typ, Badge: name, Bucket: "b", Region: "r", AccountName: "a", Container: "c", TenantID: "t", BaseURL: "https://x"}
			_, err := clouds.newPublisher(cfg, "")
			if name == takes {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, "; this publisher takes ", "%s %s", typ, name)
			}
		}
	}
	for name, tc := range map[string]struct {
		config publisherConfig
		want   string
	}{
		"not declared":      {publisherConfig{Type: "http_put", BaseURL: "https://x", Badge: "jwsk"}, `publisher "http_put": no badge named "jwsk" in this server's config; declared: free, jwks, spare, warden-seal`},
		"of another type":   {publisherConfig{Type: "http_put", BaseURL: "https://x", Badge: "free"}, `publisher "http_put": badge "free" is a token badge; this publisher takes a kv badge`},
		"the seal's":        {publisherConfig{Type: "http_put", BaseURL: "https://x", Badge: "warden-seal"}, `publisher "http_put": badge "warden-seal" is a token badge; this publisher takes a kv badge`},
		"a type that can't": {publisherConfig{Type: "local_file", Dir: "/x", Badge: "jwks"}, `publisher "local_file" takes no badge`},
		"no base_url":       {publisherConfig{Type: "http_put", Badge: "jwks"}, "oidc publisher: http_put requires 'base_url'"},
		"no bucket":         {publisherConfig{Type: "gcs", Badge: "jwks"}, "oidc publisher: gcs requires 'bucket'"},
		"no region":         {publisherConfig{Type: "s3", Bucket: "b", Badge: "jwks"}, "oidc publisher: s3 requires 'bucket' and 'region'"},
		"no tenant_id":      {publisherConfig{Type: "azure_blob", AccountName: "a", Container: "c", Badge: "jwks"}, "oidc publisher: azure_blob requires 'account_name', 'container' and 'tenant_id'"},
		"an unknown type":   {publisherConfig{Type: "ftp", Badge: "jwks"}, `oidc publisher: unsupported type "ftp"`},
	} {
		p, err := c.newPublisher(tc.config, "")
		assert.EqualError(t, err, tc.want, name)
		assert.Nil(t, p, name)
	}

	_, err := (&Core{}).newPublisher(publisherConfig{Type: "http_put", BaseURL: "https://x", Badge: "jwks"}, "")
	assert.EqualError(t, err, `publisher "http_put": no badge named "jwks" in this server's config; declared: none`)
}

// The two tables of a publisher type agree with each other and with the fields
// a badge replaces.
func TestPublisherBadgeTables(t *testing.T) {
	for typ, types := range publisherBadgeTypes {
		assert.True(t, ownedBy(publisherFieldOwners["badge"], typ), typ)
		if slices.Contains(types, badge.TypeKV) {
			assert.NotEmpty(t, publisherKVFields[typ], typ)
		}
		for _, field := range publisherKVFields[typ] {
			assert.Contains(t, publisherCredentialFields, field)
			assert.True(t, ownedBy(publisherFieldOwners[field], typ), "%s %s", typ, field)
		}
	}
	assert.Len(t, publisherFieldOwners["badge"], len(publisherBadgeTypes))
}

func TestNewJWKSPublisher_Dispatch(t *testing.T) {
	// none -> nil publisher.
	p, err := newJWKSPublisher(publisherConfig{}, "", nil)
	require.NoError(t, err)
	assert.Nil(t, p)

	// missing required fields error.
	_, err = newJWKSPublisher(publisherConfig{Type: "local_file"}, "", nil)
	require.Error(t, err)
	_, err = newJWKSPublisher(publisherConfig{Type: "http_put"}, "", nil)
	require.Error(t, err)
	_, err = newJWKSPublisher(publisherConfig{Type: "s3", Bucket: "b", Region: "r"}, "", nil)
	require.Error(t, err) // missing keys
	_, err = newJWKSPublisher(publisherConfig{Type: "azure_blob", AccountName: "a", Container: "c"}, "", nil)
	require.Error(t, err) // missing service-principal (tenant_id/client_id/client_secret)
	_, err = newJWKSPublisher(publisherConfig{Type: "gcs"}, "", nil)
	require.Error(t, err) // missing bucket
	_, err = newJWKSPublisher(publisherConfig{Type: "gcs", Bucket: "b"}, "", nil)
	require.Error(t, err) // missing credentials_json

	// unsupported type.
	_, err = newJWKSPublisher(publisherConfig{Type: "ftp"}, "", nil)
	require.Error(t, err)

	// valid constructions.
	p, err = newJWKSPublisher(publisherConfig{Type: "local_file", Dir: t.TempDir()}, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "local_file", p.Type())
	p, err = newJWKSPublisher(publisherConfig{Type: "http_put", BaseURL: "https://x"}, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "http_put", p.Type())
	p, err = newJWKSPublisher(publisherConfig{
		Type: "azure_blob", AccountName: "wardenoidc", Container: "jwks",
		TenantID: "tenant", ClientID: "client", ClientSecret: "secret",
	}, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "azure_blob", p.Type())
}
