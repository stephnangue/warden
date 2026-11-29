package helper

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/go-secure-stdlib/parseutil"

	"github.com/stephnangue/warden/framework"
)

// MaxAgeFieldSchema returns the max_age config field every auth method whose
// credentials carry an issue time accepts, so their descriptions stay alike.
// The schema is fresh on each call.
func MaxAgeFieldSchema() *framework.FieldSchema {
	return &framework.FieldSchema{
		Type: framework.TypeDurationSecond,
		Description: "Maximum age of a credential at admission, measured from its issue time (iat): a duration such as 10m, " +
			"or a number of seconds. Credentials older than max_age, or without an issue time, are not admitted. " +
			"0 or empty leaves it unset.",
	}
}

// ParseMaxAge converts a max_age value, from a config write, storage or a
// mount table config, to a duration: a duration string ("10m"), a number of
// seconds (a number, or a string of digits), or a duration. nil, an empty
// string and zero leave it unset (0); a negative value is refused.
func ParseMaxAge(raw any) (time.Duration, error) {
	d, err := parseutil.ParseDurationSecond(raw)
	if err != nil {
		return 0, fmt.Errorf("max_age: %w", err)
	}
	if d < 0 {
		return 0, fmt.Errorf("max_age: must not be negative, got %s", d)
	}
	return d, nil
}

// AgePinningGaps returns what a workload mount's max_age and token_ttl leave
// unpinned: max_age unset, or token_ttl longer than max_age. A token is
// checked against max_age when it is first presented, and the admission is
// then reused until token_ttl, so the window a copied token works in is at
// most max_age plus token_ttl.
func AgePinningGaps(maxAge, tokenTTL time.Duration) []string {
	if maxAge <= 0 {
		return []string{"max_age is not set"}
	}
	if tokenTTL > maxAge {
		return []string{fmt.Sprintf("token_ttl (%s) is longer than max_age (%s)", tokenTTL, maxAge)}
	}
	return nil
}

// AliasPinningGaps returns the gap of a workload mount whose aliases come from
// source, the fact its naming takes them from, when source is none of single,
// the sources that name one workload: an alias of a shared claim (a
// repository, a namespace) makes an exact rule name a whole class.
func AliasPinningGaps(source string, single ...string) []string {
	for _, s := range single {
		if s == source {
			return nil
		}
	}
	return []string{fmt.Sprintf("alias_name_source %q can name more than one workload; use one of %q", source, single)}
}

// ChannelPinningGaps returns what leaves a mount's key channel
// unauthenticated: a URL that is plain http to a host other than loopback,
// named by its field in urls, and skipVerify, the certificate checks turned
// off by the field skipVerifyField. Whoever can answer in that server's place
// is admitted as anyone it likes. An empty URL is skipped; a sidecar on
// loopback, and a test's IdP, are not a network.
func ChannelPinningGaps(urls map[string]string, skipVerifyField string, skipVerify bool) []string {
	var gaps []string
	for _, field := range slices.Sorted(maps.Keys(urls)) {
		u, err := url.Parse(urls[field])
		if err != nil || !strings.EqualFold(u.Scheme, "http") || loopback(u.Hostname()) {
			continue
		}
		gaps = append(gaps, field+" is plain http to a host that isn't loopback")
	}
	if skipVerify {
		gaps = append(gaps, skipVerifyField+" is on")
	}
	return gaps
}

// loopback reports whether host names this machine: localhost, or a loopback
// address.
func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ErrNoIssueTime is CheckMaxAge's refusal of a credential that does not say
// when it was issued while a max_age is set.
var ErrNoIssueTime = errors.New("credential has no issue time")

// CheckMaxAge returns why a credential issued at issuedAt (zero when it does
// not say) is too old to admit at now under maxAge, or nil. A maxAge of zero
// or less is unset and admits any credential. Otherwise a credential without
// an issue time is refused, and so is one more than maxAge old; one exactly
// maxAge old is admitted. An issue time after now is not this check's
// concern: it admits.
func CheckMaxAge(maxAge time.Duration, issuedAt, now time.Time) error {
	if maxAge <= 0 {
		return nil
	}
	if issuedAt.IsZero() {
		return ErrNoIssueTime
	}
	if age := now.Sub(issuedAt); age > maxAge {
		return fmt.Errorf("credential is %s old, more than max_age %s", age, maxAge)
	}
	return nil
}
