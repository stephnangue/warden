package httpproxy

import (
	"net/url"
	"strings"
)

// QueryHasName reports whether a raw query string has a parameter with one of
// names, compared as an upstream that decodes the query reads them. A name that
// can't be decoded counts as one of them: an upstream may read it another way.
//
// It is for a RefuseRequest hook, which also sees the requests whose query core
// did not parse (Dispatch.BypassBodyParsing). Allocates nothing unless a name is
// escaped.
func QueryHasName(rawQuery string, names ...string) bool {
	for rawQuery != "" {
		var pair string
		pair, rawQuery, _ = strings.Cut(rawQuery, "&")
		name, _, _ := strings.Cut(pair, "=")
		if strings.ContainsAny(name, "%+") {
			decoded, err := url.QueryUnescape(name)
			if err != nil {
				return true
			}
			name = decoded
		}
		for _, n := range names {
			if name == n {
				return true
			}
		}
	}
	return false
}
