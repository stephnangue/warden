package httpproxy

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestQueryHasName(t *testing.T) {
	for query, want := range map[string]bool{
		"":                      false,
		"page=2":                false,
		"token=x":               true,
		"token":                 true,
		"token=":                true,
		"page=2&token=x":        true,
		"page=2&&access_token=": true,
		"%74oken=x":             true,
		"access%5Ftoken=x":      true,
		"%zz=x":                 true,
		"Token=x":               false,
		"tokens=x":              false,
		"my_token=x":            false,
		"+token=x":              false,
		"q=token":               false,
		"q=%zz":                 false,
		"q=a%26token=x":         false,
	} {
		assert.Equal(t, want, QueryHasName(query, "token", "access_token"), "%q", query)
	}
	assert.False(t, QueryHasName("token=x"))
	assert.Zero(t, testing.AllocsPerRun(100, func() {
		QueryHasName("state=open&page=2&q=a%20b", "token", "access_token", "sudo")
	}))
}
