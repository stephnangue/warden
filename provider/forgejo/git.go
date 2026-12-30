package forgejo

import (
	"encoding/base64"
	"strconv"
	"strings"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/provider/sdk/githttp"
)

// tokenFields are the credential types the mount takes, each with the field that
// holds what Forgejo is sent: the JWT Warden signs, which a Forgejo authorized
// integration accepts, or a Forgejo access token kept in a store. Forgejo takes
// both the same way.
var tokenFields = map[string]string{
	credential.TypeOAuthBearerToken: "api_key",
	credential.TypeAPIKey:           "api_key",
}

// gitHooks bundles the four ProviderSpec hooks the mount wires for Git
// smart-HTTP. Forgejo serves its REST API and Git off one root, so forgejo_url
// is the address of both. It ignores the Basic username of a request whose
// password is a token.
var gitHooks = githttp.BuildHooks(githttp.Options{
	BasicAuthUsername:   "warden",
	Tokens:              tokenFields,
	CanonicalPushOption: canonicalPushOption,
})

// base64Mark begins the value of a push option that Forgejo decodes.
const base64Mark = "{base64}"

// canonicalPushOption reads a push option as Forgejo does
// (modules/git/pushoptions): one of six names, compared with their case, with
// the value "true" when the option has none. The value is the one Forgejo acts
// on, so a rule on it covers each way to write it:
//   - topic, title, description and force-push may carry it in base64. Forgejo
//     uses one it can't decode as written.
//   - repo.private and repo.template take any spelling of a Go boolean, and are
//     never decoded. Forgejo ignores one that is not a boolean.
//
// ok is false for an option Forgejo ignores, or one it learned after this list
// was written: policy then refuses it.
func canonicalPushOption(option string) (name, value string, ok bool) {
	name, value, found := strings.Cut(option, "=")
	if !found {
		value = "true"
	}
	switch name {
	case "topic", "title", "description", "force-push":
		if encoded, marked := strings.CutPrefix(value, base64Mark); marked {
			if decoded, err := base64.StdEncoding.DecodeString(encoded); err == nil {
				value = string(decoded)
			}
		}
	case "repo.private", "repo.template":
		if b, err := strconv.ParseBool(value); err == nil {
			value = strconv.FormatBool(b)
		}
	default:
		return name, value, false
	}
	return name, value, true
}
