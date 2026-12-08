package drivers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/types"
	"github.com/stephnangue/warden/helper/httputil"
	"github.com/stephnangue/warden/logger"
)

// Source-config keys for tokens that act for a user.
const (
	// gitlabUserTokensKey opts a source in: an administrator's token meant for
	// something else is not used to act for people.
	gitlabUserTokensKey = "user_tokens_enabled"

	// gitlabExternalURLKey is GitLab's own address, its external_url, when Warden
	// reaches it at another gitlab_address.
	gitlabExternalURLKey = "gitlab_external_url"
)

const (
	// gitlabUsersPath is where an administrator looks up users and creates their
	// tokens.
	gitlabUsersPath = "/api/v4/users"

	// gitlabMaxIdentity bounds a user's ID at an identity provider, in bytes.
	gitlabMaxIdentity = 512

	// gitlabRefusalTTL is how long a refused user is not looked up again.
	gitlabRefusalTTL = 30 * time.Second

	// gitlabMaxRefusals bounds the refused users remembered. Beyond it a user is
	// simply looked up.
	gitlabMaxRefusals = 1000
)

// gitlabUserIDPattern is a GitLab user ID as GitLab writes one.
var gitlabUserIDPattern = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)

// isGitLabID reports whether s is a numeric ID.
func isGitLabID(s string) bool {
	id, err := strconv.ParseUint(s, 10, 64)
	return err == nil && id > 0
}

// gitlabImpersonationTokensPath is the collection of a user's impersonation tokens.
func gitlabImpersonationTokensPath(userID string) string {
	return gitlabUsersPath + "/" + userID + "/impersonation_tokens"
}

// checkGitLabExternalURL accepts an http or https URL with a host and at most a
// path, GitLab's relative URL root.
func checkGitLabExternalURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("must be an http or https URL, such as https://gitlab.example.com")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("must not carry a user, a query or a fragment")
	}
	return nil
}

// GitLabOwnURL is the address a gitlab source's instance knows itself by, which is
// also the issuer of the ID tokens it signs.
func GitLabOwnURL(sourceCfg credential.Config) string {
	return credential.GetString(sourceCfg, gitlabExternalURLKey, gitlabAddress(sourceCfg))
}

// GitLabUserLookupError refuses gitlab_user_lookup=id unless issuer, the issuer of
// the auth mount the spec pins, is the source's GitLab. At any other issuer the
// same number is someone else. issuer is "" for a mount that names none. Pure.
func GitLabUserLookupError(specCfg, sourceCfg credential.Config, issuer string) error {
	if !types.GitLabActsForUser(specCfg) || specCfg.Get(types.GitLabUserLookupKey) != types.GitLabLookupID {
		return nil
	}
	own := GitLabOwnURL(sourceCfg)
	if sameURL(issuer, own) {
		return nil
	}
	const refused = types.GitLabUserLookupKey + "=" + types.GitLabLookupID + " requires users to sign in with GitLab itself: "
	if issuer == "" {
		return fmt.Errorf(refused+"the %s names no issuer. Set its oidc_discovery_url, or an https bound_issuer, to %q",
			credential.DelegatedUserAuthMountKey, own)
	}
	return fmt.Errorf(refused+"the issuer of the %s is %q, not %q. Use %s=%s, or set %s on the source if that is GitLab's own address",
		credential.DelegatedUserAuthMountKey, issuer, own, types.GitLabUserLookupKey, types.GitLabLookupIdentity, gitlabExternalURLKey)
}

// sameURL reports whether two URLs name the same address: scheme, host, port and
// path. Letter case in the host, a default port and a final slash do not count.
func sameURL(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || ua.Host == "" {
		return false
	}
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return ua.Scheme == ub.Scheme && strings.EqualFold(ua.Hostname(), ub.Hostname()) && port(ua) == port(ub) &&
		strings.TrimRight(ua.EscapedPath(), "/") == strings.TrimRight(ub.EscapedPath(), "/") &&
		ua.RawQuery == ub.RawQuery
}

// gitlabCallerError is err as a caller is told of it: what failed, GitLab's status,
// and a hint when there is one. The full text may quote the request's path, which
// says who the user is. The cause stays underneath, so its status still decides how
// the request is answered.
func gitlabCallerError(what, hint string, err error) error {
	msg := "gitlab: " + what
	var refused *httputil.StatusError
	if errors.As(err, &refused) {
		msg = fmt.Sprintf("%s: GitLab answered %d", msg, refused.Status)
	} else {
		msg += ": no usable answer from GitLab"
	}
	if hint != "" {
		msg += " (" + hint + ")"
	}
	return &callerError{msg: msg, err: err}
}

// MintCredentialForUser creates a fine-grained token that GitLab treats as the
// user's own. GitLab is given only the user's number, so everything that makes it
// the right user happens here: the claim names one account, the account is an
// ordinary active person's, and the token that comes back is that account's.
//
// The token is revoked when its ttl ends; its expires_at, a date, is the backstop.
func (d *GitLabDriver) MintCredentialForUser(ctx context.Context, spec *credential.CredSpec, user *credential.ActingUser) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	method := spec.Config.Get("mint_method")
	if !types.GitLabActsForUser(spec.Config) {
		return nil, nil, 0, "", fmt.Errorf("gitlab: mint_method=%s does not act for a user", method)
	}
	if d.isChained() {
		return nil, nil, 0, "", errors.New("gitlab: a chained source cannot revoke a token, so it does not mint one that acts for a user")
	}
	if err := GitLabGranularSpecError(spec.Config, d.sourceConfig()); err != nil {
		return nil, nil, 0, "", err
	}
	scope, err := types.ParseGitLabUserScope(spec.Config)
	if err != nil {
		return nil, nil, 0, "", err
	}

	owner, err := d.lookUpUser(ctx, spec.Config, user)
	if err != nil {
		return nil, nil, 0, "", err
	}

	userID := strconv.FormatInt(owner.ID, 10)
	m := granularMint{
		kind:   "impersonation token",
		path:   gitlabImpersonationTokensPath(userID),
		tokens: gitlabImpersonationTokensPath(userID),
		ttl:    credential.GetDuration(spec.Config, "ttl", types.GitLabUserTokenDefaultTTL),
		owner:  owner.ID,
	}
	if method == types.GitLabMintMethodUserPersonal {
		m.kind = "personal access token of the user"
		m.path = gitlabUsersPath + "/" + userID + "/personal_access_tokens"
		m.tokens = gitlabPersonalTokensPath
	}
	rawData, metadata, granted, err := d.mintGranularToken(ctx, spec, scope, m, nil)
	if err != nil {
		return nil, nil, 0, "", err
	}
	metadata["delegated_user"] = user.Value
	metadata["gitlab_user_id"] = userID
	// For whoever reads the audit log. A username can change; the ID does not.
	if owner.Username != "" {
		metadata["gitlab_username"] = owner.Username
	}

	return rawData, metadata, min(m.ttl, granted), mintLeaseID(method, userID, rawData["token_id"].(string), nil), nil
}

// gitlabUser is a user as GitLab shows one to an administrator. A field it leaves
// out stays nil, which is not the same as false.
type gitlabUser struct {
	ID         int64             `json:"id"`
	Username   string            `json:"username"`
	State      *string           `json:"state"`
	Locked     *bool             `json:"locked"`
	Bot        *bool             `json:"bot"`
	IsAdmin    *bool             `json:"is_admin"`
	Identities *[]gitlabIdentity `json:"identities"`
}

type gitlabIdentity struct {
	Provider  string `json:"provider"`
	ExternUID string `json:"extern_uid"`
}

// errGitLabNotAdmin is a source whose token does not see what an administrator
// does. The checks below would pass on what is missing.
var errGitLabNotAdmin = errors.New("gitlab: the user lookup left out what only an administrator sees: the source's personal access token must be an administrator's, with the admin_mode scope where the instance uses admin mode")

// lookUpUser returns the GitLab account user's claim names, if the spec may act for
// it. A refusal wraps credential.ErrUserNotAllowed, and no error or log line repeats
// the claim.
func (d *GitLabDriver) lookUpUser(ctx context.Context, specCfg credential.Config, user *credential.ActingUser) (*gitlabUser, error) {
	key := gitlabUserKey{
		lookup:   specCfg.Get(types.GitLabUserLookupKey),
		provider: specCfg.Get(types.GitLabIdentityProviderKey),
		value:    user.Value,
	}
	if !key.wellFormed() {
		return nil, fmt.Errorf("gitlab: the user's %q claim cannot name a GitLab account by %s=%s: %w",
			user.Claim, types.GitLabUserLookupKey, key.lookup, credential.ErrUserNotAllowed)
	}
	if err := d.refusedUsers.get(key, time.Now()); err != nil {
		return nil, err
	}
	account, err := d.findUser(ctx, key)
	if errors.Is(err, credential.ErrUserNotAllowed) {
		d.refusedUsers.add(key, err, time.Now())
	}
	return account, err
}

// findUser asks GitLab for the account key names and checks it.
func (d *GitLabDriver) findUser(ctx context.Context, key gitlabUserKey) (*gitlabUser, error) {
	var found gitlabUser
	if key.lookup == types.GitLabLookupID {
		body, status, err := d.sendGitLabRequest(ctx, http.MethodGet, gitlabUsersPath+"/"+key.value, nil, nil, httputil.RetryIdempotent)
		if status == http.StatusNotFound && err != nil && strings.Contains(strings.ToLower(err.Error()), "404 user not found") {
			return nil, fmt.Errorf("gitlab: GitLab has no account for the user: %w", credential.ErrUserNotAllowed)
		}
		if err != nil {
			return nil, d.lookupFailed(status, err)
		}
		if json.Unmarshal(body, &found) != nil {
			return nil, errors.New("gitlab: failed to parse the user lookup")
		}
		if strconv.FormatInt(found.ID, 10) != key.value {
			return nil, errors.New("gitlab: the user lookup answered with another user")
		}
	} else {
		query := url.Values{"extern_uid": {key.value}, "provider": {key.provider}, "per_page": {"2"}}
		body, status, err := d.sendGitLabRequest(ctx, http.MethodGet, gitlabUsersPath+"?"+query.Encode(), nil, nil, httputil.RetryIdempotent)
		if err != nil {
			return nil, d.lookupFailed(status, err)
		}
		var users []gitlabUser
		if json.Unmarshal(body, &users) != nil {
			return nil, errors.New("gitlab: failed to parse the user lookup")
		}
		switch len(users) {
		case 0:
			return nil, fmt.Errorf("gitlab: GitLab has no account for the user: %w", credential.ErrUserNotAllowed)
		case 1:
			found = users[0]
		default:
			return nil, fmt.Errorf("gitlab: more than one GitLab account matches the user: %w", credential.ErrUserNotAllowed)
		}
		// GitLab ignores letter case here, and a filter it does not apply would
		// answer with anyone. What it stored has to be the claim itself.
		if found.Identities == nil {
			return nil, errGitLabNotAdmin
		}
		if !found.hasIdentity(key.provider, key.value) {
			return nil, fmt.Errorf("gitlab: GitLab has no account for the user: %w", credential.ErrUserNotAllowed)
		}
	}

	if found.ID <= 0 || found.State == nil || found.Locked == nil || found.Bot == nil || found.IsAdmin == nil {
		return nil, errGitLabNotAdmin
	}
	switch {
	case *found.State != "active" || *found.Locked:
		return nil, fmt.Errorf("gitlab: the user's GitLab account is not active: %w", credential.ErrUserNotAllowed)
	case *found.Bot:
		return nil, fmt.Errorf("gitlab: the user's GitLab account is not a person's: %w", credential.ErrUserNotAllowed)
	case *found.IsAdmin:
		return nil, fmt.Errorf("gitlab: the user is a GitLab administrator, whom no token acts for: %w", credential.ErrUserNotAllowed)
	}
	return &found, nil
}

// hasIdentity reports whether the account is linked to exactly uid at provider.
func (u *gitlabUser) hasIdentity(provider, uid string) bool {
	for _, i := range *u.Identities {
		if i.Provider == provider && i.ExternUID == uid {
			return true
		}
	}
	return false
}

// lookupFailed logs a lookup GitLab did not answer, and words it for the caller.
// The error's own text may hold the request's URL, so the log gets its status, or
// what went wrong below the URL.
func (d *GitLabDriver) lookupFailed(status int, err error) error {
	if d.logger != nil {
		fields := []logger.TypedField{logger.Int("status", status)}
		var transport *url.Error
		if errors.As(err, &transport) {
			fields = append(fields, logger.Err(transport.Err))
		}
		d.logger.Warn("GitLab user lookup failed", fields...)
	}
	return gitlabCallerError("failed to look up the user", "", err)
}

// gitlabUserKey is a user's claim and how it names a GitLab account.
type gitlabUserKey struct{ lookup, provider, value string }

// wellFormed reports whether the claim can name an account. A comma is refused: a
// claim with several values arrives as one string, joined by commas.
func (k gitlabUserKey) wellFormed() bool {
	switch k.lookup {
	case types.GitLabLookupID:
		return gitlabUserIDPattern.MatchString(k.value)
	case types.GitLabLookupIdentity:
		return k.provider != "" && k.value != "" && len(k.value) <= gitlabMaxIdentity && utf8.ValidString(k.value) &&
			!strings.ContainsFunc(k.value, func(r rune) bool { return r == ',' || unicode.IsControl(r) })
	}
	return false
}

// gitlabRefusals remembers refused users for gitlabRefusalTTL. The zero value is
// ready to use. Safe for concurrent use.
type gitlabRefusals struct {
	mu    sync.Mutex
	users map[gitlabUserKey]gitlabRefusal
}

type gitlabRefusal struct {
	err   error
	until time.Time
}

// get returns why key was refused, or nil.
func (r *gitlabRefusals) get(key gitlabUserKey, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if refusal, ok := r.users[key]; ok && now.Before(refusal.until) {
		return refusal.err
	}
	return nil
}

// add remembers that key was refused. When full it drops what has expired, and
// gives up if nothing has.
func (r *gitlabRefusals) add(key gitlabUserKey, err error, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.users) >= gitlabMaxRefusals {
		for k, refusal := range r.users {
			if !now.Before(refusal.until) {
				delete(r.users, k)
			}
		}
		if len(r.users) >= gitlabMaxRefusals {
			return
		}
	}
	if r.users == nil {
		r.users = make(map[gitlabUserKey]gitlabRefusal)
	}
	r.users[key] = gitlabRefusal{err: err, until: now.Add(gitlabRefusalTTL)}
}
