package vaultbadge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/stephnangue/warden/internal/badge"
)

// pathBadge is what the badges that read one path of the server share.
//
// They are read rarely, so they hold nothing: each read signs in, and revokes
// the token once done, but for an azure badge. A node that stops publishing has
// none left to give up.
type pathBadge struct {
	*session
	typ       badge.Type
	badgeName string
	path      string
}

// newPathBadge makes the badge of attrs, whose path check accepts.
func newPathBadge(c *custodian, typ badge.Type, name string, attrs map[string]string, check func(path string) error) (*pathBadge, error) {
	path, err := parsePath("path", attrs["path"])
	if err != nil {
		return nil, err
	}
	if first, _, _ := strings.Cut(path, "/"); first == "sys" || first == "auth" {
		return nil, fmt.Errorf("path %q: %s/ holds no secrets engine", path, first)
	}
	if err := check(path); err != nil {
		return nil, fmt.Errorf("path %q: %w", path, err)
	}
	return &pathBadge{session: newSession(c, typ, name, attrs["auth_role"]), typ: typ, badgeName: name, path: path}, nil
}

func (b *pathBadge) Type() badge.Type { return b.typ }
func (b *pathBadge) Name() string     { return b.badgeName }

// Describe implements badge.Badge.
func (b *pathBadge) Describe() string {
	return fmt.Sprintf("auth role: %s, reads: %s", b.role, b.path)
}

// readOnce reads the path into out with a token of its own.
func (b *pathBadge) readOnce(ctx context.Context, out any) error {
	token, _, err := b.login(ctx)
	if err != nil {
		return signInFailed(err)
	}
	defer b.revoke(token)
	return b.readWith(ctx, token, out)
}

// readWith reads the path into out with token.
func (b *pathBadge) readWith(ctx context.Context, token string, out any) error {
	err := b.custodian.call(ctx, http.MethodGet, b.path, token, nil, out)
	if isStatus(err, http.StatusForbidden) {
		return fmt.Errorf("%w; the policy of the auth role %q must allow reading this path", err, b.role)
	}
	return err
}

// kvBadge yields the fields of one entry of the server's KV engine, version 2.
type kvBadge struct{ *pathBadge }

var _ badge.KVEntry = kvBadge{}

// checkKVPath checks that path is an entry's as version 2 of the engine has it.
func checkKVPath(path string) error {
	segments := strings.Split(path, "/")
	// The mount comes before data, and the entry after.
	if len(segments) < 3 || !slices.Contains(segments[1:len(segments)-1], "data") {
		return errors.New("want <mount>/data/<entry>, as version 2 of the KV engine has it")
	}
	return nil
}

// SignIn implements badge.Badge: it signs in and reads the entry.
func (b kvBadge) SignIn(ctx context.Context) ([]string, error) {
	_, err := b.Entry(ctx)
	return nil, err
}

// Entry implements badge.KVEntry.
func (b kvBadge) Entry(ctx context.Context, fields ...string) (map[string]string, error) {
	held, err := b.readEntry(ctx)
	if err != nil {
		return nil, b.wrap(err)
	}
	entry := make(map[string]string, len(fields))
	for _, field := range fields {
		value, isText := held[field].(string)
		if held[field] != nil && !isText {
			return nil, b.wrap(fmt.Errorf("%s: the field %s is not text", b.path, field))
		}
		// A value written from a file often ends with a line break.
		if value = strings.TrimSpace(value); value == "" {
			return nil, b.wrap(fmt.Errorf("%s: the entry has no field %s, or an empty one", b.path, field))
		}
		entry[field] = value
	}
	return entry, nil
}

func (b kvBadge) readEntry(ctx context.Context) (map[string]any, error) {
	var answer struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	err := b.readOnce(ctx, &answer)
	switch {
	case isStatus(err, http.StatusNotFound):
		return nil, fmt.Errorf("%w; there is no such entry, its last version is deleted, or the mount is not a KV engine of version 2", err)
	case err != nil:
		return nil, err
	case answer.Data.Data == nil:
		return nil, fmt.Errorf("%s: the answer is not an entry of a KV engine of version 2", b.path)
	}
	return answer.Data.Data, nil
}
