package vaultbadge

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/stephnangue/warden/internal/badge"
)

// kvBadge yields the fields of one entry of the server's KV engine, version 2.
//
// It is read rarely, so it holds nothing: each read signs in, and revokes the
// token once done. A node that stops publishing has none left to give up.
type kvBadge struct {
	*session
	badgeName string
	path      string
}

var _ badge.KVEntry = (*kvBadge)(nil)

func newKVBadge(c *custodian, name string, attrs map[string]string) (*kvBadge, error) {
	path, err := parsePath("path", attrs["path"])
	if err != nil {
		return nil, err
	}
	if err := checkKVPath(path); err != nil {
		return nil, err
	}
	return &kvBadge{session: newSession(c, badge.TypeKV, name, attrs["auth_role"]), badgeName: name, path: path}, nil
}

// checkKVPath checks that path is an entry's as version 2 of the engine has it.
func checkKVPath(path string) error {
	segments := strings.Split(path, "/")
	// The mount comes before data, and the entry after.
	if len(segments) < 3 || !slices.Contains(segments[1:len(segments)-1], "data") {
		return fmt.Errorf("path %q: want <mount>/data/<entry>, as version 2 of the KV engine has it", path)
	}
	if segments[0] == "sys" || segments[0] == "auth" {
		return fmt.Errorf("path %q: %s/ holds no KV engine", path, segments[0])
	}
	return nil
}

func (b *kvBadge) Type() badge.Type { return badge.TypeKV }
func (b *kvBadge) Name() string     { return b.badgeName }

// Describe implements badge.Badge.
func (b *kvBadge) Describe() string {
	return fmt.Sprintf("auth role: %s, reads: %s", b.role, b.path)
}

// SignIn implements badge.Badge: it signs in and reads the entry.
func (b *kvBadge) SignIn(ctx context.Context) ([]string, error) {
	_, err := b.Entry(ctx)
	return nil, err
}

// Entry implements badge.KVEntry.
func (b *kvBadge) Entry(ctx context.Context, fields ...string) (map[string]string, error) {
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

// readEntry reads the entry with a token of its own.
func (b *kvBadge) readEntry(ctx context.Context) (map[string]any, error) {
	token, _, err := b.login(ctx)
	if err != nil {
		return nil, signInFailed(err)
	}
	defer b.revoke(token)

	var answer struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	err = b.custodian.call(ctx, http.MethodGet, b.path, token, nil, &answer)
	switch {
	case isStatus(err, http.StatusForbidden):
		return nil, fmt.Errorf("%w; the policy of the auth role %q must allow reading this path", err, b.role)
	case isStatus(err, http.StatusNotFound):
		return nil, fmt.Errorf("%w; there is no such entry, its last version is deleted, or the mount is not a KV engine of version 2", err)
	case err != nil:
		return nil, err
	case answer.Data.Data == nil:
		return nil, fmt.Errorf("%s: the answer is not an entry of a KV engine of version 2", b.path)
	}
	return answer.Data.Data, nil
}
