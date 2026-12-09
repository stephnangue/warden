package core

import (
	"slices"
	"sync"
)

// RootTokenManager knows the IDs of the root tokens storage holds: the one
// GenerateRootToken minted, and every root entry the last load found. It
// never holds a token value. Safe for concurrent use.
type RootTokenManager struct {
	mu  sync.RWMutex
	ids []string // hash-based IDs (wds_*, or wtkn_* if issued before the wd prefixes)
}

// NewRootTokenManager creates a root token manager that knows no root token.
func NewRootTokenManager() *RootTokenManager {
	return &RootTokenManager{}
}

// Add records id as a root token. An ID already known is kept once.
func (rtm *RootTokenManager) Add(id string) {
	rtm.mu.Lock()
	defer rtm.mu.Unlock()
	if !slices.Contains(rtm.ids, id) {
		rtm.ids = append(rtm.ids, id)
	}
}

// IDs returns a copy of the known root token IDs, in the order they were
// added.
func (rtm *RootTokenManager) IDs() []string {
	rtm.mu.RLock()
	defer rtm.mu.RUnlock()
	return slices.Clone(rtm.ids)
}

// Remove forgets id.
func (rtm *RootTokenManager) Remove(id string) {
	rtm.mu.Lock()
	defer rtm.mu.Unlock()
	rtm.ids = slices.DeleteFunc(rtm.ids, func(known string) bool { return known == id })
}

// Clear forgets every root token.
func (rtm *RootTokenManager) Clear() {
	rtm.mu.Lock()
	defer rtm.mu.Unlock()
	rtm.ids = nil
}

// Has reports whether a root token is known.
func (rtm *RootTokenManager) Has() bool {
	rtm.mu.RLock()
	defer rtm.mu.RUnlock()
	return len(rtm.ids) > 0
}
