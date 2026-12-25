// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"net/http"
	"testing"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	wlogical "github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNamespaceStore_NewNamespaceStore tests creating a new namespace store
func TestNamespaceStore_NewNamespaceStore(t *testing.T) {
	core := createTestCore(t)

	require.NotNil(t, core.namespaceStore)

	// Root namespace should be available
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	ns, err := core.namespaceStore.GetNamespaceByAccessor(ctx, namespace.RootNamespaceID)
	require.NoError(t, err)
	require.NotNil(t, ns)
	assert.Equal(t, namespace.RootNamespaceID, ns.ID)
}

// TestNamespaceStore_SetNamespace tests creating a new namespace
func TestNamespaceStore_SetNamespace(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a new namespace
	newNs := &namespace.Namespace{
		Path:           "test/",
		CustomMetadata: map[string]string{"env": "test"},
	}

	err := core.namespaceStore.SetNamespace(ctx, newNs)
	require.NoError(t, err)

	// Verify the namespace was created
	assert.NotEmpty(t, newNs.ID)
	assert.NotEmpty(t, newNs.UUID)
	assert.Equal(t, "test/", newNs.Path)
}

// beginTxCounter is storage that counts the write transactions begun on it.
type beginTxCounter struct {
	sdklogical.TransactionalStorage
	begun int
}

func (s *beginTxCounter) BeginTx(ctx context.Context) (sdklogical.Transaction, error) {
	s.begun++
	return s.TransactionalStorage.BeginTx(ctx)
}

// A new namespace's mounts are persisted in the one transaction opened for
// them, not each in its own beside it.
func TestNamespaceStore_SetNamespace_MountsShareOneTransaction(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	storage := &beginTxCounter{TransactionalStorage: core.namespaceStore.storage.(sdklogical.TransactionalStorage)}
	core.namespaceStore.storage = storage

	ns := &namespace.Namespace{Path: "one-txn/"}
	require.NoError(t, core.namespaceStore.SetNamespace(ctx, ns))
	assert.Equal(t, 1, storage.begun)

	persisted, err := NamespaceView(core.barrier, ns).List(ctx, coreMountConfigPath+"/")
	require.NoError(t, err)
	assert.Len(t, persisted, 1, "the sys/ mount is committed")
}

// TestNamespaceStore_SetNamespace_InvalidPath tests creating namespace with invalid path
func TestNamespaceStore_SetNamespace_InvalidPath(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Try to create root namespace (should fail)
	rootNs := &namespace.Namespace{
		Path: "",
	}

	err := core.namespaceStore.SetNamespace(ctx, rootNs)
	require.Error(t, err)
}

// TestNamespaceStore_RoutingSegmentsReserved: "gateway" and "role" mark the shape
// of a gateway path, and a namespace in the URL comes before it, so a new
// namespace may use neither as a segment. One stored under such a path before
// they were reserved still loads and can be updated.
func TestNamespaceStore_RoutingSegmentsReserved(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	nsModify(t, core, ctx, "team", nil)

	for _, path := range []string{"gateway/", "role/", "team/gateway/", "team/role/"} {
		err := core.namespaceStore.SetNamespace(ctx, &namespace.Namespace{Path: path})
		require.Error(t, err, path)
		assert.Equal(t, http.StatusBadRequest, wlogical.GetErrorCode(err), path)
	}
	for _, path := range []string{"gateways/", "my-gateway/", "roles/", "team/gateway-x/"} {
		assert.NoError(t, core.namespaceStore.SetNamespace(ctx, &namespace.Namespace{Path: path}), path)
	}

	// "auth" and "sys" are where the namespace above routes its auth mounts
	// and its system paths: a child of that name would shadow them, and
	// make every auth mount a bootstrap block declares a conflict.
	for _, path := range []string{"auth/", "sys/", "team/auth/", "team/sys/"} {
		err := core.namespaceStore.SetNamespace(ctx, &namespace.Namespace{Path: path})
		require.Error(t, err, path)
		assert.Equal(t, http.StatusBadRequest, wlogical.GetErrorCode(err), path)
		assert.ErrorContains(t, err, "the namespace above it routes", path)
	}
	for _, path := range []string{"authors/", "system/", "team/oauth/"} {
		assert.NoError(t, core.namespaceStore.SetNamespace(ctx, &namespace.Namespace{Path: path}), path)
	}

	legacy := &namespace.Namespace{Path: "gateway/", ID: "Lgcy01", UUID: "00000000-0000-4000-8000-0000000000a1"}
	require.NoError(t, core.namespaceStore.writeNamespace(ctx, core.barrier, namespace.RootNamespace, legacy))
	reloaded := nsReload(t, core)
	got, err := reloaded.GetNamespaceByPath(ctx, "gateway/")
	require.NoError(t, err)
	require.NotNil(t, got, "a namespace stored before the rule still loads")
	_, err = reloaded.ModifyNamespaceByPath(ctx, "gateway", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		ns.CustomMetadata = map[string]string{"env": "legacy"}
		return ns, nil
	})
	require.NoError(t, err, "and can be updated")
	_, err = reloaded.ModifyNamespaceByPath(ctx, "gateway/team", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		return ns, nil
	})
	assert.Equal(t, http.StatusBadRequest, wlogical.GetErrorCode(err), "but gains no child: its URL would carry the segment too")
}

// TestNamespaceStore_GetNamespace tests getting namespace by UUID
func TestNamespaceStore_GetNamespace(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a namespace first
	newNs := &namespace.Namespace{
		Path: "test-get/",
	}
	err := core.namespaceStore.SetNamespace(ctx, newNs)
	require.NoError(t, err)

	// Get by UUID
	retrieved, err := core.namespaceStore.GetNamespace(ctx, newNs.UUID)
	require.NoError(t, err)
	require.NotNil(t, retrieved)
	assert.Equal(t, newNs.UUID, retrieved.UUID)
	assert.Equal(t, newNs.Path, retrieved.Path)
}

// TestNamespaceStore_GetNamespace_NotFound tests getting non-existent namespace
func TestNamespaceStore_GetNamespace_NotFound(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	retrieved, err := core.namespaceStore.GetNamespace(ctx, "nonexistent-uuid")
	require.NoError(t, err)
	assert.Nil(t, retrieved)
}

// TestNamespaceStore_GetNamespaceByAccessor tests getting namespace by accessor ID
func TestNamespaceStore_GetNamespaceByAccessor(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a namespace first
	newNs := &namespace.Namespace{
		Path: "test-accessor/",
	}
	err := core.namespaceStore.SetNamespace(ctx, newNs)
	require.NoError(t, err)

	// Get by accessor ID
	retrieved, err := core.namespaceStore.GetNamespaceByAccessor(ctx, newNs.ID)
	require.NoError(t, err)
	require.NotNil(t, retrieved)
	assert.Equal(t, newNs.ID, retrieved.ID)
	assert.Equal(t, newNs.Path, retrieved.Path)
}

// TestNamespaceStore_GetNamespaceByAccessor_Root tests getting root namespace by accessor
func TestNamespaceStore_GetNamespaceByAccessor_Root(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	retrieved, err := core.namespaceStore.GetNamespaceByAccessor(ctx, namespace.RootNamespaceID)
	require.NoError(t, err)
	require.NotNil(t, retrieved)
	assert.Equal(t, namespace.RootNamespaceID, retrieved.ID)
}

// TestNamespaceStore_GetNamespaceByPath tests getting namespace by path
func TestNamespaceStore_GetNamespaceByPath(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a namespace first
	newNs := &namespace.Namespace{
		Path: "test-path/",
	}
	err := core.namespaceStore.SetNamespace(ctx, newNs)
	require.NoError(t, err)

	// Get by path
	retrieved, err := core.namespaceStore.GetNamespaceByPath(ctx, "test-path/")
	require.NoError(t, err)
	require.NotNil(t, retrieved)
	assert.Equal(t, "test-path/", retrieved.Path)
}

// TestNamespaceStore_GetNamespaceByPath_NotFound tests getting non-existent namespace by path
func TestNamespaceStore_GetNamespaceByPath_NotFound(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	retrieved, err := core.namespaceStore.GetNamespaceByPath(ctx, "nonexistent/")
	require.NoError(t, err)
	assert.Nil(t, retrieved)
}

// TestNamespaceStore_ModifyNamespaceByPath_Create tests creating namespace via ModifyNamespaceByPath
func TestNamespaceStore_ModifyNamespaceByPath_Create(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a new namespace
	entry, err := core.namespaceStore.ModifyNamespaceByPath(ctx, "new-ns", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		ns.CustomMetadata = map[string]string{"created": "true"}
		return ns, nil
	})
	require.NoError(t, err)
	require.NotNil(t, entry)

	assert.Equal(t, "new-ns/", entry.Path)
	assert.NotEmpty(t, entry.ID)
	assert.NotEmpty(t, entry.UUID)
	assert.Equal(t, "true", entry.CustomMetadata["created"])
}

// TestNamespaceStore_ModifyNamespaceByPath_Update tests updating namespace via ModifyNamespaceByPath
func TestNamespaceStore_ModifyNamespaceByPath_Update(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a namespace first
	_, err := core.namespaceStore.ModifyNamespaceByPath(ctx, "update-ns", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		ns.CustomMetadata = map[string]string{"version": "1"}
		return ns, nil
	})
	require.NoError(t, err)

	// Update it
	updated, err := core.namespaceStore.ModifyNamespaceByPath(ctx, "update-ns", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		ns.CustomMetadata["version"] = "2"
		return ns, nil
	})
	require.NoError(t, err)
	require.NotNil(t, updated)

	assert.Equal(t, "2", updated.CustomMetadata["version"])
}

// A create never adopts: a path that holds a namespace is refused, and the
// namespace there is left as it was. An update never creates: a path that holds
// none is refused, and nothing is made. Both hold for a nested path written
// from an ancestor.
func TestNamespaceStore_CreateAndUpdateByPath(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	never := func(called *bool) func(context.Context, *namespace.Namespace) (*namespace.Namespace, error) {
		return func(_ context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
			*called = true
			ns.CustomMetadata = nil
			return ns, nil
		}
	}

	created, err := core.namespaceStore.CreateNamespaceByPath(ctx, "team", func(_ context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		ns.CustomMetadata = map[string]string{"owner": "platform"}
		return ns, nil
	})
	require.NoError(t, err)

	called := false
	_, err = core.namespaceStore.CreateNamespaceByPath(ctx, "team", never(&called))
	require.ErrorIs(t, err, ErrNamespaceAlreadyExists)
	assert.False(t, called, "the callback never sees an existing namespace")
	kept, err := core.namespaceStore.GetNamespaceByPath(ctx, "team/")
	require.NoError(t, err)
	require.NotNil(t, kept)
	assert.Equal(t, created.UUID, kept.UUID)
	assert.Equal(t, map[string]string{"owner": "platform"}, kept.CustomMetadata)

	updated, err := core.namespaceStore.UpdateNamespaceByPath(ctx, "team", func(_ context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		ns.CustomMetadata["owner"] = "security"
		return ns, nil
	})
	require.NoError(t, err)
	assert.Equal(t, created.UUID, updated.UUID)
	assert.Equal(t, "security", updated.CustomMetadata["owner"])

	before, err := core.namespaceStore.ListAllNamespaces(ctx, true)
	require.NoError(t, err)
	called = false
	_, err = core.namespaceStore.UpdateNamespaceByPath(ctx, "ghost", never(&called))
	require.ErrorIs(t, err, ErrNamespaceNotFound)
	assert.False(t, called, "the callback never sees a namespace made up for the path")
	ghost, err := core.namespaceStore.GetNamespaceByPath(ctx, "ghost/")
	require.NoError(t, err)
	assert.Nil(t, ghost, "an update never creates")

	_, err = core.namespaceStore.CreateNamespaceByPath(ctx, "team/dev", nil)
	require.NoError(t, err)
	_, err = core.namespaceStore.CreateNamespaceByPath(ctx, "team/dev", never(&called))
	require.ErrorIs(t, err, ErrNamespaceAlreadyExists)
	_, err = core.namespaceStore.UpdateNamespaceByPath(ctx, "team/ghost", never(&called))
	require.ErrorIs(t, err, ErrNamespaceNotFound)
	assert.False(t, called)

	after, err := core.namespaceStore.ListAllNamespaces(ctx, true)
	require.NoError(t, err)
	assert.Len(t, after, len(before)+1, "only team/dev was made")
}

// TestNamespaceStore_ModifyNamespaceByPath_RootRefused tests that modifying root namespace is refused
func TestNamespaceStore_ModifyNamespaceByPath_RootRefused(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Try to modify root namespace (empty path)
	_, err := core.namespaceStore.ModifyNamespaceByPath(ctx, "", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		return ns, nil
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to modify root namespace")
	assert.Equal(t, http.StatusBadRequest, wlogical.GetErrorCode(err))
}

// A namespace's own record is out of reach from inside it: an empty path there
// names the namespace itself, and is refused like root's.
func TestNamespaceStore_ModifyNamespaceByPath_SelfRefused(t *testing.T) {
	core := createTestCore(t)
	rootCtx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	_, err := core.namespaceStore.ModifyNamespaceByPath(rootCtx, "team", nil)
	require.NoError(t, err)
	team, err := core.namespaceStore.GetNamespaceByPath(rootCtx, "team")
	require.NoError(t, err)
	teamCtx := namespace.ContextWithNamespace(context.Background(), team)

	called := false
	_, err = core.namespaceStore.ModifyNamespaceByPath(teamCtx, "", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		called = true
		ns.EnableBuiltinRoles = true
		return ns, nil
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to modify a namespace from inside it")
	assert.Equal(t, http.StatusBadRequest, wlogical.GetErrorCode(err))
	assert.False(t, called, "the callback never runs")

	// Its children are still its to write.
	child, err := core.namespaceStore.ModifyNamespaceByPath(teamCtx, "dev", nil)
	require.NoError(t, err)
	assert.Equal(t, "team/dev/", child.Path)
}

// TestNamespaceStore_ListAllNamespaces tests listing all namespaces
func TestNamespaceStore_ListAllNamespaces(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create some namespaces
	for _, path := range []string{"ns1/", "ns2/", "ns3/"} {
		ns := &namespace.Namespace{Path: path}
		err := core.namespaceStore.SetNamespace(ctx, ns)
		require.NoError(t, err)
	}

	// List all including root
	namespaces, err := core.namespaceStore.ListAllNamespaces(ctx, true)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(namespaces), 4) // root + 3 created

	// List all excluding root
	namespacesNoRoot, err := core.namespaceStore.ListAllNamespaces(ctx, false)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(namespacesNoRoot), 3)

	// Verify root is not in the list
	for _, ns := range namespacesNoRoot {
		assert.NotEqual(t, namespace.RootNamespaceID, ns.ID)
	}
}

// TestNamespaceStore_ListNamespaces tests listing namespaces with options
func TestNamespaceStore_ListNamespaces(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create parent namespace
	parentNs := &namespace.Namespace{Path: "parent/"}
	err := core.namespaceStore.SetNamespace(ctx, parentNs)
	require.NoError(t, err)

	// Create child namespace under parent
	parentCtx := namespace.ContextWithNamespace(context.Background(), parentNs)
	childNs := &namespace.Namespace{Path: "parent/child/"}
	err = core.namespaceStore.SetNamespace(parentCtx, childNs)
	require.NoError(t, err)

	// List namespaces from root (non-recursive, no parent)
	namespaces, err := core.namespaceStore.ListNamespaces(ctx, false, false)
	require.NoError(t, err)

	// Should include parent but not child (non-recursive)
	var hasParent, hasChild bool
	for _, ns := range namespaces {
		if ns.Path == "parent/" {
			hasParent = true
		}
		if ns.Path == "parent/child/" {
			hasChild = true
		}
	}
	assert.True(t, hasParent, "parent should be in list")
	assert.False(t, hasChild, "child should not be in non-recursive list")
}

// TestNamespaceStore_ListNamespaces_Recursive tests recursive listing
func TestNamespaceStore_ListNamespaces_Recursive(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create parent namespace
	parentNs := &namespace.Namespace{Path: "recursive-parent/"}
	err := core.namespaceStore.SetNamespace(ctx, parentNs)
	require.NoError(t, err)

	// Create child namespace under parent
	parentCtx := namespace.ContextWithNamespace(context.Background(), parentNs)
	childNs := &namespace.Namespace{Path: "recursive-parent/child/"}
	err = core.namespaceStore.SetNamespace(parentCtx, childNs)
	require.NoError(t, err)

	// List namespaces recursively
	namespaces, err := core.namespaceStore.ListNamespaces(ctx, false, true)
	require.NoError(t, err)

	// Should include both parent and child
	var hasParent, hasChild bool
	for _, ns := range namespaces {
		if ns.Path == "recursive-parent/" {
			hasParent = true
		}
		if ns.Path == "recursive-parent/child/" {
			hasChild = true
		}
	}
	assert.True(t, hasParent, "parent should be in recursive list")
	assert.True(t, hasChild, "child should be in recursive list")
}

// TestNamespaceStore_DeleteNamespace tests deleting a namespace
func TestNamespaceStore_DeleteNamespace(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a namespace
	newNs := &namespace.Namespace{Path: "to-delete/"}
	err := core.namespaceStore.SetNamespace(ctx, newNs)
	require.NoError(t, err)

	// Verify it exists
	retrieved, err := core.namespaceStore.GetNamespaceByPath(ctx, "to-delete/")
	require.NoError(t, err)
	require.NotNil(t, retrieved)

	// Delete it
	status, err := core.namespaceStore.DeleteNamespace(ctx, "to-delete/")
	require.NoError(t, err)
	assert.NotEmpty(t, status)

	// Verify it's gone (or tainted)
	retrieved, err = core.namespaceStore.GetNamespaceByPath(ctx, "to-delete/")
	require.NoError(t, err)
	// Either nil or tainted
	if retrieved != nil {
		assert.True(t, retrieved.Tainted)
	}
}

// TestNamespaceStore_DeleteNamespace_WithChildren tests deleting namespace with children fails
func TestNamespaceStore_DeleteNamespace_WithChildren(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create parent namespace
	parentNs := &namespace.Namespace{Path: "parent-delete/"}
	err := core.namespaceStore.SetNamespace(ctx, parentNs)
	require.NoError(t, err)

	// Create child namespace
	parentCtx := namespace.ContextWithNamespace(context.Background(), parentNs)
	childNs := &namespace.Namespace{Path: "parent-delete/child/"}
	err = core.namespaceStore.SetNamespace(parentCtx, childNs)
	require.NoError(t, err)

	// A parent with children is refused as a conflict, and stays.
	_, err = core.namespaceStore.DeleteNamespace(ctx, "parent-delete/")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "containing child namespaces")
	assert.Equal(t, http.StatusConflict, wlogical.GetErrorCode(err))
	got, err := core.namespaceStore.GetNamespaceByPath(ctx, "parent-delete/")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.False(t, got.Tainted)
}

// Root is never deleted, and a namespace is deleted from its parent, never
// from inside it: both are bad requests, and nothing is tainted.
func TestNamespaceStore_DeleteNamespace_RootAndSelfRefused(t *testing.T) {
	core := createTestCore(t)
	rootCtx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	_, err := core.namespaceStore.DeleteNamespace(rootCtx, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to delete root namespace")
	assert.Equal(t, http.StatusBadRequest, wlogical.GetErrorCode(err))

	team := nsModify(t, core, rootCtx, "team", nil)
	teamCtx := namespace.ContextWithNamespace(context.Background(), team)
	_, err = core.namespaceStore.DeleteNamespace(teamCtx, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to delete a namespace from inside it")
	assert.Equal(t, http.StatusBadRequest, wlogical.GetErrorCode(err))
	got, err := core.namespaceStore.GetNamespaceByPath(rootCtx, "team/")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.False(t, got.Tainted, "a refused delete starts nothing")

	// From its parent it is deleted.
	status, err := core.namespaceStore.DeleteNamespace(rootCtx, "team")
	require.NoError(t, err)
	assert.NotEmpty(t, status)
}

// TestNamespaceStore_ChildNamespaceStorage tests that child namespaces are stored correctly
func TestNamespaceStore_ChildNamespaceStorage(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create parent namespace
	parentNs := &namespace.Namespace{Path: "storage-parent/"}
	err := core.namespaceStore.SetNamespace(ctx, parentNs)
	require.NoError(t, err)

	// Create child namespace under parent
	parentCtx := namespace.ContextWithNamespace(context.Background(), parentNs)
	childNs := &namespace.Namespace{Path: "storage-parent/storage-child/"}
	err = core.namespaceStore.SetNamespace(parentCtx, childNs)
	require.NoError(t, err)

	// Create grandchild namespace
	childCtx := namespace.ContextWithNamespace(context.Background(), childNs)
	grandchildNs := &namespace.Namespace{Path: "storage-parent/storage-child/grandchild/"}
	err = core.namespaceStore.SetNamespace(childCtx, grandchildNs)
	require.NoError(t, err)

	// Verify all can be retrieved
	retrieved, err := core.namespaceStore.GetNamespaceByPath(ctx, "storage-parent/")
	require.NoError(t, err)
	require.NotNil(t, retrieved)
	assert.Equal(t, "storage-parent/", retrieved.Path)

	retrieved, err = core.namespaceStore.GetNamespaceByPath(ctx, "storage-parent/storage-child/")
	require.NoError(t, err)
	require.NotNil(t, retrieved)
	assert.Equal(t, "storage-parent/storage-child/", retrieved.Path)

	retrieved, err = core.namespaceStore.GetNamespaceByPath(ctx, "storage-parent/storage-child/grandchild/")
	require.NoError(t, err)
	require.NotNil(t, retrieved)
	assert.Equal(t, "storage-parent/storage-child/grandchild/", retrieved.Path)
}

// TestNamespaceStore_ChildNamespaceFromRootContext tests creating child namespaces from root context
// This tests the fix for storing child namespaces in the correct parent's storage view
func TestNamespaceStore_ChildNamespaceFromRootContext(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// First create parent namespace from root context
	parentEntry, err := core.namespaceStore.ModifyNamespaceByPath(ctx, "root-parent", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		return ns, nil
	})
	require.NoError(t, err)
	require.NotNil(t, parentEntry)
	assert.Equal(t, "root-parent/", parentEntry.Path)

	// Now create child namespace - must be done from parent context
	parentCtx := namespace.ContextWithNamespace(context.Background(), parentEntry)
	childEntry, err := core.namespaceStore.ModifyNamespaceByPath(parentCtx, "child", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		return ns, nil
	})
	require.NoError(t, err)
	require.NotNil(t, childEntry)
	assert.Equal(t, "root-parent/child/", childEntry.Path)

	// Verify both can be retrieved from root context
	retrieved, err := core.namespaceStore.GetNamespaceByPath(ctx, "root-parent/")
	require.NoError(t, err)
	require.NotNil(t, retrieved)

	retrieved, err = core.namespaceStore.GetNamespaceByPath(ctx, "root-parent/child/")
	require.NoError(t, err)
	require.NotNil(t, retrieved)
}

// TestNamespaceStore_ResolveNamespaceFromRequest tests resolving namespace from request
func TestNamespaceStore_ResolveNamespaceFromRequest(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a namespace
	ns := &namespace.Namespace{Path: "resolve-test/"}
	err := core.namespaceStore.SetNamespace(ctx, ns)
	require.NoError(t, err)

	// Test resolution with header
	resolved, remainingPath := core.namespaceStore.ResolveNamespaceFromRequest("resolve-test", "some/path")
	require.NotNil(t, resolved)
	assert.Equal(t, "resolve-test/", resolved.Path)
	assert.Equal(t, "some/path", remainingPath)

	// Test resolution with empty header (root namespace)
	resolved, remainingPath = core.namespaceStore.ResolveNamespaceFromRequest("", "some/path")
	require.NotNil(t, resolved)
	assert.Equal(t, namespace.RootNamespaceID, resolved.ID)
}

// TestNamespaceStore_GetNamespaceByLongestPrefix tests prefix matching
func TestNamespaceStore_GetNamespaceByLongestPrefix(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create namespace hierarchy
	ns1 := &namespace.Namespace{Path: "prefix/"}
	err := core.namespaceStore.SetNamespace(ctx, ns1)
	require.NoError(t, err)

	ns1Ctx := namespace.ContextWithNamespace(context.Background(), ns1)
	ns2 := &namespace.Namespace{Path: "prefix/sub/"}
	err = core.namespaceStore.SetNamespace(ns1Ctx, ns2)
	require.NoError(t, err)

	// Test prefix matching
	matched, remainder := core.namespaceStore.GetNamespaceByLongestPrefix(ctx, "prefix/sub/something/else")
	require.NotNil(t, matched)
	assert.Equal(t, "prefix/sub/", matched.Path)
	assert.Equal(t, "something/else", remainder)

	// Test partial prefix matching
	matched, remainder = core.namespaceStore.GetNamespaceByLongestPrefix(ctx, "prefix/other")
	require.NotNil(t, matched)
	assert.Equal(t, "prefix/", matched.Path)
	assert.Equal(t, "other", remainder)
}

// TestNamespaceStore_LockUnlockNamespace tests namespace locking
func TestNamespaceStore_LockUnlockNamespace(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a namespace
	ns := &namespace.Namespace{Path: "lock-test/"}
	err := core.namespaceStore.SetNamespace(ctx, ns)
	require.NoError(t, err)

	// Lock the namespace
	unlockKey, err := core.namespaceStore.LockNamespace(ctx, "lock-test/")
	require.NoError(t, err)
	assert.NotEmpty(t, unlockKey)

	// Verify it's locked
	locked, err := core.namespaceStore.GetNamespaceByPath(ctx, "lock-test/")
	require.NoError(t, err)
	require.NotNil(t, locked)
	assert.True(t, locked.Locked)

	// Unlock with wrong key
	err = core.namespaceStore.UnlockNamespace(ctx, "wrong-key", "lock-test/")
	require.Error(t, err)

	// Unlock with correct key
	err = core.namespaceStore.UnlockNamespace(ctx, unlockKey, "lock-test/")
	require.NoError(t, err)

	// Verify it's unlocked
	unlocked, err := core.namespaceStore.GetNamespaceByPath(ctx, "lock-test/")
	require.NoError(t, err)
	require.NotNil(t, unlocked)
	assert.False(t, unlocked.Locked)
}

// TestNamespaceStore_CustomMetadata tests custom metadata handling
func TestNamespaceStore_CustomMetadata(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create namespace with custom metadata
	ns := &namespace.Namespace{
		Path: "metadata-test/",
		CustomMetadata: map[string]string{
			"environment": "production",
			"team":        "platform",
			"cost-center": "12345",
		},
	}
	err := core.namespaceStore.SetNamespace(ctx, ns)
	require.NoError(t, err)

	// Retrieve and verify metadata
	retrieved, err := core.namespaceStore.GetNamespaceByPath(ctx, "metadata-test/")
	require.NoError(t, err)
	require.NotNil(t, retrieved)
	assert.Equal(t, "production", retrieved.CustomMetadata["environment"])
	assert.Equal(t, "platform", retrieved.CustomMetadata["team"])
	assert.Equal(t, "12345", retrieved.CustomMetadata["cost-center"])
}

// TestNamespaceStore_UniqueIdentifiers tests that identifiers are unique
func TestNamespaceStore_UniqueIdentifiers(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	ids := make(map[string]bool)
	uuids := make(map[string]bool)

	// Create multiple namespaces
	for i := 0; i < 10; i++ {
		ns := &namespace.Namespace{
			Path: "unique-" + string(rune('a'+i)) + "/",
		}
		err := core.namespaceStore.SetNamespace(ctx, ns)
		require.NoError(t, err)

		// Verify ID and UUID are unique
		assert.False(t, ids[ns.ID], "ID should be unique: %s", ns.ID)
		assert.False(t, uuids[ns.UUID], "UUID should be unique: %s", ns.UUID)

		ids[ns.ID] = true
		uuids[ns.UUID] = true
	}
}

// TestNamespaceStore_ConcurrentAccess tests concurrent access to namespace store
func TestNamespaceStore_ConcurrentAccess(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a namespace first
	ns := &namespace.Namespace{Path: "concurrent/"}
	err := core.namespaceStore.SetNamespace(ctx, ns)
	require.NoError(t, err)

	// Run concurrent reads
	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func() {
			for j := 0; j < 100; j++ {
				_, err := core.namespaceStore.GetNamespaceByPath(ctx, "concurrent/")
				assert.NoError(t, err)
			}
			done <- true
		}()
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}
}

// TestNamespaceStore_PathCanonicalizing tests that paths are properly canonicalized
func TestNamespaceStore_PathCanonicalizing(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create namespace with path without trailing slash
	entry, err := core.namespaceStore.ModifyNamespaceByPath(ctx, "no-slash", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		return ns, nil
	})
	require.NoError(t, err)
	assert.Equal(t, "no-slash/", entry.Path) // Should have trailing slash added

	// Verify it can be retrieved with both forms
	retrieved, err := core.namespaceStore.GetNamespaceByPath(ctx, "no-slash/")
	require.NoError(t, err)
	require.NotNil(t, retrieved)

	retrieved, err = core.namespaceStore.GetNamespaceByPath(ctx, "no-slash")
	require.NoError(t, err)
	require.NotNil(t, retrieved)
}

// TestNamespaceStore_NamespaceClone tests that retrieved namespaces are cloned
func TestNamespaceStore_NamespaceClone(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create namespace
	ns := &namespace.Namespace{
		Path:           "clone-test/",
		CustomMetadata: map[string]string{"key": "original"},
	}
	err := core.namespaceStore.SetNamespace(ctx, ns)
	require.NoError(t, err)

	// Get the namespace
	retrieved1, err := core.namespaceStore.GetNamespaceByPath(ctx, "clone-test/")
	require.NoError(t, err)

	// Modify the retrieved copy
	retrieved1.CustomMetadata["key"] = "modified"

	// Get it again
	retrieved2, err := core.namespaceStore.GetNamespaceByPath(ctx, "clone-test/")
	require.NoError(t, err)

	// Original should be unchanged (if properly cloned)
	// Note: This depends on implementation - some may not clone
	assert.Equal(t, "original", retrieved2.CustomMetadata["key"])
}

// TestNamespaceStore_StoragePersistence tests that namespaces survive reload from storage
func TestNamespaceStore_StoragePersistence(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create parent namespace
	parentNs := &namespace.Namespace{
		Path:           "persist-parent/",
		CustomMetadata: map[string]string{"env": "test"},
	}
	err := core.namespaceStore.SetNamespace(ctx, parentNs)
	require.NoError(t, err)

	// Create child namespace under parent
	parentCtx := namespace.ContextWithNamespace(context.Background(), parentNs)
	childNs := &namespace.Namespace{
		Path:           "persist-parent/persist-child/",
		CustomMetadata: map[string]string{"level": "child"},
	}
	err = core.namespaceStore.SetNamespace(parentCtx, childNs)
	require.NoError(t, err)

	// Save the UUIDs and IDs for verification after reload
	parentUUID := parentNs.UUID
	parentID := parentNs.ID
	childUUID := childNs.UUID
	childID := childNs.ID

	// Create a new namespace store using the same barrier storage
	// This simulates a server restart
	nsLogger := core.logger.WithSystem("namespace")
	newNsStore, err := NewNamespaceStore(ctx, core, nsLogger)
	require.NoError(t, err)
	require.NotNil(t, newNsStore)

	// Verify parent namespace was reloaded
	reloadedParent, err := newNsStore.GetNamespaceByPath(ctx, "persist-parent/")
	require.NoError(t, err)
	require.NotNil(t, reloadedParent, "parent namespace should survive reload")
	assert.Equal(t, parentUUID, reloadedParent.UUID)
	assert.Equal(t, parentID, reloadedParent.ID)
	assert.Equal(t, "test", reloadedParent.CustomMetadata["env"])

	// Verify child namespace was reloaded
	reloadedChild, err := newNsStore.GetNamespaceByPath(ctx, "persist-parent/persist-child/")
	require.NoError(t, err)
	require.NotNil(t, reloadedChild, "child namespace should survive reload")
	assert.Equal(t, childUUID, reloadedChild.UUID)
	assert.Equal(t, childID, reloadedChild.ID)
	assert.Equal(t, "child", reloadedChild.CustomMetadata["level"])
}

// TestNamespaceStore_DeepHierarchyPersistence tests deep namespace hierarchy persistence
func TestNamespaceStore_DeepHierarchyPersistence(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a 3-level hierarchy: level1 -> level2 -> level3
	level1 := &namespace.Namespace{Path: "level1/"}
	err := core.namespaceStore.SetNamespace(ctx, level1)
	require.NoError(t, err)

	level1Ctx := namespace.ContextWithNamespace(context.Background(), level1)
	level2 := &namespace.Namespace{Path: "level1/level2/"}
	err = core.namespaceStore.SetNamespace(level1Ctx, level2)
	require.NoError(t, err)

	level2Ctx := namespace.ContextWithNamespace(context.Background(), level2)
	level3 := &namespace.Namespace{Path: "level1/level2/level3/"}
	err = core.namespaceStore.SetNamespace(level2Ctx, level3)
	require.NoError(t, err)

	// Save UUIDs for verification
	level1UUID := level1.UUID
	level2UUID := level2.UUID
	level3UUID := level3.UUID

	// Simulate restart by creating new namespace store
	nsLogger := core.logger.WithSystem("namespace")
	newNsStore, err := NewNamespaceStore(ctx, core, nsLogger)
	require.NoError(t, err)

	// Verify all levels survived reload
	reloaded1, err := newNsStore.GetNamespaceByPath(ctx, "level1/")
	require.NoError(t, err)
	require.NotNil(t, reloaded1, "level1 should survive reload")
	assert.Equal(t, level1UUID, reloaded1.UUID)

	reloaded2, err := newNsStore.GetNamespaceByPath(ctx, "level1/level2/")
	require.NoError(t, err)
	require.NotNil(t, reloaded2, "level2 should survive reload")
	assert.Equal(t, level2UUID, reloaded2.UUID)

	reloaded3, err := newNsStore.GetNamespaceByPath(ctx, "level1/level2/level3/")
	require.NoError(t, err)
	require.NotNil(t, reloaded3, "level3 should survive reload")
	assert.Equal(t, level3UUID, reloaded3.UUID)
}

// TestNamespaceStore_MultipleChildrenPersistence tests multiple siblings at same level
func TestNamespaceStore_MultipleChildrenPersistence(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create parent
	parent := &namespace.Namespace{Path: "multi-parent/"}
	err := core.namespaceStore.SetNamespace(ctx, parent)
	require.NoError(t, err)

	// Create multiple children
	parentCtx := namespace.ContextWithNamespace(context.Background(), parent)
	childPaths := []string{"multi-parent/child-a/", "multi-parent/child-b/", "multi-parent/child-c/"}
	childUUIDs := make(map[string]string)

	for _, path := range childPaths {
		child := &namespace.Namespace{Path: path}
		err := core.namespaceStore.SetNamespace(parentCtx, child)
		require.NoError(t, err)
		childUUIDs[path] = child.UUID
	}

	// Simulate restart
	nsLogger := core.logger.WithSystem("namespace")
	newNsStore, err := NewNamespaceStore(ctx, core, nsLogger)
	require.NoError(t, err)

	// Verify all children survived
	for _, path := range childPaths {
		reloaded, err := newNsStore.GetNamespaceByPath(ctx, path)
		require.NoError(t, err)
		require.NotNil(t, reloaded, "child at %s should survive reload", path)
		assert.Equal(t, childUUIDs[path], reloaded.UUID)
	}
}

// TestNamespaceStore_ParentMustExist tests that child creation fails if parent doesn't exist
func TestNamespaceStore_ParentMustExist(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Try to create a child namespace when parent doesn't exist
	// This should fail because "nonexistent-parent/" doesn't exist
	_, err := core.namespaceStore.ModifyNamespaceByPath(ctx, "nonexistent-parent/child", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		return ns, nil
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing parent")
	assert.Equal(t, http.StatusBadRequest, wlogical.GetErrorCode(err), "a missing parent is the caller's mistake")
}

// TestNamespaceStore_TaintedNamespace tests that tainted namespaces cannot be modified
func TestNamespaceStore_TaintedNamespace(t *testing.T) {
	core := createTestCore(t)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a namespace
	ns := &namespace.Namespace{Path: "to-taint/"}
	err := core.namespaceStore.SetNamespace(ctx, ns)
	require.NoError(t, err)

	// Delete it (which should taint it). With its jobs stopped, the store keeps
	// the deletion queued: run, it would free the path.
	core.namespaceStore.deletionDispatcher.Stop()
	_, err = core.namespaceStore.DeleteNamespace(ctx, "to-taint/")
	require.NoError(t, err)

	// Try to modify the tainted namespace
	_, err = core.namespaceStore.ModifyNamespaceByPath(ctx, "to-taint", func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		ns.CustomMetadata["should"] = "fail"
		return ns, nil
	})
	// Should fail because namespace is tainted
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tainted")
	assert.Equal(t, http.StatusConflict, wlogical.GetErrorCode(err), "the path is taken until the deletion completes")

	// A create there is the same conflict, not "already exists": the path frees
	// up once the deletion is done.
	_, err = core.namespaceStore.CreateNamespaceByPath(ctx, "to-taint", nil)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNamespaceAlreadyExists)
	assert.Equal(t, http.StatusConflict, wlogical.GetErrorCode(err))
}

// namespaceTestJob runs a function on the namespace job dispatcher.
type namespaceTestJob struct {
	run func()
}

func (j *namespaceTestJob) Execute() error  { j.run(); return nil }
func (j *namespaceTestJob) OnFailure(error) {}

// TestPreSeal_WaitsForNamespaceJobs tests that a seal stops the namespace jobs
// before tearing down what they read.
func TestPreSeal_WaitsForNamespaceJobs(t *testing.T) {
	core := createTestCore(t)

	started := make(chan struct{})
	release := make(chan struct{})
	var managerPresent bool
	core.namespaceStore.deletionDispatcher.AddJob(&namespaceTestJob{run: func() {
		close(started)
		<-release
		managerPresent = core.credentialManager != nil
	}}, "test-queue")

	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("namespace job never started")
	}

	sealed := make(chan struct{})
	go func() {
		defer close(sealed)
		_ = core.preSeal()
	}()

	select {
	case <-sealed:
		close(release)
		t.Fatal("preSeal returned while a namespace job was still running")
	case <-time.After(200 * time.Millisecond):
	}

	close(release)
	select {
	case <-sealed:
	case <-time.After(30 * time.Second):
		t.Fatal("preSeal did not return after the namespace job finished")
	}
	assert.True(t, managerPresent, "credential manager was torn down under a running namespace job")
}

// TestNamespaceStore_ClearNamespaceResources tests that clearNamespaceResources
// properly cleans up all namespace-scoped resources.
func TestNamespaceStore_ClearNamespaceResources(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	// Manually create a namespace entry to avoid the mountsLock deadlock
	// in createMounts (pre-existing issue with recursive lock acquisition).
	childNs := &namespace.Namespace{
		ID:   "cleanup-ns",
		UUID: "cleanup-ns-uuid",
		Path: "cleanup-test/",
	}

	nsCtx := namespace.ContextWithNamespace(context.Background(), childNs)

	// --- Set up expiration manager and rotation manager ---
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	core.expirationManager = NewExpirationManager(core, log, nil)
	core.expirationManager.Start()
	defer core.expirationManager.Stop()

	core.rotationManager = NewRotationManager(core, log.WithSubsystem("rotation"), nil)
	core.rotationManager.Start()
	defer core.rotationManager.Stop()

	core.credConfigStore.rotationManager = core.rotationManager

	// --- Populate resources in the child namespace ---

	// Create tokens
	for i := 0; i < 3; i++ {
		authData := &AuthData{
			PrincipalID: "user",
			ExpireAt:    time.Now().Add(1 * time.Hour),
			Policies:    []string{"default"},
		}
		_, err := core.tokenStore.GenerateToken(nsCtx, TypeServiceToken, authData)
		require.NoError(t, err)
	}

	// Create credential source and spec
	require.NoError(t, core.credConfigStore.CreateSource(nsCtx, &credential.CredSource{
		Name: "test-src",
		Type: "local",
	}))
	require.NoError(t, core.credConfigStore.CreateSpec(nsCtx, &credential.CredSpec{
		Name:   "test-spec",
		Type:   "github_token",
		Source: "test-src",
		MinTTL: 1 * time.Minute,
		MaxTTL: 1 * time.Hour,
		Config: credential.NewConfig(map[string]string{
			"token": "test-token",
		}),
	}))

	// Register rotation entry
	require.NoError(t, core.rotationManager.RegisterSource(nsCtx, "test-src", "local", 1*time.Hour))

	// Register expiration entries
	require.NoError(t, core.expirationManager.RegisterToken(nsCtx, "exp-token-1", 10*time.Minute, false))

	// --- Verify resources exist ---
	specs, err := core.credConfigStore.ListSpecs(nsCtx)
	require.NoError(t, err)
	assert.Len(t, specs, 1)

	sources, err := core.credConfigStore.ListSources(nsCtx)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(sources), 2) // test-src + built-in local

	assert.True(t, core.expirationManager.GetPendingCount() > 0)

	// --- Clear namespace resources ---
	err = core.namespaceStore.clearNamespaceResources(nsCtx, childNs)
	require.NoError(t, err)

	// --- Verify all resources are cleaned ---

	// Tokens should be gone
	keys, err := core.tokenStore.storage.List(context.Background(), tokenIDPrefix)
	require.NoError(t, err)
	for _, key := range keys {
		entry, loadErr := core.tokenStore.loadToken(key)
		if loadErr != nil {
			continue
		}
		assert.NotEqual(t, childNs.ID, entry.NamespaceID,
			"no tokens for deleted namespace should remain")
	}

	// Credential specs should be gone
	specs, err = core.credConfigStore.ListSpecs(nsCtx)
	require.NoError(t, err)
	assert.Len(t, specs, 0)

	// User credential sources should be gone (only built-in local remains)
	sources, err = core.credConfigStore.ListSources(nsCtx)
	require.NoError(t, err)
	assert.Len(t, sources, 1)
	assert.Equal(t, "local", sources[0].Name)

	// Rotation entries should be gone
	_, loaded := core.rotationManager.entries.Load(
		buildRotationKey(childNs.UUID, "test-src"))
	assert.False(t, loaded, "rotation entry should be cleaned")
}

// TestNamespaceStore_ClearNamespaceResources_NilManagers tests that clearNamespaceResources
// handles nil managers gracefully.
func TestNamespaceStore_ClearNamespaceResources_NilManagers(t *testing.T) {
	core := createTestCore(t)

	childNs := &namespace.Namespace{
		ID:   "nil-mgr-ns",
		UUID: "nil-mgr-ns-uuid",
		Path: "nil-mgr-test/",
	}
	nsCtx := namespace.ContextWithNamespace(context.Background(), childNs)

	// Ensure managers are nil (they are by default in createTestCore)
	assert.Nil(t, core.rotationManager)
	assert.Nil(t, core.expirationManager)

	// clearNamespaceResources should not panic with nil managers
	err := core.namespaceStore.clearNamespaceResources(nsCtx, childNs)
	require.NoError(t, err)
}

// TestNamespaceStore_CleanupRemovesEveryMountByClass asserts that both namespace
// cleanups, the delete (clearNamespaceResources) and the rollback of a failed
// create (undoCreateMounts), remove a provider and an auth method, whether they
// share a name or not. Each entry is unmounted by its own class: an auth
// method is never found by its provider path any more.
func TestNamespaceStore_CleanupRemovesEveryMountByClass(t *testing.T) {
	cleanups := map[string]func(core *Core, nsCtx context.Context, ns *namespace.Namespace){
		"delete": func(core *Core, nsCtx context.Context, ns *namespace.Namespace) {
			require.NoError(t, core.namespaceStore.clearNamespaceResources(nsCtx, ns))
		},
		"undo create": func(core *Core, nsCtx context.Context, ns *namespace.Namespace) {
			require.True(t, core.namespaceStore.undoCreateMounts(nsCtx, ns))
		},
	}
	names := map[string][2]string{
		"one name":        {"jwt", "jwt"},
		"different names": {"openai", "agents"},
	}

	for cleanupName, cleanup := range cleanups {
		for namesName, pair := range names {
			t.Run(cleanupName+", "+namesName, func(t *testing.T) {
				core := createTestCore(t)
				core.providers["mock"] = MockProviderFactory
				core.authMethods["mock"] = MockProviderFactory
				ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

				require.NoError(t, core.namespaceStore.SetNamespace(ctx, &namespace.Namespace{Path: "mounts-ns/"}))
				ns, err := core.namespaceStore.GetNamespaceByPath(ctx, "mounts-ns/")
				require.NoError(t, err)
				require.NotNil(t, ns)
				nsCtx := namespace.ContextWithNamespace(context.Background(), ns)

				provider := &MountEntry{Path: pair[0], Type: "mock", Class: mountClassProvider}
				require.NoError(t, core.mount(nsCtx, provider))
				auth := &MountEntry{Path: pair[1], Type: "mock", Class: mountClassAuth}
				require.NoError(t, core.mount(nsCtx, auth))
				require.NotNil(t, core.router.MatchingMountEntry(nsCtx, provider.Path), "the provider is mounted")
				require.NotNil(t, core.router.MatchingMountEntry(nsCtx, authRoutePrefix+auth.Path), "the auth method is mounted")

				cleanup(core, nsCtx, ns)

				core.mountsLock.RLock()
				providers, err := core.mounts.findAllNamespaceMounts(nsCtx)
				core.mountsLock.RUnlock()
				require.NoError(t, err)
				assert.Empty(t, providers, "no entry of the namespace is left in the mount table")

				core.authLock.RLock()
				auths, err := core.auth.findAllNamespaceMounts(nsCtx)
				core.authLock.RUnlock()
				require.NoError(t, err)
				assert.Empty(t, auths, "no entry of the namespace is left in the auth table")
			})
		}
	}
}

// TestNamespaceStore_ClearNamespaceResourcesClosesDrivers asserts that deleting a
// namespace releases the credential drivers its sources left behind.
//
// Nothing closed them before: CloseAllDriversForNamespace existed across three
// layers with no production caller, so every driver in a deleted namespace kept its
// HTTP clients, pooled connections and cached upstream tokens for the life of the
// process.
func TestNamespaceStore_ClearNamespaceResourcesClosesDrivers(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	driver := &mockRotatableDriver{supportsRotation: true}
	require.NoError(t, core.credentialDriverRegistry.RegisterFactory(&mockDriverFactory{driver: driver}))

	// Rebuild the manager so it resolves through the registry the mock is in.
	credManager, err := credential.NewManager(
		core.credentialTypeRegistry, core.credentialDriverRegistry, core.credConfigStore, core.logger)
	require.NoError(t, err)
	core.credentialManager.Stop()
	core.credentialManager = credManager

	childNs := &namespace.Namespace{
		ID:   "driver-cleanup-ns",
		UUID: "driver-cleanup-ns-uuid",
		Path: "driver-cleanup/",
	}
	nsCtx := namespace.ContextWithNamespace(context.Background(), childNs)

	require.NoError(t, core.credConfigStore.CreateSource(nsCtx, &credential.CredSource{
		Name: "mock-src",
		Type: "mock",
	}))

	// Instantiate the driver, the way a mint would.
	_, err = core.credentialManager.GetOrCreateDriver(nsCtx, "mock-src")
	require.NoError(t, err)

	// The factory hands back one shared instance, so the connection probe that
	// source validation runs has already torn it down once. Measure the delta.
	before := driver.GetDriverCleanupCount()

	require.NoError(t, core.namespaceStore.clearNamespaceResources(nsCtx, childNs))

	assert.Equal(t, before+1, driver.GetDriverCleanupCount(),
		"deleting the namespace must close the drivers its sources created")
}

// nsRecordIn reports whether holder's view stores the record of the namespace
// with the given UUID.
func nsRecordIn(t *testing.T, c *Core, holder *namespace.Namespace, uuid string) bool {
	t.Helper()
	entry, err := NamespaceView(c.barrier, holder).SubView(namespaceStoreSubPath).Get(context.Background(), uuid)
	require.NoError(t, err)
	return entry != nil
}

// nsListView lists the namespace records holder's view stores.
func nsListView(t *testing.T, c *Core, holder *namespace.Namespace) []string {
	t.Helper()
	keys, err := NamespaceView(c.barrier, holder).SubView(namespaceStoreSubPath).List(context.Background(), "")
	require.NoError(t, err)
	return keys
}

// nsReload builds a second store over the same storage, as an unseal does.
func nsReload(t *testing.T, c *Core) *NamespaceStore {
	t.Helper()
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	reloaded, err := NewNamespaceStore(ctx, c, c.logger.WithSystem("namespace"))
	require.NoError(t, err)
	return reloaded
}

func nsModify(t *testing.T, c *Core, ctx context.Context, path string, metadata map[string]string) *namespace.Namespace {
	t.Helper()
	entry, err := c.namespaceStore.ModifyNamespaceByPath(ctx, path, func(ctx context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		if metadata != nil {
			ns.CustomMetadata = metadata
		}
		return ns, nil
	})
	require.NoError(t, err)
	return entry
}

// TestNamespaceStore_NestedCreateFromAncestor_Reloads creates nested namespaces
// by their full path from root: each record must land in its parent's view, so
// the tree loads whatever order storage lists the records in.
func TestNamespaceStore_NestedCreateFromAncestor_Reloads(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	acme := nsModify(t, core, ctx, "acme", nil)
	dev := nsModify(t, core, ctx, "acme/dev", nil)
	leaf := &namespace.Namespace{Path: "acme/dev/leaf/"}
	require.NoError(t, core.namespaceStore.SetNamespace(ctx, leaf))

	assert.True(t, nsRecordIn(t, core, acme, dev.UUID), "acme/dev/ is stored under acme/")
	assert.False(t, nsRecordIn(t, core, namespace.RootNamespace, dev.UUID), "acme/dev/ is not stored under root")
	assert.True(t, nsRecordIn(t, core, dev, leaf.UUID), "acme/dev/leaf/ is stored under acme/dev/")
	assert.False(t, nsRecordIn(t, core, namespace.RootNamespace, leaf.UUID), "acme/dev/leaf/ is not stored under root")

	reloaded := nsReload(t, core)
	for path, uuid := range map[string]string{"acme/": acme.UUID, "acme/dev/": dev.UUID, "acme/dev/leaf/": leaf.UUID} {
		got, err := reloaded.GetNamespaceByPath(ctx, path)
		require.NoError(t, err)
		require.NotNil(t, got, path)
		assert.Equal(t, uuid, got.UUID, path)
	}
}

// TestNamespaceStore_NestedUpdateFromAncestor_SingleRecord updates a namespace
// created by its parent from root: the update rewrites the one record rather
// than leaving a second copy in root's view.
func TestNamespaceStore_NestedUpdateFromAncestor_SingleRecord(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	acme := nsModify(t, core, ctx, "acme", nil)
	dev := nsModify(t, core, namespace.ContextWithNamespace(context.Background(), acme), "dev", nil)
	nsModify(t, core, ctx, "acme/dev", map[string]string{"env": "staging"})

	assert.True(t, nsRecordIn(t, core, acme, dev.UUID))
	assert.False(t, nsRecordIn(t, core, namespace.RootNamespace, dev.UUID))

	got, err := nsReload(t, core).GetNamespaceByPath(ctx, "acme/dev/")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "staging", got.CustomMetadata["env"])
}

// TestNamespaceStore_NestedDeleteFromAncestor_NotResurrected deletes a nested
// namespace from root: its record must go, or the next load brings the
// namespace back with its resources already cleared.
func TestNamespaceStore_NestedDeleteFromAncestor_NotResurrected(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	acme := nsModify(t, core, ctx, "acme", nil)
	dev := nsModify(t, core, namespace.ContextWithNamespace(context.Background(), acme), "dev", nil)

	_, err := core.namespaceStore.DeleteNamespace(ctx, "acme/dev")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		got, err := core.namespaceStore.GetNamespaceByPath(ctx, "acme/dev/")
		return err == nil && got == nil
	}, 5*time.Second, 10*time.Millisecond)

	assert.False(t, nsRecordIn(t, core, acme, dev.UUID))
	assert.False(t, nsRecordIn(t, core, namespace.RootNamespace, dev.UUID))

	got, err := nsReload(t, core).GetNamespaceByPath(ctx, "acme/dev/")
	require.NoError(t, err)
	assert.Nil(t, got, "a deleted namespace must not come back on reload")
}

// TestNamespaceStore_NestedFromParent_Unchanged keeps the parent-scoped form:
// create, update and delete from the parent's context.
func TestNamespaceStore_NestedFromParent_Unchanged(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	acme := nsModify(t, core, ctx, "acme", nil)
	acmeCtx := namespace.ContextWithNamespace(context.Background(), acme)
	dev := nsModify(t, core, acmeCtx, "dev", nil)
	nsModify(t, core, acmeCtx, "dev", map[string]string{"env": "dev"})

	assert.True(t, nsRecordIn(t, core, acme, dev.UUID))
	got, err := nsReload(t, core).GetNamespaceByPath(ctx, "acme/dev/")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "dev", got.CustomMetadata["env"])

	_, err = core.namespaceStore.DeleteNamespace(acmeCtx, "dev")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		got, err := core.namespaceStore.GetNamespaceByPath(ctx, "acme/dev/")
		return err == nil && got == nil
	}, 5*time.Second, 10*time.Millisecond)
	assert.False(t, nsRecordIn(t, core, acme, dev.UUID))
}

// TestNamespaceStore_LockFromAncestor locks and unlocks a nested namespace from
// root; the lock state survives a reload from the one record.
func TestNamespaceStore_LockFromAncestor(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	acme := nsModify(t, core, ctx, "acme", nil)
	dev := nsModify(t, core, ctx, "acme/dev", nil)

	key, err := core.namespaceStore.LockNamespace(ctx, "acme/dev/")
	require.NoError(t, err)
	assert.True(t, nsRecordIn(t, core, acme, dev.UUID))
	assert.False(t, nsRecordIn(t, core, namespace.RootNamespace, dev.UUID))

	got, err := nsReload(t, core).GetNamespaceByPath(ctx, "acme/dev/")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.True(t, got.Locked)

	require.NoError(t, core.namespaceStore.UnlockNamespace(ctx, key, "acme/dev/"))
	got, err = nsReload(t, core).GetNamespaceByPath(ctx, "acme/dev/")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.False(t, got.Locked)
}

// TestNamespaceStore_CreateOutsideRequestNamespace_Refused keeps the request
// namespace as the authority: a request in acme/ cannot write under other/.
func TestNamespaceStore_CreateOutsideRequestNamespace_Refused(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	acme := nsModify(t, core, ctx, "acme", nil)
	nsModify(t, core, ctx, "other", nil)

	err := core.namespaceStore.SetNamespace(namespace.ContextWithNamespace(context.Background(), acme), &namespace.Namespace{Path: "other/x/"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "lacks parent")
}

// TestNamespaceStore_CreateUnderBusyParent_Refused refuses a child under a
// parent that is being created or deleted, and writes nothing.
func TestNamespaceStore_CreateUnderBusyParent_Refused(t *testing.T) {
	for name, busy := range map[string]func(s *NamespaceStore, parent *namespace.Namespace){
		"in progress": func(s *NamespaceStore, parent *namespace.Namespace) { s.creationDeletionMap[parent.UUID] = true },
		"tainted":     func(s *NamespaceStore, parent *namespace.Namespace) { parent.Tainted = true },
	} {
		t.Run(name, func(t *testing.T) {
			core := createTestCore(t)
			ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
			acme := nsModify(t, core, ctx, "acme", nil)

			store := core.namespaceStore
			store.lock.Lock()
			busy(store, store.namespacesByPath.Get(acme.Path))
			store.lock.Unlock()

			_, err := store.ModifyNamespaceByPath(ctx, "acme/dev", nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "being created or deleted")
			assert.Equal(t, http.StatusConflict, wlogical.GetErrorCode(err))
			assert.Empty(t, nsListView(t, core, acme), "nothing is written under the parent")
		})
	}
}

// A namespace at a mount's path is a conflict, and is not created.
func TestNamespaceStore_CreateOverMount_Conflict(t *testing.T) {
	core := createTestCore(t)
	core.providers["mock"] = MockProviderFactory
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	require.NoError(t, core.mount(ctx, &MountEntry{Class: mountClassProvider, Type: "mock", Path: "billing/"}))

	_, err := core.namespaceStore.CreateNamespaceByPath(ctx, "billing", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "conflicts with existing mount")
	assert.Equal(t, http.StatusConflict, wlogical.GetErrorCode(err))
	got, err := core.namespaceStore.GetNamespaceByPath(ctx, "billing/")
	require.NoError(t, err)
	assert.Nil(t, got)
}
