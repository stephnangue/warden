package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-multierror"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/profiles"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/locking"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createMockCoreForAudit creates a Core instance configured for audit testing
func createMockCoreForAudit() *Core {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	router := NewRouter(log)

	return &Core{
		logger:       log,
		router:       router,
		mounts:       NewMountTable(),
		audit:        NewMountTable(),
		mountsLock:   locking.DeadlockRWMutex{},
		auditLock:    sync.RWMutex{},
		authMethods:  make(map[string]logical.Factory),
		providers:    make(map[string]logical.Factory),
		auditDevices: make(map[string]audit.Factory),
		tokenStore:   nil, // Not needed for audit tests
		auditManager: newMockAuditManagerFull(),
	}
}

// TestEnableAudit tests the EnableAudit method
func TestEnableAudit(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("enable audit with trailing slash added", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}

		entry := &MountEntry{
			Class:       mountClassAudit,
			Type:        "mock",
			Path:        "file",
			Description: "test audit",
			Config:      map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		require.NoError(t, err)
		assert.Equal(t, "file/", entry.Path)
	})

	t.Run("enable audit with empty path", func(t *testing.T) {
		core := createMockCoreForAudit()

		entry := &MountEntry{
			Class: mountClassAudit,
			Type:  "mock",
			Path:  "",
		}

		err := core.EnableAudit(ctx, entry, false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "backend path must be specified")
	})

	t.Run("enable audit path already in use - exact match", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}

		// Add existing entry to audit table
		core.audit.Entries = append(core.audit.Entries, &MountEntry{
			Path: "existing/",
			Type: "mock",
		})

		entry := &MountEntry{
			Class:  mountClassAudit,
			Type:   "mock",
			Path:   "existing/",
			Config: map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "path already in use")
	})

	t.Run("enable audit path already in use - prefix conflict new is prefix", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}

		// Add existing entry to audit table
		core.audit.Entries = append(core.audit.Entries, &MountEntry{
			Path: "sql/mysql/",
			Type: "mock",
		})

		entry := &MountEntry{
			Class:  mountClassAudit,
			Type:   "mock",
			Path:   "sql/",
			Config: map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "path already in use")
	})

	t.Run("enable audit path already in use - prefix conflict existing is prefix", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}

		// Add existing entry to audit table
		core.audit.Entries = append(core.audit.Entries, &MountEntry{
			Path: "sql/",
			Type: "mock",
		})

		entry := &MountEntry{
			Class:  mountClassAudit,
			Type:   "mock",
			Path:   "sql/mysql/",
			Config: map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "path already in use")
	})

	t.Run("enable audit generates accessor", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}

		entry := &MountEntry{
			Class:  mountClassAudit,
			Type:   "mock",
			Path:   "test/",
			Config: map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		require.NoError(t, err)
		assert.NotEmpty(t, entry.Accessor)
		assert.True(t, strings.HasPrefix(entry.Accessor, "audit_mock_"))
	})

	t.Run("enable audit with predefined accessor", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}

		entry := &MountEntry{
			Class:    mountClassAudit,
			Type:     "mock",
			Path:     "test/",
			Accessor: "custom_accessor_12345678",
			Config:   map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		require.NoError(t, err)
		assert.Equal(t, "custom_accessor_12345678", entry.Accessor)
	})

	t.Run("enable audit unsupported type", func(t *testing.T) {
		core := createMockCoreForAudit()

		entry := &MountEntry{
			Class:  mountClassAudit,
			Type:   "unsupported",
			Path:   "test/",
			Config: map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "not supported")
	})

	t.Run("enable audit backend creation returns nil", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["nilbackend"] = &mockAuditFactory{
			createFunc: func(ctx context.Context, mountPath, description, accessor string, config map[string]any) (audit.Device, error) {
				return nil, nil
			},
		}

		entry := &MountEntry{
			Class:  mountClassAudit,
			Type:   "nilbackend",
			Path:   "test/",
			Config: map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "nil backend")
	})

	t.Run("enable audit backend creation returns error", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["errorbackend"] = &mockAuditFactory{
			createErr: errors.New("creation failed"),
		}

		entry := &MountEntry{
			Class:  mountClassAudit,
			Type:   "errorbackend",
			Path:   "test/",
			Config: map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "creation failed")
	})

	t.Run("enable audit with test probe success", func(t *testing.T) {
		core := createMockCoreForAudit()
		mockDevice := newMockAuditDevice("test")
		core.auditDevices["testdevice"] = &mockAuditFactory{
			device: mockDevice,
		}

		entry := &MountEntry{
			Class:       mountClassAudit,
			Type:        "testdevice",
			Path:        "test/",
			Description: "test audit device",
			Config:      map[string]any{}, // No skip_test
		}

		err := core.EnableAudit(ctx, entry, false)
		require.NoError(t, err)

		// Verify the test probe was logged
		assert.Equal(t, 1, mockDevice.logRequestCalls)
	})

	// The manager already holds a device at the path, which the table does
	// not know of. The device just created is closed and the caller told:
	// it used to be left open, unregistered, and reported as enabled.
	t.Run("enable audit at a path the manager holds a device for", func(t *testing.T) {
		core := createMockCoreForAudit()
		mockManager := core.auditManager.(*mockAuditManagerFull)
		require.NoError(t, mockManager.RegisterDevice("test/", newMockAuditDevice("stale")))
		mockDevice := newMockAuditDevice("test")
		core.auditDevices["mock"] = &mockAuditFactory{device: mockDevice}

		err := core.EnableAudit(ctx, &MountEntry{
			Class:  mountClassAudit,
			Type:   "mock",
			Path:   "test/",
			Config: map[string]any{"skip_test": "true"},
		}, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to register audit device")
		assert.Equal(t, 1, mockDevice.closeCalls)
	})

	t.Run("enable audit with test probe failure", func(t *testing.T) {
		core := createMockCoreForAudit()
		mockDevice := newMockAuditDevice("test")
		mockDevice.logRequestErr = errors.New("test probe failed")
		core.auditDevices["faildevice"] = &mockAuditFactory{
			device: mockDevice,
		}

		entry := &MountEntry{
			Class:  mountClassAudit,
			Type:   "faildevice",
			Path:   "test/",
			Config: map[string]any{}, // No skip_test, so test will run
		}

		err := core.EnableAudit(ctx, entry, false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "audit device failed test message")
		// The refused device is closed: left open, it would keep its file
		// and its flush goroutine.
		assert.Equal(t, 1, mockDevice.closeCalls)
	})

	t.Run("enable audit adds to audit table", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}

		entry := &MountEntry{
			Class:  mountClassAudit,
			Type:   "mock",
			Path:   "test/",
			Config: map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		require.NoError(t, err)

		assert.Len(t, core.audit.Entries, 1)
		assert.Equal(t, "test/", core.audit.Entries[0].Path)
	})

	t.Run("enable audit registers with audit manager", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}
		mockManager := core.auditManager.(*mockAuditManagerFull)

		entry := &MountEntry{
			Class:  mountClassAudit,
			Type:   "mock",
			Path:   "test/",
			Config: map[string]any{"skip_test": "true"},
		}

		err := core.EnableAudit(ctx, entry, false)
		require.NoError(t, err)

		devices := mockManager.ListDevices()
		assert.Contains(t, devices, "test/")
	})
}

// TestDisableAudit tests the DisableAudit method
func TestDisableAudit(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("disable audit with trailing slash added", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}

		// First enable the audit
		entry := &MountEntry{
			Class:       mountClassAudit,
			Type:        "mock",
			Path:        "test/",
			Config:      map[string]any{"skip_test": "true"},
			NamespaceID: namespace.RootNamespaceID,
			namespace:   namespace.RootNamespace,
		}
		err := core.EnableAudit(ctx, entry, false)
		require.NoError(t, err)

		// Disable without trailing slash
		ok, err := core.DisableAudit(ctx, "test", false)
		require.NoError(t, err)
		assert.True(t, ok)
	})

	t.Run("disable audit with empty path", func(t *testing.T) {
		core := createMockCoreForAudit()

		ok, err := core.DisableAudit(ctx, "", false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "backend path must be specified")
		assert.False(t, ok)
	})

	t.Run("disable non-existent audit", func(t *testing.T) {
		core := createMockCoreForAudit()

		ok, err := core.DisableAudit(ctx, "nonexistent/", false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "no matching backend")
		assert.False(t, ok)
	})

	t.Run("successful disable audit", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}
		mockManager := core.auditManager.(*mockAuditManagerFull)

		// First enable the audit
		entry := &MountEntry{
			Class:       mountClassAudit,
			Type:        "mock",
			Path:        "test/",
			Config:      map[string]any{"skip_test": "true"},
			NamespaceID: namespace.RootNamespaceID,
			namespace:   namespace.RootNamespace,
		}
		err := core.EnableAudit(ctx, entry, false)
		require.NoError(t, err)

		// Verify it's registered
		assert.Contains(t, mockManager.ListDevices(), "test/")

		// Disable the audit
		ok, err := core.DisableAudit(ctx, "test/", false)
		require.NoError(t, err)
		assert.True(t, ok)

		// Verify it's removed from audit table
		assert.Len(t, core.audit.Entries, 0)

		// Verify it's unregistered from audit manager
		assert.NotContains(t, mockManager.ListDevices(), "test/")
	})

	t.Run("disable audit sets entries to nil when empty", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["mock"] = &mockAuditFactory{}

		// First enable the audit
		entry := &MountEntry{
			Class:       mountClassAudit,
			Type:        "mock",
			Path:        "test/",
			Config:      map[string]any{"skip_test": "true"},
			NamespaceID: namespace.RootNamespaceID,
			namespace:   namespace.RootNamespace,
		}
		err := core.EnableAudit(ctx, entry, false)
		require.NoError(t, err)

		// Disable the audit
		ok, err := core.DisableAudit(ctx, "test/", false)
		require.NoError(t, err)
		assert.True(t, ok)

		// Verify entries is nil
		assert.Nil(t, core.audit.Entries)
	})
}

// TestNewAuditBackend tests the newAuditBackend method
func TestNewAuditBackend(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("create audit backend successfully", func(t *testing.T) {
		core := createMockCoreForAudit()
		mockDevice := newMockAuditDevice("test")
		core.auditDevices["mock"] = &mockAuditFactory{
			device: mockDevice,
		}

		entry := &MountEntry{
			Class:       mountClassAudit,
			Type:        "mock",
			Path:        "test/",
			Description: "test device",
			Accessor:    "accessor_123",
			Config:      map[string]any{"key": "value"},
			NamespaceID: namespace.RootNamespaceID,
			namespace:   namespace.RootNamespace,
		}

		backend, err := core.newAuditBackend(ctx, entry)
		require.NoError(t, err)
		assert.NotNil(t, backend)
		assert.Equal(t, mockDevice, backend)
	})

	t.Run("unsupported audit type", func(t *testing.T) {
		core := createMockCoreForAudit()

		entry := &MountEntry{
			Class: mountClassAudit,
			Type:  "unsupported",
			Path:  "test/",
		}

		backend, err := core.newAuditBackend(ctx, entry)
		assert.Error(t, err)
		assert.Nil(t, backend)
		assert.Contains(t, err.Error(), "audit device type not supported")
	})

	t.Run("factory creation error", func(t *testing.T) {
		core := createMockCoreForAudit()
		core.auditDevices["errortype"] = &mockAuditFactory{
			createErr: errors.New("factory error"),
		}

		entry := &MountEntry{
			Class:       mountClassAudit,
			Type:        "errortype",
			Path:        "test/",
			NamespaceID: namespace.RootNamespaceID,
			namespace:   namespace.RootNamespace,
		}

		backend, err := core.newAuditBackend(ctx, entry)
		assert.Error(t, err)
		assert.Nil(t, backend)
		assert.Contains(t, err.Error(), "failed to create audit device")
	})

	t.Run("non-audit class returns nil backend", func(t *testing.T) {
		core := createMockCoreForAudit()

		entry := &MountEntry{
			Class:       "other",
			Type:        "mock",
			Path:        "test/",
			NamespaceID: namespace.RootNamespaceID,
			namespace:   namespace.RootNamespace,
		}

		backend, err := core.newAuditBackend(ctx, entry)
		require.NoError(t, err)
		assert.Nil(t, backend)
	})
}

// TestEnableDisableAudit_Concurrent tests concurrent enable/disable operations
func TestEnableDisableAudit_Concurrent(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core := createMockCoreForAudit()
	core.auditDevices["mock"] = &mockAuditFactory{}

	var wg sync.WaitGroup
	numOps := 10

	// Enable multiple audit devices concurrently
	for i := 0; i < numOps; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()

			entry := &MountEntry{
				Class:       mountClassAudit,
				Type:        "mock",
				Path:        fmt.Sprintf("concurrent-%d/", idx),
				Description: fmt.Sprintf("concurrent test %d", idx),
				Config:      map[string]any{"skip_test": "true"},
				NamespaceID: namespace.RootNamespaceID,
				namespace:   namespace.RootNamespace,
			}

			err := core.EnableAudit(ctx, entry, false)
			if err != nil {
				t.Errorf("Failed to enable audit: %v", err)
			}
		}(i)
	}

	wg.Wait()

	// Verify all audits exist
	assert.Len(t, core.audit.Entries, numOps)

	// Disable all concurrently
	for i := 0; i < numOps; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()

			ok, err := core.DisableAudit(ctx, fmt.Sprintf("concurrent-%d/", idx), false)
			if err != nil {
				t.Errorf("Failed to disable audit: %v", err)
			}
			if !ok {
				t.Errorf("DisableAudit returned false")
			}
		}(i)
	}

	wg.Wait()

	// Verify all audits are removed
	assert.Nil(t, core.audit.Entries)
}

// TestLoadAuditsReconcile covers the HCL-vs-storage reconcile loop in
// loadAudits. The fixture builds a real-barrier Core with the real file
// audit factory so audit log files actually land on disk.
func TestLoadAuditsReconcile(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("zero declarations and empty barrier leaves zero entries", func(t *testing.T) {
		core := newCoreForLoadAuditsTest(t)
		require.NoError(t, core.loadAudits(ctx))
		assert.Empty(t, core.audit.Entries, "no auto-default should be registered any more")
	})

	t.Run("HCL declares a new device — registered, file created, persisted as Declarative", func(t *testing.T) {
		tmp := t.TempDir()
		auditPath := filepath.Join(tmp, "audit.log")

		core := newCoreForLoadAuditsTest(t)
		core.auditConfigDeclarations = []*MountEntry{{
			Type:        "file",
			Path:        "default",
			Description: "primary",
			Config:      map[string]any{"file_path": auditPath},
			Declarative: true,
		}}

		require.NoError(t, core.loadAudits(ctx))

		require.Len(t, core.audit.Entries, 1)
		entry := core.audit.Entries[0]
		assert.Equal(t, "default/", entry.Path, "path should have been normalized with trailing slash")
		assert.True(t, entry.Declarative)
		assert.Equal(t, "primary", entry.Description)
		assert.NotEmpty(t, entry.Accessor)
		assert.NotEmpty(t, entry.Config["hmac_key"], "HMAC salt should auto-generate when operator omits it")

		_, err := os.Stat(auditPath)
		require.NoError(t, err, "audit file should exist on disk")

		stored, err := core.barrier.Get(ctx, coreAuditConfigPath)
		require.NoError(t, err)
		require.NotNil(t, stored, "audit table should be persisted")
	})

	t.Run("HCL refresh preserves accessor and hmac_key", func(t *testing.T) {
		tmp := t.TempDir()
		auditPath := filepath.Join(tmp, "audit.log")

		core := newCoreForLoadAuditsTest(t)
		core.auditConfigDeclarations = []*MountEntry{{
			Type:   "file",
			Path:   "default",
			Config: map[string]any{"file_path": auditPath},
		}}
		require.NoError(t, core.loadAudits(ctx))

		originalAccessor := core.audit.Entries[0].Accessor
		originalSalt := core.audit.Entries[0].Config["hmac_key"]

		// Operator edits the description in HCL and restarts.
		core.auditManager = newMockAuditManagerFull() // simulate fresh process
		core.auditConfigDeclarations = []*MountEntry{{
			Type:        "file",
			Path:        "default",
			Description: "renamed",
			Config:      map[string]any{"file_path": auditPath},
		}}
		require.NoError(t, core.loadAudits(ctx))

		require.Len(t, core.audit.Entries, 1)
		assert.Equal(t, "renamed", core.audit.Entries[0].Description)
		assert.Equal(t, originalAccessor, core.audit.Entries[0].Accessor, "accessor should be preserved across reconciles")
		assert.Equal(t, originalSalt, core.audit.Entries[0].Config["hmac_key"], "HMAC salt should be preserved across reconciles")
	})

	t.Run("HCL drops a previously-declared device — disabled and removed", func(t *testing.T) {
		tmp := t.TempDir()
		auditPath := filepath.Join(tmp, "audit.log")

		core := newCoreForLoadAuditsTest(t)
		core.auditConfigDeclarations = []*MountEntry{{
			Type:   "file",
			Path:   "default",
			Config: map[string]any{"file_path": auditPath},
		}}
		require.NoError(t, core.loadAudits(ctx))
		require.Len(t, core.audit.Entries, 1)

		// Next restart: operator removed the block.
		core.auditManager = newMockAuditManagerFull()
		core.auditConfigDeclarations = nil
		require.NoError(t, core.loadAudits(ctx))
		assert.Empty(t, core.audit.Entries, "device should be removed when its HCL block disappears")

		stored, err := core.barrier.Get(ctx, coreAuditConfigPath)
		require.NoError(t, err)
		// table is re-persisted but contains no entries
		require.NotNil(t, stored)
	})

	t.Run("HCL description-only change re-persists the table", func(t *testing.T) {
		tmp := t.TempDir()
		auditPath := filepath.Join(tmp, "audit.log")

		core := newCoreForLoadAuditsTest(t)
		core.auditConfigDeclarations = []*MountEntry{{
			Type:        "file",
			Path:        "default",
			Description: "original",
			Config:      map[string]any{"file_path": auditPath},
		}}
		require.NoError(t, core.loadAudits(ctx))

		// Reload with a new description, otherwise identical.
		core.auditManager = newMockAuditManagerFull()
		core.auditConfigDeclarations[0].Description = "renamed"
		require.NoError(t, core.loadAudits(ctx))

		require.Len(t, core.audit.Entries, 1)
		assert.Equal(t, "renamed", core.audit.Entries[0].Description)

		// The new description should hit storage too, not just memory.
		stored, err := core.barrier.Get(ctx, coreAuditConfigPath)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.Contains(t, string(stored.Value), `"description":"renamed"`)
	})

	t.Run("HCL type change at the same path errors with rename hint", func(t *testing.T) {
		tmp := t.TempDir()

		core := newCoreForLoadAuditsTest(t)
		// Pre-seed a stored config-origin entry of type "file".
		core.audit.Entries = []*MountEntry{{
			Class:       mountClassAudit,
			Type:        "file",
			Path:        "default/",
			Accessor:    "audit_file_seed",
			Config:      map[string]any{"file_path": filepath.Join(tmp, "audit.log"), "hmac_key": "x"},
			Declarative: true,
			NamespaceID: namespace.RootNamespaceID,
		}}
		require.NoError(t, core.persistAudits(ctx))

		// HCL declares the same path but as a different type.
		core.auditManager = newMockAuditManagerFull()
		core.auditConfigDeclarations = []*MountEntry{{
			Type:   "syslog",
			Path:   "default",
			Config: map[string]any{},
		}}
		err := core.loadAudits(ctx)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HCL type changed")
		assert.Contains(t, err.Error(), "rename the path")
	})

	t.Run("HCL and API devices coexist at different paths", func(t *testing.T) {
		tmp := t.TempDir()
		apiPath := filepath.Join(tmp, "api.log")
		hclPath := filepath.Join(tmp, "hcl.log")

		core := newCoreForLoadAuditsTest(t)
		// Pre-seed an API-enabled device at "api-mount/".
		core.audit.Entries = []*MountEntry{{
			Class:       mountClassAudit,
			Type:        "file",
			Path:        "api-mount/",
			Accessor:    "audit_file_apiseed",
			Config:      map[string]any{"file_path": apiPath, "hmac_key": "x"},
			Declarative: false,
			NamespaceID: namespace.RootNamespaceID,
		}}
		require.NoError(t, core.persistAudits(ctx))

		// HCL declares a separate device at "hcl-mount/".
		core.auditManager = newMockAuditManagerFull()
		core.auditConfigDeclarations = []*MountEntry{{
			Type:   "file",
			Path:   "hcl-mount",
			Config: map[string]any{"file_path": hclPath},
		}}
		require.NoError(t, core.loadAudits(ctx))

		// Both entries should survive and be registered side-by-side.
		require.Len(t, core.audit.Entries, 2)
		paths := map[string]bool{
			core.audit.Entries[0].Path: core.audit.Entries[0].Declarative,
			core.audit.Entries[1].Path: core.audit.Entries[1].Declarative,
		}
		assert.Equal(t, false, paths["api-mount/"], "API entry stays Declarative=false")
		assert.Equal(t, true, paths["hcl-mount/"], "HCL entry is Declarative=true")
	})

	t.Run("HCL conflict with API-origin device refuses to start", func(t *testing.T) {
		tmp := t.TempDir()
		core := newCoreForLoadAuditsTest(t)

		// Simulate a prior API-enabled device at path "shared/".
		core.audit.Entries = []*MountEntry{{
			Class:       mountClassAudit,
			Type:        "file",
			Path:        "shared/",
			Accessor:    "audit_file_apipre",
			Config:      map[string]any{"file_path": filepath.Join(tmp, "api.log"), "hmac_key": "x"},
			Declarative: false,
			NamespaceID: namespace.RootNamespaceID,
		}}
		require.NoError(t, core.persistAudits(ctx))

		// HCL now declares the same path → must error.
		core.auditConfigDeclarations = []*MountEntry{{
			Type:   "file",
			Path:   "shared",
			Config: map[string]any{"file_path": filepath.Join(tmp, "hcl.log")},
		}}
		err := core.loadAudits(ctx)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "collides")
	})
}

func TestEnableAudit_ConfigOriginProtection(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core := createMockCoreForAudit()
	core.auditDevices["mock"] = &mockAuditFactory{}

	// Pre-seat a config-origin entry as if loadAudits had registered it.
	core.audit.Entries = []*MountEntry{{
		Class:       mountClassAudit,
		Type:        "mock",
		Path:        "owned/",
		Declarative: true,
	}}

	err := core.EnableAudit(ctx, &MountEntry{
		Class:  mountClassAudit,
		Type:   "mock",
		Path:   "owned/",
		Config: map[string]any{"skip_test": "true"},
	}, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HCL audit declaration")
}

func TestDisableAudit_ConfigOriginProtection(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core := createMockCoreForAudit()

	core.audit.Entries = []*MountEntry{{
		Class:       mountClassAudit,
		Type:        "mock",
		Path:        "owned/",
		Declarative: true,
	}}

	ok, err := core.DisableAudit(ctx, "owned", false)
	require.Error(t, err)
	assert.False(t, ok)
	assert.Contains(t, err.Error(), "HCL audit declaration")
}

// TestMergeAuditConfig pins the salt-preservation contract that keeps
// audit-log HMACs stable across restarts: HCL declarations don't carry
// hmac_key, so the merge has to copy it from the previously-stored entry.
func TestMergeAuditConfig(t *testing.T) {
	t.Run("preserves hmac_key from stored when HCL omits it", func(t *testing.T) {
		declared := map[string]any{"file_path": "/var/log/x.log"}
		stored := map[string]any{"file_path": "/old/path.log", "hmac_key": "stable-salt-abc"}
		out := mergeAuditConfig(declared, stored)
		assert.Equal(t, "/var/log/x.log", out["file_path"], "HCL value wins for non-secret fields")
		assert.Equal(t, "stable-salt-abc", out["hmac_key"], "stored salt must survive the merge")
	})

	t.Run("HCL-supplied hmac_key overrides stored", func(t *testing.T) {
		declared := map[string]any{"file_path": "/x", "hmac_key": "from-hcl"}
		stored := map[string]any{"file_path": "/x", "hmac_key": "from-storage"}
		out := mergeAuditConfig(declared, stored)
		assert.Equal(t, "from-hcl", out["hmac_key"])
	})

	t.Run("missing both leaves hmac_key absent", func(t *testing.T) {
		declared := map[string]any{"file_path": "/x"}
		stored := map[string]any{"file_path": "/x"}
		out := mergeAuditConfig(declared, stored)
		_, has := out["hmac_key"]
		assert.False(t, has, "no salt anywhere → none in output (buildConfigAuditEntry generates on first-register)")
	})

	// A template rendering empty (an unset environment variable) must not
	// overwrite the stored salt: the device would stop salting for good.
	t.Run("an empty HCL hmac_key keeps the stored one", func(t *testing.T) {
		declared := map[string]any{"file_path": "/x", "hmac_key": ""}
		stored := map[string]any{"file_path": "/x", "hmac_key": "stable-salt-abc"}
		out := mergeAuditConfig(declared, stored)
		assert.Equal(t, "stable-salt-abc", out["hmac_key"])
	})

	t.Run("an empty key on both sides leaves hmac_key absent", func(t *testing.T) {
		declared := map[string]any{"file_path": "/x", "hmac_key": ""}
		stored := map[string]any{"file_path": "/x", "hmac_key": ""}
		out := mergeAuditConfig(declared, stored)
		_, has := out["hmac_key"]
		assert.False(t, has)
	})
}

// What a factory changed to keep a device safe is logged by core with the
// device's mount path: the factory has no logger of its own.
func TestNewAuditBackend_LogsFactoryWarnings(t *testing.T) {
	core := newCoreForLoadAuditsTest(t)
	var buf bytes.Buffer
	cfg := logger.DefaultConfig()
	cfg.Outputs = nil
	core.logger, _ = logger.NewGatedLogger(cfg, logger.GatedWriterConfig{Underlying: &buf, InitialState: logger.GateOpen})

	backend, err := core.newAuditBackend(context.Background(), &MountEntry{
		Class: mountClassAudit,
		Type:  "file",
		Path:  "siem/",
		Config: map[string]any{
			"file_path":   filepath.Join(t.TempDir(), "audit.log"),
			"salt_fields": []any{"auth.token_id"},
		},
	})
	require.NoError(t, err)
	defer backend.Close()

	logged := buf.String()
	assert.Contains(t, logged, "siem/")
	assert.Contains(t, logged, "no hmac_key")
	assert.Contains(t, logged, "auth.token_id")
}

// Enabling a device refuses a salt or omit path that names no field, and
// registers and persists nothing. Such a path used to be ignored without a
// word, leaving in clear a value its operator believed hashed.
func TestEnableAudit_RefusesUnknownFieldPath(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core := newCoreForLoadAuditsTest(t)

	err := core.EnableAudit(ctx, &MountEntry{
		Class: mountClassAudit,
		Type:  "file",
		Path:  "siem/",
		Config: map[string]any{
			"file_path":   filepath.Join(t.TempDir(), "audit.log"),
			"hmac_key":    "k",
			"salt_fields": []any{"agent.metadata.env"},
		},
	}, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `salt_fields "agent.metadata.env": matches no audit field`)
	assert.Empty(t, core.audit.Entries)
	stored, err := core.barrier.Get(ctx, coreAuditConfigPath)
	require.NoError(t, err)
	assert.Nil(t, stored, "nothing is persisted")
}

// A stored device holding such a path still loads at unseal, without the path,
// and the drop is logged: an upgrade must never fail to start.
func TestLoadAudits_StoredUnknownFieldPathLoads(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core := newCoreForLoadAuditsTest(t)
	var buf bytes.Buffer
	cfg := logger.DefaultConfig()
	cfg.Outputs = nil
	core.logger, _ = logger.NewGatedLogger(cfg, logger.GatedWriterConfig{Underlying: &buf, InitialState: logger.GateOpen})

	core.audit.Entries = append(core.audit.Entries, &MountEntry{
		Class:       mountClassAudit,
		Type:        "file",
		Path:        "siem/",
		Accessor:    "audit_file_test",
		NamespaceID: namespace.RootNamespaceID,
		namespace:   namespace.RootNamespace,
		Config: map[string]any{
			"file_path":   filepath.Join(t.TempDir(), "audit.log"),
			"hmac_key":    "k",
			"salt_fields": []any{"auth.token_id", "agent.metadata.env"},
		},
	})
	require.NoError(t, core.persistAudits(ctx))
	core.audit = NewMountTable()

	require.NoError(t, core.loadAudits(ctx))
	require.Len(t, core.audit.Entries, 1)
	logged := buf.String()
	assert.Contains(t, logged, "siem/")
	assert.Contains(t, logged, `ignored salt_fields \"agent.metadata.env\"`)
}

// An empty HCL hmac_key counts as absent: a new device gets a generated key,
// and one stored without a key gets one at the next refresh. Without a key,
// a device would drop every salted field.
func TestLoadAudits_EmptyHMACKeyIsGenerated(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	declare := func(core *Core, auditPath string) {
		core.auditConfigDeclarations = []*MountEntry{{
			Type:        "file",
			Path:        "siem",
			Config:      map[string]any{"file_path": auditPath, "hmac_key": ""},
			Declarative: true,
		}}
	}

	t.Run("new device", func(t *testing.T) {
		core := newCoreForLoadAuditsTest(t)
		declare(core, filepath.Join(t.TempDir(), "audit.log"))
		require.NoError(t, core.loadAudits(ctx))
		require.Len(t, core.audit.Entries, 1)
		assert.NotEmpty(t, core.audit.Entries[0].Config["hmac_key"])
	})

	// With the generated key stored, the next boot's empty HCL key changes
	// nothing: the table is not rewritten on every boot.
	t.Run("a stored key is kept without a refresh", func(t *testing.T) {
		core := newCoreForLoadAuditsTest(t)
		declare(core, filepath.Join(t.TempDir(), "audit.log"))
		require.NoError(t, core.loadAudits(ctx))
		stored := core.audit.Entries[0].Config["hmac_key"]

		var buf bytes.Buffer
		cfg := logger.DefaultConfig()
		cfg.Outputs = nil
		core.logger, _ = logger.NewGatedLogger(cfg, logger.GatedWriterConfig{Underlying: &buf, InitialState: logger.GateOpen})
		core.audit = NewMountTable()
		require.NoError(t, core.loadAudits(ctx))

		require.Len(t, core.audit.Entries, 1)
		assert.Equal(t, stored, core.audit.Entries[0].Config["hmac_key"])
		assert.NotContains(t, buf.String(), "refreshing HCL-declared audit device")
	})

	t.Run("refresh of a device stored without a key", func(t *testing.T) {
		core := newCoreForLoadAuditsTest(t)
		auditPath := filepath.Join(t.TempDir(), "audit.log")
		declare(core, auditPath)
		require.NoError(t, core.loadAudits(ctx))
		require.Len(t, core.audit.Entries, 1)

		// What the old merge stored: the empty HCL key in place of the salt.
		core.audit.Entries[0].Config["hmac_key"] = ""
		require.NoError(t, core.persistAudits(ctx))
		core.audit = NewMountTable()
		require.NoError(t, core.loadAudits(ctx))
		require.Len(t, core.audit.Entries, 1)
		assert.NotEmpty(t, core.audit.Entries[0].Config["hmac_key"])
	})
}

// A seal writes the entries its audit devices accepted and still buffer, and
// closes the devices. The unseal that follows gives the path a new device,
// which carries on in the same file. Before, a seal dropped the devices open:
// what they buffered was lost when the process exited.
func TestTeardownAudits_WritesBufferedEntries(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core := newCoreForLoadAuditsTest(t)
	// The test core's manager is a stand-in that keeps no device.
	core.auditManager = audit.NewAuditManager(core.logger)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	core.audit.Entries = append(core.audit.Entries, &MountEntry{
		Class:       mountClassAudit,
		Type:        "file",
		Path:        "siem/",
		Accessor:    "audit_file_test",
		NamespaceID: namespace.RootNamespaceID,
		namespace:   namespace.RootNamespace,
		Config: map[string]any{
			"file_path": auditPath,
			"hmac_key":  "k",
			// Only the seal flushes within this test.
			"flush_period": int64(time.Hour),
		},
	})
	require.NoError(t, core.persistAudits(ctx))
	core.audit = NewMountTable()

	logged := func() string {
		content, err := os.ReadFile(auditPath)
		require.NoError(t, err)
		return string(content)
	}
	accept := func(id string) {
		ok, err := core.auditManager.LogRequest(ctx, &audit.LogEntry{
			Timestamp: time.Now(),
			Request:   &audit.Request{ID: id},
		})
		require.NoError(t, err)
		require.True(t, ok)
	}

	require.NoError(t, core.loadAudits(ctx))
	accept("before-the-seal")
	require.NotContains(t, logged(), "before-the-seal", "written before the seal, so this test shows nothing")

	require.NoError(t, core.teardownAudits(ctx))
	assert.Contains(t, logged(), "before-the-seal")
	assert.Empty(t, core.auditManager.ListDevices())

	require.NoError(t, core.loadAudits(ctx))
	accept("after-the-unseal")
	require.NoError(t, core.teardownAudits(ctx))
	content := logged()
	before, after := strings.Index(content, "before-the-seal"), strings.Index(content, "after-the-unseal")
	assert.True(t, before >= 0 && after > before, "want both entries, in the order they were accepted: %s", content)
}

// A JWT the issuer signs for a request reaches a file device's log only as
// its token_hmac, which is what sys/audit-hash computes for the JWT under the
// device's key, and its metadata only salted.
func TestAssertionEntry_TokenHMACIsTheAuditHash(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core := newCoreForLoadAuditsTest(t)
	core.auditManager = audit.NewAuditManager(core.logger)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	core.audit.Entries = append(core.audit.Entries, &MountEntry{
		Class:       mountClassAudit,
		Type:        "file",
		Path:        "siem/",
		Accessor:    "audit_file_test",
		NamespaceID: namespace.RootNamespaceID,
		namespace:   namespace.RootNamespace,
		Config:      map[string]any{"file_path": auditPath, "hmac_key": "k"},
	})
	require.NoError(t, core.persistAudits(ctx))
	core.audit = NewMountTable()
	require.NoError(t, core.loadAudits(ctx))

	iss := newReadyIssuerWithGate(t, "https://warden-oidc.example", credential.NewAssertionGate(core, core.logger))
	te := &logical.TokenEntry{PrincipalID: "agent-7", RoleName: "reader", NamespaceID: "root", MountAccessor: "auth_jwt_1"}
	origin := &audit.LogEntry{Request: &audit.Request{ID: "req-1"}}
	jwt, err := iss.MintIdentityAssertion(credential.WithAssertionOrigin(ctx, origin), te, AssertionClaims{
		Audience: "https://sts.example", TTL: time.Minute, Alg: oidcAlgRS256,
		Metadata: map[string]string{"team": "payments-team"},
	})
	require.NoError(t, err)
	require.NoError(t, core.teardownAudits(ctx))

	content, err := os.ReadFile(auditPath)
	require.NoError(t, err)
	assert.NotContains(t, string(content), jwt)
	assert.NotContains(t, string(content), "payments-team")
	var entry struct {
		Type      string
		Request   struct{ ID string }
		Assertion struct {
			TokenHMAC string `json:"token_hmac"`
			Claims    map[string]string
		}
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(content)), "\n") {
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		if entry.Type == string(audit.EntryTypeAssertion) {
			break
		}
	}
	require.Equal(t, string(audit.EntryTypeAssertion), entry.Type, "no assertion entry in: %s", content)
	assert.Equal(t, "req-1", entry.Request.ID)

	// What handleAuditHash computes for the device at siem/.
	hash, err := audit.NewHMACer("k").Salt(ctx, jwt)
	require.NoError(t, err)
	assert.Equal(t, hash, entry.Assertion.TokenHMAC)
	team, err := audit.NewHMACer("k").Salt(ctx, "payments-team")
	require.NoError(t, err)
	assert.Equal(t, team, entry.Assertion.Claims["warden_metadata.team"])
}

// A request is answered when one audit device records it, whatever the other
// device does: that is what a second device is for. It is refused when no
// device records it. Before, a request was refused as soon as any device
// failed, so a second device added a way to stop the service instead of
// removing one.
func TestHandleRequest_OneAuditDeviceFailing(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	failure := errors.New("no space left on device")
	device := func(name string, onRequest, onResponse error) *mockAuditDevice {
		d := newMockAuditDevice(name)
		d.logRequestErr, d.logResponseErr = onRequest, onResponse
		return d
	}
	// handle sends a request as root to a backend, through a core audited by
	// devices, and says whether it reached the backend. The request is not a
	// streamed one, whose answer is on its way before it can be audited.
	handle := func(t *testing.T, devices ...*mockAuditDevice) (resp *logical.Response, err error, reached bool) {
		t.Helper()
		c := createTestCore(t)
		c.auditManager = audit.NewAuditManager(c.logger)
		for _, d := range devices {
			require.NoError(t, c.auditManager.RegisterDevice(d.name, d))
		}
		backend := &mintingBackend{mockProvider: newMockProvider()}
		mountGateway(t, c, "mintgw/", backend)

		hr := httptest.NewRequest(http.MethodGet, "/v1/mintgw/creds", nil)
		req := &logical.Request{Path: "mintgw/creds", Operation: logical.ReadOperation, HTTPRequest: hr}
		presentCredential(req, hr, asRoot)
		resp, err = c.handleCancelableRequest(ctx, req)
		return resp, err, backend.handled.Load()
	}

	// refused is what the client of a request that could not be audited gets:
	// no answer, and an internal error.
	refused := func(resp *logical.Response, err error) bool {
		return resp == nil && errors.Is(err, ErrInternalError)
	}

	t.Run("no device fails", func(t *testing.T) {
		resp, err, reached := handle(t, device("first/", nil, nil), device("second/", nil, nil))
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.True(t, reached, "the request this test sends does not reach its backend even when audited")
	})

	t.Run("one of two devices fails", func(t *testing.T) {
		failing, healthy := device("failing/", failure, failure), device("healthy/", nil, nil)
		resp, err, reached := handle(t, failing, healthy)
		assert.False(t, refused(resp, err), "the request was refused although a device recorded it: resp=%v err=%v", resp, err)
		assert.True(t, reached, "the request was not routed although a device recorded it")
		assert.Equal(t, 1, healthy.logRequestCalls, "the healthy device records the request")
		assert.Equal(t, 1, healthy.logResponseCalls, "the healthy device records the response")
		assert.Equal(t, 1, failing.logRequestCalls, "the failing device is still tried")
	})

	// No device records the request: it is refused before it is routed, so
	// nothing happens that the log does not hold.
	t.Run("both devices fail", func(t *testing.T) {
		resp, err, reached := handle(t, device("first/", failure, failure), device("second/", failure, failure))
		assert.True(t, refused(resp, err), "the request was answered although no device recorded it: resp=%v err=%v", resp, err)
		assert.False(t, reached, "the request reached its backend although no device recorded it")
	})

	// The request was recorded and routed; no device records its response.
	// The client is not answered.
	t.Run("both devices fail on the response", func(t *testing.T) {
		resp, err, reached := handle(t, device("first/", nil, failure), device("second/", nil, failure))
		assert.True(t, reached)
		assert.True(t, refused(resp, err), "the request was answered although no device recorded its response: resp=%v err=%v", resp, err)
	})
}

// A file device reports to the server log what only it knows: that it drops
// entries, and how many its file misses once it writes again. Core gives the
// factory its logger: without one, a device says nothing. The core is built
// as the server builds it, with a factory nothing else initialized.
func TestNewCore_AuditDeviceReportsDroppedEntries(t *testing.T) {
	var serverLog bytes.Buffer
	cfg := logger.DefaultConfig()
	cfg.Outputs = nil
	log, _ := logger.NewGatedLogger(cfg, logger.GatedWriterConfig{Underlying: &serverLog, InitialState: logger.GateOpen})
	phys, err := inmem.NewInmem(nil, nil)
	require.NoError(t, err)
	c, err := NewCore(&CoreConfig{
		RawConfig:    &config.Config{},
		Physical:     phys,
		Logger:       log,
		AuditDevices: map[string]audit.Factory{"file": &audit.FileDeviceFactory{}},
	})
	require.NoError(t, err)
	t.Cleanup(c.closeStores)

	// Each write rotates the file, which fails while its directory is gone.
	dir := filepath.Join(t.TempDir(), "logs")
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	device, err := c.newAuditBackend(ctx, &MountEntry{Class: mountClassAudit, Type: "file", Path: "siem/", Config: map[string]any{
		"file_path": filepath.Join(dir, "audit.log"), "hmac_key": "k",
		"rotate_size": 1, "buffer_size": 1, "flush_period": int64(time.Hour),
	}})
	require.NoError(t, err)
	defer device.Close()
	write := func() error {
		return device.LogRequest(ctx, &audit.LogEntry{Timestamp: time.Now(), Request: &audit.Request{ID: "req"}})
	}
	require.NoError(t, write())

	require.NoError(t, os.RemoveAll(dir))
	// Two entries are kept, twice the buffer size; the next two are dropped.
	for range 4 {
		require.Error(t, write())
	}
	assert.Equal(t, 1, strings.Count(serverLog.String(), "audit buffer is full: entries are dropped until its sink recovers"),
		"dropping entries is reported once: %s", serverLog.String())

	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.Eventually(t, func() bool { return write() == nil }, 5*time.Second, 10*time.Millisecond, "the file can be written again")
	assert.Equal(t, 1, strings.Count(serverLog.String(), "audit sink recovered: the entries dropped while it failed are not in the log"),
		"the recovery is reported once: %s", serverLog.String())
}

// A factory that can't be initialized stops the start, with its type named.
func TestNewCore_AuditFactoryNotInitialized(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	phys, err := inmem.NewInmem(nil, nil)
	require.NoError(t, err)
	_, err = NewCore(&CoreConfig{
		RawConfig:    &config.Config{},
		Physical:     phys,
		Logger:       log,
		AuditDevices: map[string]audit.Factory{"siem": &mockAuditFactory{initErr: errors.New("no logger")}},
	})
	require.ErrorContains(t, err, `failed to initialize audit device type "siem": no logger`)
}

// A device enabled with "enabled": false was the only device, refused every
// request, the one that would remove it among them, and was registered again
// at every unseal. Enabling one is refused; one stored that way loads enabled,
// so that a server already locked out serves again after its next unseal.
func TestAudit_DeviceNotEnabled(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	config := func() map[string]any {
		return map[string]any{"file_path": filepath.Join(t.TempDir(), "audit.log"), "hmac_key": "k", "enabled": false}
	}

	t.Run("enabling it is refused", func(t *testing.T) {
		core, _ := newCoreForAuditPersistTest(t)
		err := core.EnableAudit(ctx, &MountEntry{Class: mountClassAudit, Type: "file", Path: "siem/", Config: config()}, true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"enabled": false`)
		assert.Empty(t, core.audit.Entries)
		assert.Empty(t, core.auditManager.ListDevices())
	})

	t.Run("one stored that way loads enabled", func(t *testing.T) {
		core, _ := newCoreForAuditPersistTest(t)
		var serverLog bytes.Buffer
		cfg := logger.DefaultConfig()
		cfg.Outputs = nil
		core.logger, _ = logger.NewGatedLogger(cfg, logger.GatedWriterConfig{Underlying: &serverLog, InitialState: logger.GateOpen})
		core.audit.Entries = append(core.audit.Entries, &MountEntry{
			Class: mountClassAudit, Type: "file", Path: "siem/", Accessor: "audit_file_test",
			NamespaceID: namespace.RootNamespaceID, namespace: namespace.RootNamespace,
			Config: config(),
		})
		require.NoError(t, core.persistAudits(ctx))
		core.audit = NewMountTable()

		require.NoError(t, core.loadAudits(ctx))
		ok, err := core.auditManager.LogRequest(ctx, &audit.LogEntry{Timestamp: time.Now(), Request: &audit.Request{ID: "req-1"}})
		require.NoError(t, err)
		assert.True(t, ok, "a request is refused: the stored device was loaded disabled")
		assert.Contains(t, serverLog.String(), `\"enabled\": false`)
	})
}

// A request on its way through a seal, after the audit teardown, is refused
// before it reaches its backend: no device is left to record it. It used to be
// served, unaudited, as on a server that never had a device, until the mounts
// it reached were unloaded. Once the next unseal has loaded the devices,
// requests are served and recorded again; a server with no device to load
// serves them as it did.
func TestHandleRequest_BetweenTheAuditTeardownAndTheNextLoad(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core, _ := newCoreForAuditPersistTest(t)
	backend := &mintingBackend{mockProvider: newMockProvider()}
	mountGateway(t, core, "mintgw/", backend)
	handle := func() (*logical.Response, error, bool) {
		backend.handled.Store(false)
		hr := httptest.NewRequest(http.MethodGet, "/v1/mintgw/creds", nil)
		req := &logical.Request{Path: "mintgw/creds", Operation: logical.ReadOperation, HTTPRequest: hr}
		presentCredential(req, hr, asRoot)
		resp, err := core.handleCancelableRequest(ctx, req)
		return resp, err, backend.handled.Load()
	}

	t.Run("a server that audits", func(t *testing.T) {
		auditPath := filepath.Join(t.TempDir(), "audit.log")
		require.NoError(t, core.EnableAudit(ctx, &MountEntry{
			Class: mountClassAudit, Type: "file", Path: "siem/",
			Config: map[string]any{"file_path": auditPath, "hmac_key": "k", "buffer_size": 1},
		}, true))
		_, err, reached := handle()
		require.NoError(t, err)
		require.True(t, reached, "the request this test sends does not reach its backend even when audited")

		require.NoError(t, core.teardownAudits(ctx))
		resp, err, reached := handle()
		assert.Nil(t, resp)
		assert.ErrorIs(t, err, ErrInternalError, "a request was served with no device to record it")
		assert.False(t, reached, "a request reached its backend with no device to record it")

		require.NoError(t, core.loadAudits(ctx))
		_, err, reached = handle()
		require.NoError(t, err)
		assert.True(t, reached, "a request is refused after the devices were loaded again")
		_, err = core.DisableAudit(ctx, "siem/", true)
		require.NoError(t, err)
	})

	t.Run("a server with no device", func(t *testing.T) {
		require.NoError(t, core.teardownAudits(ctx))
		_, err, reached := handle()
		require.NoError(t, err)
		assert.True(t, reached, "a server with no device refused a request during its seal")
	})
}

// auditTableBarrier refuses to store the audit table while failing is set.
type auditTableBarrier struct {
	SecurityBarrier
	failing bool
}

func (b *auditTableBarrier) Put(ctx context.Context, entry *sdklogical.StorageEntry) error {
	if b.failing && entry.Key == coreAuditConfigPath {
		return errors.New("storage unavailable")
	}
	return b.SecurityBarrier.Put(ctx, entry)
}

// newCoreForAuditPersistTest is a core with the real audit manager and file
// factory, whose storage refuses the audit table on demand.
func newCoreForAuditPersistTest(t *testing.T) (*Core, *auditTableBarrier) {
	t.Helper()
	core := newCoreForLoadAuditsTest(t)
	core.auditManager = audit.NewAuditManager(core.logger)
	t.Cleanup(func() { core.auditManager.Reset(context.Background()) })
	barrier := &auditTableBarrier{SecurityBarrier: core.barrier}
	core.barrier = barrier
	return core, barrier
}

// A device whose table could not be stored is not enabled at all: neither
// listed nor logged to, and the path free for a retry. It used to stay listed
// without being registered: shown as enabled while nothing audited, refused
// as "path already in use" on a retry, and stored by the next change.
func TestEnableAudit_TableNotStored(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core, barrier := newCoreForAuditPersistTest(t)
	entry := func() *MountEntry {
		return &MountEntry{
			Class: mountClassAudit, Type: "file", Path: "siem/",
			Config: map[string]any{"file_path": filepath.Join(t.TempDir(), "audit.log"), "hmac_key": "k"},
		}
	}

	barrier.failing = true
	err := core.EnableAudit(ctx, entry(), true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to persist audit table")
	assert.Empty(t, core.audit.Entries, "listed although not enabled")
	assert.Empty(t, core.auditManager.ListDevices(), "logged to although not enabled")

	barrier.failing = false
	require.NoError(t, core.EnableAudit(ctx, entry(), true), "a retry once the storage is back")
	assert.Len(t, core.audit.Entries, 1)
	assert.Equal(t, []string{"siem/"}, core.auditManager.ListDevices())
}

// A device whose removal from the table could not be stored stays enabled:
// listed, logged to, and disabled by a retry. It used to be taken out of the
// table and left registered: logging where no one could see it, list it or
// disable it.
func TestDisableAudit_TableNotStored(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core, barrier := newCoreForAuditPersistTest(t)
	require.NoError(t, core.EnableAudit(ctx, &MountEntry{
		Class: mountClassAudit, Type: "file", Path: "siem/",
		Config: map[string]any{"file_path": filepath.Join(t.TempDir(), "audit.log"), "hmac_key": "k"},
	}, true))

	barrier.failing = true
	_, err := core.DisableAudit(ctx, "siem/", true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the device is still enabled")
	require.Len(t, core.audit.Entries, 1, "unlisted although still enabled")
	assert.Equal(t, "siem/", core.audit.Entries[0].Path)
	assert.Equal(t, []string{"siem/"}, core.auditManager.ListDevices())
	ok, err := core.auditManager.LogRequest(ctx, &audit.LogEntry{Timestamp: time.Now(), Request: &audit.Request{ID: "req-1"}})
	require.NoError(t, err)
	assert.True(t, ok, "the device still enabled no longer logs")

	barrier.failing = false
	_, err = core.DisableAudit(ctx, "siem/", true)
	require.NoError(t, err, "a retry once the storage is back")
	assert.Empty(t, core.audit.Entries)
	assert.Empty(t, core.auditManager.ListDevices())
}

// newCoreForLoadAuditsTest builds a real-barrier Core wired with the real
// file audit factory so loadAudits' reconcile + register path can be
// exercised end-to-end with files actually landing on disk.
func newCoreForLoadAuditsTest(t *testing.T) *Core {
	t.Helper()
	core := createTestCore(t)
	core.audit = NewMountTable()
	require.NoError(t, core.configureAuditDevices(map[string]audit.Factory{"file": &audit.FileDeviceFactory{}}))
	return core
}

// =============================================================================
// buildAuditRequest Tests
// =============================================================================

func TestBuildAuditRequest_NilRequest(t *testing.T) {
	result := buildAuditRequest(nil, nil)
	assert.Nil(t, result)
}

func TestBuildAuditRequest_BasicFields(t *testing.T) {
	req := &logical.Request{
		RequestID:  "req-123",
		Operation:  logical.ReadOperation,
		Path:       "secret/data/foo",
		MountPoint: "secret/",
		MountType:  "kv",
		ClientIP:   "192.168.1.1",
	}

	result := buildAuditRequest(req, nil)
	require.NotNil(t, result)
	assert.Equal(t, "req-123", result.ID)
	assert.Equal(t, "read", result.Operation)
	assert.Equal(t, "secret/data/foo", result.Path)
	assert.Equal(t, "secret/", result.MountPoint)
	assert.Equal(t, "kv", result.MountType)
	assert.Equal(t, "192.168.1.1", result.ClientIP)
}

// auditJSON is the entry part as a device would write it, before any salt or
// omit rule: whatever a builder put in it.
func auditJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

// The request's headers and body never enter its audit record: they carry the
// caller's credentials, and, once a provider has prepared the upstream call,
// the minted ones, which it sets on the same header map.
func TestBuildAuditRequest_RecordsNoHeadersOrBody(t *testing.T) {
	httpReq, _ := http.NewRequest("POST", "/v1/vault/gateway/v1/secret", nil)
	httpReq.Header.Set("Authorization", "Bearer eyJ.CALLER-JWT")
	httpReq.Header.Set("X-Warden-Token", "wst_CALLER-TOKEN")
	httpReq.Header.Set("X-Vault-Token", "hvs.MINTED-TOKEN")

	req := &logical.Request{
		Path:        "vault/gateway/v1/secret",
		HTTPRequest: httpReq,
		Data:        map[string]any{"jwt": "eyJ.LOGIN-JWT", "password": "LOGIN-PASSWORD"},
	}
	got := auditJSON(t, buildAuditRequest(req, nil))

	assert.Contains(t, got, `"method":"POST"`)
	for _, secret := range []string{"CALLER-JWT", "CALLER-TOKEN", "MINTED-TOKEN", "LOGIN-JWT", "LOGIN-PASSWORD", "Authorization", `"headers"`, `"data"`} {
		assert.NotContains(t, got, secret)
	}
}

func TestBuildAuditRequest_WithAuditPath(t *testing.T) {
	req := &logical.Request{
		Path:      "internal/path",
		AuditPath: "external/path",
	}
	result := buildAuditRequest(req, nil)
	assert.Equal(t, "external/path", result.Path)
}

func TestBuildAuditRequest_WithNamespace(t *testing.T) {
	req := &logical.Request{
		Path:       "secret/data/foo",
		MountPoint: "PROD/DEV/secret/",
	}
	ns := &namespace.Namespace{
		ID:   "ns-123",
		Path: "PROD/DEV/",
	}
	result := buildAuditRequest(req, ns)
	assert.Equal(t, "ns-123", result.NamespaceID)
	assert.Equal(t, "PROD/DEV/", result.NamespacePath)
	assert.Equal(t, "secret/", result.MountPoint)
}

func TestBuildAuditRequest_WithHTTPRequest(t *testing.T) {
	httpReq, _ := http.NewRequest("GET", "/v1/secret/data/foo", nil)

	req := &logical.Request{
		Path:        "secret/data/foo",
		HTTPRequest: httpReq,
	}
	result := buildAuditRequest(req, nil)
	assert.Equal(t, "GET", result.Method)
}

// =============================================================================
// buildAuditResponse Tests
// =============================================================================

func TestBuildAuditResponse_NilResponse(t *testing.T) {
	result := buildAuditResponse(nil, nil, nil)
	assert.Nil(t, result)
}

func TestBuildAuditResponse_Basic(t *testing.T) {
	resp := &logical.Response{
		StatusCode: http.StatusOK,
		Warnings:   []string{"warn1"},
	}
	result := buildAuditResponse(resp, nil, nil)
	require.NotNil(t, result)
	assert.Equal(t, http.StatusOK, result.StatusCode)
	assert.Contains(t, result.Warnings, "warn1")
}

func TestBuildAuditResponse_WithCredential(t *testing.T) {
	resp := &logical.Response{StatusCode: http.StatusOK}
	cred := &credential.Credential{
		CredentialID: "cred-123",
		Type:         "aws",
		Category:     "dynamic",
		LeaseTTL:     time.Hour,
		LeaseID:      "lease-123",
		SourceName:   "aws-prod",
		SourceType:   "aws",
		SpecName:     "dev-spec",
		Revocable:    true,
		Data:         map[string]string{"key": "val"},
	}
	result := buildAuditResponse(resp, nil, cred)
	require.NotNil(t, result.Credential)
	assert.Equal(t, "cred-123", result.Credential.CredentialID)
	assert.Equal(t, "aws", result.Credential.Type)
	assert.Equal(t, int64(3600), result.Credential.LeaseTTL)
	assert.Equal(t, "val", result.Credential.Data["key"])
}

func TestBuildAuditResponse_WithAuthResult(t *testing.T) {
	resp := &logical.Response{
		StatusCode: http.StatusOK,
		Auth: &logical.Auth{
			TokenType:   "identity_token",
			PrincipalID: "user@example.com",
			Policies:    []string{"default", "admin"},
			TokenTTL:    time.Hour,
		},
	}
	result := buildAuditResponse(resp, nil, nil)
	require.NotNil(t, result.AuthResult)
	assert.Equal(t, "identity_token", result.AuthResult.TokenType)
	assert.Equal(t, "user@example.com", result.AuthResult.PrincipalID)
	assert.Equal(t, int64(3600), result.AuthResult.TokenTTL)
}

func TestBuildAuditResponse_WithUpstreamURL(t *testing.T) {
	resp := &logical.Response{StatusCode: http.StatusOK, Streamed: true}
	req := &logical.Request{UpstreamURL: "https://api.example.com/v1/chat"}
	result := buildAuditResponse(resp, req, nil)
	assert.Equal(t, "https://api.example.com/v1/chat", result.UpstreamURL)
	assert.True(t, result.Streamed)
}

// The response's headers and body never enter its audit record: a login's body
// holds the token it issued. The issued credential is recorded on its own, for
// the format to salt.
func TestBuildAuditResponse_RecordsNoHeadersOrBody(t *testing.T) {
	headers := http.Header{}
	headers.Set("Set-Cookie", "session=COOKIE-SECRET")
	resp := &logical.Response{
		StatusCode: http.StatusCreated,
		Headers:    headers,
		Data:       map[string]any{"token_id": "wst_ISSUED-TOKEN", "data": map[string]any{"token": "ISSUED-SECRET"}},
	}
	cred := &credential.Credential{CredentialID: "cred-1", Data: map[string]string{"secret_key": "CRED-SECRET"}}
	result := buildAuditResponse(resp, nil, cred)
	got := auditJSON(t, result)

	assert.Contains(t, got, `"status_code":201`)
	for _, secret := range []string{"COOKIE-SECRET", "ISSUED-TOKEN", "ISSUED-SECRET", `"headers"`, `"data":{"token`} {
		assert.NotContains(t, got, secret)
	}
	require.NotNil(t, result.Credential)
	assert.Equal(t, "CRED-SECRET", result.Credential.Data["secret_key"], "the credential is recorded, for the format's salt floor")
}

// =============================================================================
// buildAuditAuth Tests
// =============================================================================

func TestBuildAuditAuth_NilBoth(t *testing.T) {
	result := buildAuditAuth(nil, nil)
	assert.Nil(t, result)
}

func TestBuildAuditAuth_FromTokenEntry(t *testing.T) {
	te := &logical.TokenEntry{
		ID:            "tok-123",
		Accessor:      "acc-123",
		Type:          "identity_token",
		PrincipalID:   "user@example.com",
		RoleName:      "admin",
		Policies:      []string{"default"},
		NamespaceID:   "ns-1",
		NamespacePath: "PROD/",
		CreatedByIP:   "10.0.0.1",
		ExpireAt:      time.Now().Add(time.Hour),
	}

	result := buildAuditAuth(nil, te)
	require.NotNil(t, result)
	assert.Equal(t, "tok-123", result.TokenID)
	assert.Equal(t, "acc-123", result.TokenAccessor)
	assert.Equal(t, "identity_token", result.TokenType)
	assert.Equal(t, "user@example.com", result.PrincipalID)
	assert.Equal(t, "ns-1", result.NamespaceID)
	assert.Equal(t, "10.0.0.1", result.CreatedByIP)
	assert.Greater(t, result.ExpiresAt, int64(0))
	assert.Greater(t, result.TokenTTL, int64(0))
}

// The admitting mount's accessor, the alias the credential presented and the
// mount's entity kind are recorded from the token and its admission.
func TestBuildAuditAuth_NativeIdentity(t *testing.T) {
	adm := aliasAdmission(t, "sub", map[string]any{"sub": "agent-1"})
	adm.AliasName = "agent-1"
	te := &logical.TokenEntry{ID: "tok", MountAccessor: "auth_jwt_1", Admission: adm}
	result := buildAuditAuth(nil, te)
	require.NotNil(t, result)
	assert.Equal(t, "auth_jwt_1", result.MountAccessor)
	assert.Equal(t, "agent-1", result.AliasName)
	assert.Equal(t, logical.EntityKindAgent, result.EntityKind)

	root := buildAuditAuth(nil, &logical.TokenEntry{ID: "root"})
	assert.Empty(t, root.MountAccessor, "a token no mount issued")
	assert.Empty(t, root.AliasName)
	assert.Empty(t, root.EntityKind)
}

func TestBuildAuditAuth_FromAuth(t *testing.T) {
	auth := &logical.Auth{
		TokenAccessor: "auth-acc",
		TokenType:     "service_token",
		PrincipalID:   "agent-1",
		Policies:      []string{"p1", "p2"},
		PolicyResults: &sdklogical.PolicyResults{
			Allowed: true,
			GrantingPolicies: []sdklogical.PolicyInfo{
				{Name: "p1"},
			},
		},
	}

	result := buildAuditAuth(auth, nil)
	require.NotNil(t, result)
	assert.Equal(t, "auth-acc", result.TokenAccessor)
	assert.Equal(t, "service_token", result.TokenType)
	assert.Equal(t, "agent-1", result.PrincipalID)
	assert.True(t, result.PolicyResults.Allowed)
	assert.Contains(t, result.PolicyResults.GrantingPolicies, "p1")
}

func TestBuildAuditAuth_DenyingPolicy(t *testing.T) {
	auth := &logical.Auth{
		DenyingPolicy: "guard",
		PolicyResults: &sdklogical.PolicyResults{Allowed: false},
	}
	result := buildAuditAuth(auth, nil)
	require.NotNil(t, result)
	assert.Equal(t, "guard", result.PolicyResults.DenyingPolicy)
	assert.Empty(t, result.PolicyResults.PolicyPathForm)

	auth.PolicyRoleForm = true
	assert.Equal(t, "role", buildAuditAuth(auth, nil).PolicyResults.PolicyPathForm)
}

// The Auth overrides the principal; the role is the token entry's, the role
// projected onto this request's copy: an Auth carries none.
func TestBuildAuditAuth_AuthOverridesTE(t *testing.T) {
	te := &logical.TokenEntry{
		PrincipalID: "old-user",
		RoleName:    "projected-role",
	}
	auth := &logical.Auth{
		PrincipalID: "new-user",
	}
	result := buildAuditAuth(auth, te)
	assert.Equal(t, "new-user", result.PrincipalID)
	assert.Equal(t, "projected-role", result.RoleName)
}

func TestBuildAuditAuth_ActorsFromTokenEntry(t *testing.T) {
	te := &logical.TokenEntry{
		PrincipalID: "mcp-github",
		Actors: []logical.ActorRef{
			{Subject: "agents/alpha", Issuer: "https://idp.example.com"},
			{Subject: "agents/root"},
		},
	}
	result := buildAuditAuth(nil, te)
	require.NotNil(t, result)
	// Each layer's issuer is recorded where the inbound layer had one, and only
	// there.
	assert.Equal(t, []audit.ActorRef{
		{Subject: "agents/alpha", Issuer: "https://idp.example.com"},
		{Subject: "agents/root"},
	}, result.Actors)
}

func TestBuildAuditAuth_NoActors(t *testing.T) {
	te := &logical.TokenEntry{PrincipalID: "mcp-github"}
	result := buildAuditAuth(nil, te)
	require.NotNil(t, result)
	assert.Empty(t, result.Actors)
}

// =============================================================================
// buildAuditAuthResult Tests
// =============================================================================

func TestBuildAuditAuthResult_Nil(t *testing.T) {
	assert.Nil(t, buildAuditAuthResult(nil))
}

func TestBuildAuditAuthResult_Basic(t *testing.T) {
	auth := &logical.Auth{
		TokenType:   "identity_token",
		PrincipalID: "user",
		TokenTTL:    30 * time.Minute,
		Metadata:    map[string]string{"repo": "acme/infra"},
	}
	result := buildAuditAuthResult(auth)
	require.NotNil(t, result)
	assert.Equal(t, "identity_token", result.TokenType)
	assert.Equal(t, "user", result.PrincipalID)
	assert.Equal(t, int64(1800), result.TokenTTL)
	assert.Nil(t, result.Policies)

	// A login result names no role, no spec and no metadata.
	raw, err := json.Marshal(result)
	require.NoError(t, err)
	for _, key := range []string{"role_name", "credential_spec", "metadata", "acme/infra"} {
		assert.NotContains(t, string(raw), key)
	}
}

// =============================================================================
// buildAuditCredential Tests
// =============================================================================

func TestBuildAuditCredential_Nil(t *testing.T) {
	assert.Nil(t, buildAuditCredential(nil))
}

func TestBuildAuditCredential_Basic(t *testing.T) {
	cred := &credential.Credential{
		CredentialID: "cred-1",
		Type:         "aws",
		Category:     "dynamic",
		LeaseTTL:     time.Hour,
		LeaseID:      "lease-1",
		TokenID:      "tok-1",
		SourceName:   "aws-prod",
		SourceType:   "aws",
		SpecName:     "dev",
		Revocable:    true,
		Data:         map[string]string{"access_key_id": "AKIA123"},
		AssertionIDs: []string{"mJ3qT0vXbW9aLr2kYc8sNg"},
	}
	result := buildAuditCredential(cred)
	require.NotNil(t, result)
	assert.Equal(t, "cred-1", result.CredentialID)
	assert.Equal(t, "AKIA123", result.Data["access_key_id"])
	assert.True(t, result.Revocable)
	require.Equal(t, cred.AssertionIDs, result.AssertionIDs)
	assert.Same(t, &cred.AssertionIDs[0], &result.AssertionIDs[0], "shared, not copied: a cache hit's entry allocates nothing for them")
}

func TestBuildAuditCredential_NilData(t *testing.T) {
	cred := &credential.Credential{
		CredentialID: "cred-1",
		Data:         nil,
	}
	result := buildAuditCredential(cred)
	require.NotNil(t, result)
	assert.Nil(t, result.Data)
}

// =============================================================================
// BarrierEncryptorAccess Tests
// =============================================================================

func TestNewBarrierEncryptorAccess(t *testing.T) {
	mock := &mockBarrierEncryptor{}
	access := NewBarrierEncryptorAccess(mock)
	require.NotNil(t, access)

	ctx := context.Background()

	ct, err := access.Encrypt(ctx, "key", []byte("plain"))
	require.NoError(t, err)
	assert.Equal(t, []byte("encrypted:plain"), ct)

	pt, err := access.Decrypt(ctx, "key", []byte("cipher"))
	require.NoError(t, err)
	assert.Equal(t, []byte("decrypted:cipher"), pt)
}

type mockBarrierEncryptor struct{}

func (m *mockBarrierEncryptor) Encrypt(_ context.Context, _ string, plaintext []byte) ([]byte, error) {
	return append([]byte("encrypted:"), plaintext...), nil
}

func (m *mockBarrierEncryptor) Decrypt(_ context.Context, _ string, ciphertext []byte) ([]byte, error) {
	return append([]byte("decrypted:"), ciphertext...), nil
}

// =============================================================================
// buildResponseAuditEntry Tests
// =============================================================================

func TestBuildResponseAuditEntry(t *testing.T) {
	core := createMockCoreForAudit()
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	req := &logical.Request{
		RequestID: "req-1",
		Path:      "secret/data/foo",
	}
	resp := &logical.Response{
		StatusCode: http.StatusOK,
		Data:       map[string]any{"key": "val"},
	}

	entry := core.buildResponseAuditEntry(ctx, req, resp, nil, nil, nil)
	require.NotNil(t, entry)
	assert.Equal(t, "response", entry.Type)
	assert.NotNil(t, entry.Request)
	assert.NotNil(t, entry.Response)
	assert.Empty(t, entry.Error)
}

func TestBuildResponseAuditEntry_WithOuterErr(t *testing.T) {
	core := createMockCoreForAudit()
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	req := &logical.Request{Path: "secret/data/foo"}
	resp := &logical.Response{StatusCode: http.StatusInternalServerError}

	entry := core.buildResponseAuditEntry(ctx, req, resp, nil, nil, assert.AnError)
	assert.Equal(t, assert.AnError.Error(), entry.Error)
}

// A multierror is recorded as its messages, never its bulleted text: one
// reads as itself, several are joined.
func TestBuildAuditEntries_MultierrorText(t *testing.T) {
	core := createMockCoreForAudit()
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	req := &logical.Request{Path: "secret/data/foo"}
	resp := &logical.Response{StatusCode: http.StatusForbidden}

	one := multierror.Append(nil, errors.New("native identity (auth/jwt/, x) is unclaimed; unknown_aliases=deny"))
	entry := core.buildResponseAuditEntry(ctx, req, resp, nil, nil, one)
	assert.Equal(t, "native identity (auth/jwt/, x) is unclaimed; unknown_aliases=deny", entry.Error)

	two := multierror.Append(nil, errors.New("first"), errors.New("second"))
	entry = core.buildResponseAuditEntry(ctx, req, resp, nil, nil, two)
	assert.Equal(t, "first; second", entry.Error)

	entry = core.buildResponseAuditEntry(ctx, req, &logical.Response{Err: one}, nil, nil, nil)
	assert.Equal(t, "native identity (auth/jwt/, x) is unclaimed; unknown_aliases=deny", entry.Error)
}

func TestBuildResponseAuditEntry_WithRespErr(t *testing.T) {
	core := createMockCoreForAudit()
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	req := &logical.Request{Path: "secret/data/foo"}
	resp := &logical.Response{
		StatusCode: http.StatusBadRequest,
		Err:        assert.AnError,
	}

	entry := core.buildResponseAuditEntry(ctx, req, resp, nil, nil, nil)
	assert.Equal(t, assert.AnError.Error(), entry.Error)
}

func TestBuildResponseAuditEntry_WithCredential(t *testing.T) {
	core := createMockCoreForAudit()
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	req := &logical.Request{
		Path: "secret/data/foo",
		Credential: &credential.Credential{
			CredentialID: "cred-1",
			Type:         "aws",
		},
	}
	resp := &logical.Response{StatusCode: http.StatusOK}

	entry := core.buildResponseAuditEntry(ctx, req, resp, nil, nil, nil)
	require.NotNil(t, entry.Response.Credential)
	assert.Equal(t, "cred-1", entry.Response.Credential.CredentialID)
}

// =============================================================================
// buildRequestAuditEntry Tests
// =============================================================================

func TestBuildRequestAuditEntry(t *testing.T) {
	core := createMockCoreForAudit()
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	req := &logical.Request{
		RequestID: "req-1",
		Operation: logical.CreateOperation,
		Path:      "auth/jwt/login",
	}

	entry := core.buildRequestAuditEntry(ctx, req, nil, nil, nil)
	require.NotNil(t, entry)
	assert.Equal(t, "request", entry.Type)
	assert.NotZero(t, entry.Timestamp)
}

func TestBuildRequestAuditEntry_WithError(t *testing.T) {
	core := createMockCoreForAudit()
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	req := &logical.Request{Path: "test"}

	entry := core.buildRequestAuditEntry(ctx, req, nil, nil, assert.AnError)
	assert.Equal(t, assert.AnError.Error(), entry.Error)
}

// The client's self-description rides the request descriptor, not the
// authorization result, because it decided nothing — so it is stamped onto
// the entry separately, and must survive a request that never reached policy
// evaluation.
func TestStampMCPClient(t *testing.T) {
	t.Run("stamped from the descriptor", func(t *testing.T) {
		entry := &audit.LogEntry{}
		req := &logical.Request{MCPDescriptor: &logical.MCPRequestDescriptor{
			ClientInfoName:    "claude-code",
			ClientInfoVersion: "2.1.0",
		}}

		stampMCPClient(entry, req)

		require.NotNil(t, entry.Auth)
		require.NotNil(t, entry.Auth.PolicyResults, "a refusal before policy evaluation has no PolicyResults yet")
		require.NotNil(t, entry.Auth.PolicyResults.MCPClient)
		assert.Equal(t, "claude-code", entry.Auth.PolicyResults.MCPClient.Name)
		assert.Equal(t, "2.1.0", entry.Auth.PolicyResults.MCPClient.Version)
	})

	t.Run("absent client info stamps nothing", func(t *testing.T) {
		entry := &audit.LogEntry{}
		stampMCPClient(entry, &logical.Request{MCPDescriptor: &logical.MCPRequestDescriptor{}})
		assert.Nil(t, entry.Auth)
	})

	t.Run("non-MCP request stamps nothing", func(t *testing.T) {
		entry := &audit.LogEntry{}
		stampMCPClient(entry, &logical.Request{})
		assert.Nil(t, entry.Auth)
	})

	t.Run("nil-safe", func(t *testing.T) {
		stampMCPClient(nil, nil)
	})
}

// The stamp is only useful if the entry builders call it. Asserting through
// them rather than through stampMCPClient directly means removing the call
// site fails the test.
func TestAuditEntries_CarryMCPClient(t *testing.T) {
	c := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	req := &logical.Request{
		Path:      "mcp/gateway/",
		Operation: logical.UpdateOperation,
		MCPDescriptor: &logical.MCPRequestDescriptor{
			ClientInfoName:    "claude-code",
			ClientInfoVersion: "2.1.0",
		},
	}

	t.Run("request entry", func(t *testing.T) {
		entry := c.buildRequestAuditEntry(ctx, req, nil, nil, nil)
		require.NotNil(t, entry.Auth)
		require.NotNil(t, entry.Auth.PolicyResults.MCPClient)
		assert.Equal(t, "claude-code", entry.Auth.PolicyResults.MCPClient.Name)
	})

	t.Run("response entry", func(t *testing.T) {
		entry := c.buildResponseAuditEntry(ctx, req, &logical.Response{StatusCode: 403}, nil, nil, nil)
		require.NotNil(t, entry.Auth)
		require.NotNil(t, entry.Auth.PolicyResults.MCPClient)
		assert.Equal(t, "2.1.0", entry.Auth.PolicyResults.MCPClient.Version)
	})
}

// What a push asked for is recorded from the push itself, with the answer of the
// entry's git decision to each update.
func TestStampGitPush(t *testing.T) {
	update := func(ref string) logical.GitRefUpdate {
		return logical.GitRefUpdate{Ref: ref, Old: "0000", New: "441b", Action: logical.GitRefActionCreate}
	}
	stamped := func(push *logical.GitPushDescriptor, decision *logical.GitDecision) *audit.GitPush {
		entry := &audit.LogEntry{}
		if decision != nil {
			entry.Auth = &audit.Auth{PolicyResults: &audit.PolicyResults{GitDecision: decision}}
		}
		stampGitPush(entry, &logical.Request{GitPush: push})
		if entry.Auth == nil {
			return nil
		}
		require.NotNil(t, entry.Auth.PolicyResults)
		assert.False(t, entry.Auth.PolicyResults.Allowed)
		return entry.Auth.PolicyResults.GitPush
	}

	t.Run("refused before policy was asked", func(t *testing.T) {
		assert.Equal(t, &audit.GitPush{
			Updates: []audit.GitRefUpdate{{Ref: "refs/heads/a", Action: "create", Old: "0000", New: "441b"}},
			Signed:  true,
		}, stamped(&logical.GitPushDescriptor{Updates: []logical.GitRefUpdate{update("refs/heads/a")}, Signed: true}, nil))
	})
	t.Run("each update with the rule that decided it", func(t *testing.T) {
		got := stamped(
			&logical.GitPushDescriptor{Updates: []logical.GitRefUpdate{update("refs/heads/a"), update("refs/heads/\nb"), update("refs/heads/c")}},
			&logical.GitDecision{Decision: "deny", Updates: []logical.GitRefDecision{
				{Decision: "allow", RuleType: "allowed_ref", PolicyName: "one", MatchedRule: `branch "a"`},
				{Decision: "deny", RuleType: "denied_ref", PolicyName: "two", MatchedRule: "branch \"b\n\""},
				{Decision: "deny", RuleType: "ref_not_allowed"},
			}})
		assert.Equal(t, []audit.GitRefUpdate{
			{Ref: "refs/heads/a", Action: "create", Old: "0000", New: "441b", Decision: "allow", MatchedRule: `branch "a"`, PolicyName: "one"},
			{Ref: "refs/heads/b", Action: "create", Old: "0000", New: "441b", Decision: "deny", MatchedRule: `branch "b"`, PolicyName: "two"},
			{Ref: "refs/heads/c", Action: "create", Old: "0000", New: "441b", Decision: "deny"},
		}, got.Updates)
	})
	t.Run("the names of the options, never a value", func(t *testing.T) {
		got := stamped(&logical.GitPushDescriptor{
			Updates: []logical.GitRefUpdate{update("refs/heads/a")},
			Options: []logical.GitPushOption{{Name: "ci.variable", Value: "TOKEN=s3cret", Known: true}, {Name: "ci\x1b.skip"}},
		}, nil)
		assert.Equal(t, []string{"ci.variable", "ci.skip"}, got.PushOptions)
	})
	t.Run("the first hundred of each", func(t *testing.T) {
		for _, n := range []int{100, 101} {
			push := &logical.GitPushDescriptor{}
			for i := range n {
				push.Updates = append(push.Updates, update(fmt.Sprintf("refs/heads/%d", i)))
				push.Options = append(push.Options, logical.GitPushOption{Name: fmt.Sprintf("o%d", i)})
			}
			got := stamped(push, &logical.GitDecision{Updates: make([]logical.GitRefDecision, n)})
			require.Len(t, got.Updates, 100)
			require.Len(t, got.PushOptions, 100)
			assert.Equal(t, "refs/heads/99", got.Updates[99].Ref)
			assert.Equal(t, "o99", got.PushOptions[99])
			want := 0
			if n > 100 {
				want = n
			}
			assert.Equal(t, want, got.UpdatesTotal)
			assert.Equal(t, want, got.PushOptionsTotal)
		}
	})
	t.Run("a long name is cut", func(t *testing.T) {
		long := strings.Repeat("a", 60<<10)
		got := stamped(&logical.GitPushDescriptor{
			Updates: []logical.GitRefUpdate{update("refs/heads/" + long)}, Options: []logical.GitPushOption{{Name: long}},
		}, nil)
		assert.Equal(t, "refs/heads/"+long[:8<<10-len("refs/heads/")]+"... (61451 bytes)", got.Updates[0].Ref)
		assert.Equal(t, long[:8<<10]+"... (61440 bytes)", got.PushOptions[0])
	})
	t.Run("nothing to record", func(t *testing.T) {
		assert.Nil(t, stamped(nil, nil), "no push")
		assert.Nil(t, stamped(&logical.GitPushDescriptor{}, nil), "no update")
		assert.Nil(t, stamped(&logical.GitPushDescriptor{
			Updates: []logical.GitRefUpdate{update("refs/heads/a")}, ParseErr: &logical.GitPushParseError{Kind: "malformed_push"},
		}, nil), "not read")
		stampGitPush(nil, nil)
	})
}

// assertionAudit is an audit manager that keeps the assertion entries it is
// handed and answers each with ok and err. With entered and release set, it
// says when an entry arrives and holds it until release is closed. It takes
// every request entry, and keeps it.
type assertionAudit struct {
	mockAuditManager
	ok      bool
	err     error
	entered chan struct{}
	release chan struct{}

	mu       sync.Mutex
	entries  []*audit.LogEntry
	requests []*audit.LogEntry
}

func (m *assertionAudit) LogRequest(_ context.Context, e *audit.LogEntry) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests = append(m.requests, e)
	return true, nil
}

// requestEntry returns the request entry of the request to path.
func (m *assertionAudit) requestEntry(t *testing.T, path string) *audit.LogEntry {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.requests {
		if e.Request != nil && e.Request.Path == path {
			return e
		}
	}
	t.Fatalf("no request entry for %q", path)
	return nil
}

func (m *assertionAudit) LogAssertion(_ context.Context, e *audit.LogEntry) (bool, error) {
	if m.entered != nil {
		m.entered <- struct{}{}
		<-m.release
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = append(m.entries, e)
	return m.ok, m.err
}

// recorded returns the assertion entries the manager was handed.
func (m *assertionAudit) recorded() []*audit.LogEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*audit.LogEntry(nil), m.entries...)
}

// A signed JWT's entry carries the request it was signed for, as that
// request's own entry holds it, or none for one signed with no request.
// Anything else given as its request refuses it unrecorded, and so does an
// entry no enabled device took.
func TestRecordAssertion(t *testing.T) {
	ctx := context.Background()
	origin := &audit.LogEntry{Request: &audit.Request{ID: "req-1"}, Auth: &audit.Auth{PrincipalID: "agent-7"}}
	signed := func(origin any) *credential.SignedAssertion {
		return &credential.SignedAssertion{
			Kind: credential.AssertionKindIdentity, SpecName: "api-as-agent", SourceName: "idp-exchange",
			Slot: "subject", Profile: "default", Signer: credential.SignerRef{Backend: credential.SignerLocal},
			Alg: "RS256", Kid: "k1", Typ: "JWT", SubOf: credential.RepeatsPrincipal,
			JWT:    opaque.New("signed.jwt.value"),
			Claims: opaque.New(map[string]any{"jti": "j-1", "sub": "wid:root:auth_jwt_1:agent-7"}),
			Origin: origin,
		}
	}

	t.Run("signed for a request", func(t *testing.T) {
		m := &assertionAudit{ok: true}
		id, err := (&Core{auditManager: m}).RecordAssertion(ctx, signed(origin))
		require.NoError(t, err)
		assert.Equal(t, "j-1", id)
		got := m.recorded()
		require.Len(t, got, 1)
		e := got[0]
		assert.Equal(t, string(audit.EntryTypeAssertion), e.Type)
		assert.False(t, e.Timestamp.IsZero())
		assert.Same(t, origin.Request, e.Request, "the request's own entry's request")
		assert.Same(t, origin.Auth, e.Auth, "the request's own entry's auth")
		require.NotNil(t, e.Assertion)
		assert.Equal(t, "j-1", e.Assertion.ID)
		assert.Equal(t, "identity", e.Assertion.Kind)
		assert.Equal(t, audit.Signer{Backend: credential.SignerLocal}, e.Assertion.Signer)
		assert.Equal(t, "wid:root:auth_jwt_1:agent-7", e.Assertion.Sub)
		assert.Equal(t, credential.RepeatsPrincipal, e.Assertion.SubOf)
		assert.Empty(t, e.Assertion.Trigger)
		assert.Equal(t, "signed.jwt.value", opaque.Reveal(e.Assertion.Token))
		assert.Empty(t, e.Assertion.NamespaceID, "the request's entry names the namespace")
	})

	// With no request, the entry names the namespace it was signed in itself.
	t.Run("signed with no request", func(t *testing.T) {
		m := &assertionAudit{ok: true}
		a := signed(nil)
		a.Trigger = credential.TriggerRotation
		ns := &namespace.Namespace{ID: "ns-team-a", Path: "team-a/"}
		_, err := (&Core{auditManager: m}).RecordAssertion(namespace.ContextWithNamespace(ctx, ns), a)
		require.NoError(t, err)
		got := m.recorded()
		require.Len(t, got, 1)
		assert.Nil(t, got[0].Request)
		assert.Nil(t, got[0].Auth)
		assert.Equal(t, credential.TriggerRotation, got[0].Assertion.Trigger)
		assert.Equal(t, "ns-team-a", got[0].Assertion.NamespaceID)
	})

	for _, tc := range []struct {
		name     string
		origin   any
		ok       bool
		err      error
		recorded int
	}{
		{name: "a request that is not an audit entry", origin: "req-1", ok: true},
		{name: "a request with no audit entry", origin: (*audit.LogEntry)(nil), ok: true},
		{name: "a request entry with no request", origin: &audit.LogEntry{}, ok: true},
		{name: "neither a request nor a trigger", ok: true},
		{name: "no device enabled", origin: origin, recorded: 1},
		{name: "no device took it", origin: origin, err: errors.New("device down"), recorded: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &assertionAudit{ok: tc.ok, err: tc.err}
			id, err := (&Core{auditManager: m}).RecordAssertion(ctx, signed(tc.origin))
			assert.Error(t, err)
			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
			}
			assert.Equal(t, "j-1", id, "the warning names the JWT")
			assert.Len(t, m.recorded(), tc.recorded)
		})
	}
}

// A claim goes to the field of the entry that holds it when it has the type a
// JWT gives it. Every other claim goes, flattened to text, among the claims
// every device salts. The act chain becomes the actors, outermost first.
func TestBuildAuditAssertion_Claims(t *testing.T) {
	cases := []struct {
		name   string
		claims map[string]any
		want   audit.Assertion
	}{
		{
			name: "registered claims",
			claims: map[string]any{
				"iss": "https://warden", "sub": "wid:root:auth_jwt_1:agent-7", "aud": "https://sts", "jti": "j-1",
				"iat": int64(100), "nbf": float64(40), "exp": json.Number("400"),
				"warden_role": "root/reader", "warden_resource": "https://api",
			},
			want: audit.Assertion{
				ID: "j-1", Iss: "https://warden", Sub: "wid:root:auth_jwt_1:agent-7", Aud: audit.Audience{"https://sts"},
				JTI: "j-1", Iat: 100, Nbf: 40, Exp: 400, WardenRole: "root/reader", WardenResource: "https://api",
			},
		},
		{
			name:   "audience lists",
			claims: map[string]any{"jti": "j-1", "aud": []any{"https://a", "https://b"}},
			want:   audit.Assertion{ID: "j-1", JTI: "j-1", Aud: audit.Audience{"https://a", "https://b"}},
		},
		{
			name: "claims of another type",
			claims: map[string]any{
				"jti": "j-1", "sub": 42, "aud": []any{"https://a", 1}, "iat": 1.5, "nbf": json.Number("1e3"),
				"exp": "soon", "warden_role": true, "iss": nil,
			},
			want: audit.Assertion{ID: "j-1", JTI: "j-1", Claims: map[string]string{
				"sub": "42", "aud": `["https://a",1]`, "iat": "1.5", "nbf": "1e3",
				"exp": "soon", "warden_role": "true", "iss": "null",
			}},
		},
		{
			name: "nested claims",
			claims: map[string]any{
				"jti":             "j-1",
				"warden_metadata": map[string]string{"team": "eng", "env": "prod"},
				"ctx":             map[string]any{"a": map[string]any{"b": "c"}, "n": 3},
				"dotted":          map[string]any{"x.y": "z", "w": 1},
				"empty":           map[string]any{},
				"list":            []any{"x", true, map[string]any{"k": "v"}},
				"flag":            false,
			},
			want: audit.Assertion{ID: "j-1", JTI: "j-1", Claims: map[string]string{
				"warden_metadata.team": "eng", "warden_metadata.env": "prod",
				"ctx.a.b": "c", "ctx.n": "3",
				"dotted.w": "1", "dotted.x.y": "z", "empty": "{}", "list": `["x",true,{"k":"v"}]`, "flag": "false",
			}},
		},
		{
			name: "maps of any value type",
			claims: map[string]any{
				"jti":  "j-1",
				"tags": map[string]any{"principal_tags": map[string][]string{"team": {"payments"}, "env": {"prod", "eu"}}},
				"n":    map[string]int{"a": 1},
			},
			want: audit.Assertion{ID: "j-1", JTI: "j-1", Claims: map[string]string{
				"tags.principal_tags.team": `["payments"]`, "tags.principal_tags.env": `["prod","eu"]`, "n.a": "1",
			}},
		},
		{
			name:   "JSON without HTML escaping",
			claims: map[string]any{"jti": "j-1", "list": []any{"R&D", "<x>"}},
			want:   audit.Assertion{ID: "j-1", JTI: "j-1", Claims: map[string]string{"list": `["R&D","<x>"]`}},
		},
		{
			name: "a dotted key beside its siblings",
			claims: map[string]any{
				"jti": "j-1",
				"act": map[string]any{"sub": "a", "warden_metadata": map[string]string{"team": "payments", "a.b": "x"}},
			},
			want: audit.Assertion{
				ID: "j-1", JTI: "j-1", Act: []audit.ActorRef{{Subject: "a"}},
				Claims: map[string]string{"act.warden_metadata.team": "payments", "act.warden_metadata.a.b": "x"},
			},
		},
		{
			name: "claims whose keys collide",
			claims: map[string]any{
				"jti": "j-1",
				"a.b": "top", "a": map[string]any{"b": "nested", "c": "kept"},
				"m":                        map[string]any{"b.c": 1, "b": map[string]any{"c": 2}},
				"act.warden_metadata.team": "top",
				"act":                      map[string]any{"sub": "x", "warden_metadata": map[string]string{"team": "eng"}},
				"n":                        map[string]any{"k": "v"},
			},
			want: audit.Assertion{
				ID: "j-1", JTI: "j-1", Act: []audit.ActorRef{{Subject: "x"}},
				Claims: map[string]string{
					"a.b": "top", "a": `{"b":"nested","c":"kept"}`,
					"m":                        `{"b":{"c":2},"b.c":1}`,
					"act.warden_metadata.team": "top", "act": `{"warden_metadata":{"team":"eng"}}`,
					"n.k": "v",
				},
			},
		},
		{
			name: "an act chain",
			claims: map[string]any{
				"jti": "j-1", "sub": "alice", "warden_namespace": "",
				"act": map[string]any{
					"iss": "https://warden", "sub": "wid:root:auth_jwt_1:agent-7", "warden_role": "root/reader",
					"warden_metadata": map[string]string{"team": "eng"},
					"act": map[string]any{
						"sub": "broker", "iss": "https://idp",
						"act": map[string]any{"sub": "first"},
					},
				},
			},
			want: audit.Assertion{
				ID: "j-1", JTI: "j-1", Sub: "alice", WardenRole: "root/reader",
				Act: []audit.ActorRef{
					{Subject: "wid:root:auth_jwt_1:agent-7", Issuer: "https://warden"},
					{Subject: "broker", Issuer: "https://idp"},
					{Subject: "first"},
				},
				Claims: map[string]string{"warden_namespace": "", "act.warden_metadata.team": "eng"},
			},
		},
		{
			name: "an actor's role beside the top level's",
			claims: map[string]any{
				"jti": "j-1", "warden_role": "root/top",
				"act": map[string]any{"sub": 5, "warden_role": "root/inner", "act": "nested"},
			},
			want: audit.Assertion{
				ID: "j-1", JTI: "j-1", WardenRole: "root/top", Act: []audit.ActorRef{{}},
				Claims: map[string]string{"act.sub": "5", "act.warden_role": "root/inner", "act.act": "nested"},
			},
		},
		{
			name:   "an act that is not an object",
			claims: map[string]any{"jti": "j-1", "act": "someone"},
			want:   audit.Assertion{ID: "j-1", JTI: "j-1", Claims: map[string]string{"act": "someone"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Many times over: maps iterate in a random order, and the entry
			// must not depend on it.
			for range 50 {
				got, err := buildAuditAssertion(&credential.SignedAssertion{}, tc.claims)
				require.NoError(t, err)
				require.Equal(t, tc.want, *got)
			}
		})
	}

	// The aws profile's session tags are a map of string lists: each tag is a
	// key of its own, salted and omitted alone.
	t.Run("the aws profile", func(t *testing.T) {
		now := time.Unix(1797516127, 0)
		claims, err := (&profiles.AWSProfile{}).Claims(credential.AssertionRequest{
			Issuer:    "https://warden",
			Identity:  credential.AssertionIdentity{PrincipalID: "agent-7", RoleName: "reader", NamespaceID: "root", MountAccessor: "auth_jwt_1"},
			Audience:  "sts.amazonaws.com",
			IssuedAt:  now,
			NotBefore: now,
			ExpiresAt: now.Add(time.Minute),
			JTI:       "j-1",
			Metadata:  map[string]string{"team": "payments"},
		})
		require.NoError(t, err)
		got, err := buildAuditAssertion(&credential.SignedAssertion{}, claims)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{
			"https://aws.amazon.com/tags.principal_tags.team":        `["payments"]`,
			"https://aws.amazon.com/tags.principal_tags.warden_role": `["root/reader"]`,
		}, got.Claims)
	})

	t.Run("no jti", func(t *testing.T) {
		first, err := buildAuditAssertion(&credential.SignedAssertion{}, map[string]any{"sub": "x"})
		require.NoError(t, err)
		second, err := buildAuditAssertion(&credential.SignedAssertion{}, map[string]any{"sub": "x"})
		require.NoError(t, err)
		assert.Empty(t, first.JTI)
		assert.Len(t, first.ID, 22, "16 random bytes, base64url")
		assert.NotEqual(t, first.ID, second.ID)
	})
}
