//go:build e2e

package namespace

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	h "github.com/stephnangue/warden/e2e/helpers"
)

// TestNamespaceCRUD verifies create and read of a namespace (T21): a second
// create is a conflict that keeps the first one's metadata, and an update of a
// missing namespace is not found and creates nothing.
func TestNamespaceCRUD(t *testing.T) {
	port := h.GetLeaderPort(t)
	h.CleanupNamespaces(t, port, "e2e-ci-ns1", "e2e-ci-ns1-ghost")

	createStatus, _ := h.APIRequest(t, "POST", "sys/namespaces/e2e-ci-ns1", port,
		`{"custom_metadata":{"env":"ci"}}`)
	if createStatus != 201 {
		t.Fatalf("create: expected 201, got %d", createStatus)
	}

	readStatus, body := h.APIRequest(t, "GET", "sys/namespaces/e2e-ci-ns1", port, "")
	if readStatus != 200 {
		t.Fatalf("read: expected 200, got %d", readStatus)
	}

	path := h.JSONString(t, body, "data.path")
	if path != "e2e-ci-ns1/" {
		t.Fatalf("expected path 'e2e-ci-ns1/', got %q", path)
	}

	if status, body := h.APIRequest(t, "POST", "sys/namespaces/e2e-ci-ns1", port, ""); status != 409 {
		t.Fatalf("second create: expected 409, got %d: %s", status, body)
	}
	_, body = h.APIRequest(t, "GET", "sys/namespaces/e2e-ci-ns1", port, "")
	if env := h.JSONString(t, body, "data.custom_metadata.env"); env != "ci" {
		t.Fatalf("metadata after a second create: expected env %q, got %q", "ci", env)
	}

	if status, body := h.APIRequest(t, "PUT", "sys/namespaces/e2e-ci-ns1-ghost", port,
		`{"custom_metadata":{"env":"ci"}}`); status != 404 {
		t.Fatalf("update of a missing namespace: expected 404, got %d: %s", status, body)
	}
	if status, _ := h.APIRequest(t, "GET", "sys/namespaces/e2e-ci-ns1-ghost", port, ""); status != 404 {
		t.Fatalf("read after the update of a missing namespace: expected 404, got %d", status)
	}

	h.CleanupNamespaces(t, port, "e2e-ci-ns1", "e2e-ci-ns1-ghost")
}

// TestNestedNamespaces verifies creating child namespace within parent (T22).
func TestNestedNamespaces(t *testing.T) {
	port := h.GetLeaderPort(t)
	h.CleanupNamespaces(t, port, "e2e-ci-org/team-a", "e2e-ci-org")

	// Create parent
	parentStatus, _ := h.APIRequest(t, "POST", "sys/namespaces/e2e-ci-org", port, "")
	if parentStatus != 201 {
		t.Fatalf("parent create: expected 201, got %d", parentStatus)
	}

	// Create child within parent
	childStatus, _ := h.NSAPIRequest(t, "POST", "sys/namespaces/team-a", "e2e-ci-org", port, "")
	if childStatus != 201 {
		t.Fatalf("child create: expected 201, got %d", childStatus)
	}

	// Read child from root using full path
	readStatus, body := h.APIRequest(t, "GET", "sys/namespaces/e2e-ci-org/team-a", port, "")
	if readStatus != 200 {
		t.Fatalf("read child: expected 200, got %d", readStatus)
	}

	path := h.JSONString(t, body, "data.path")
	if path != "e2e-ci-org/team-a/" {
		t.Fatalf("expected path 'e2e-ci-org/team-a/', got %q", path)
	}

	h.CleanupNamespaces(t, port, "e2e-ci-org/team-a", "e2e-ci-org")
}

// TestNamespaceList verifies listing namespaces (T23).
func TestNamespaceList(t *testing.T) {
	port := h.GetLeaderPort(t)
	h.CleanupNamespaces(t, port, "e2e-ci-list/child-b", "e2e-ci-list/child-a", "e2e-ci-list")

	// Create parent and 2 children
	h.APIRequest(t, "POST", "sys/namespaces/e2e-ci-list", port, "")
	h.NSAPIRequest(t, "POST", "sys/namespaces/child-a", "e2e-ci-list", port, "")
	h.NSAPIRequest(t, "POST", "sys/namespaces/child-b", "e2e-ci-list", port, "")

	// List children from within parent
	listStatus, listBody := h.NSAPIRequest(t, "GET", "sys/namespaces?warden-list=true", "e2e-ci-list", port, "")
	if listStatus != 200 {
		t.Fatalf("list: expected 200, got %d", listStatus)
	}

	data := h.ParseJSON(t, listBody)
	keys := extractKeys(data)
	if len(keys) != 2 {
		t.Fatalf("expected 2 children, got %d: %v", len(keys), keys)
	}

	// List recursively from root
	recurStatus, recurBody := h.APIRequest(t, "GET", "sys/namespaces?warden-list=true&recursive=true", port, "")
	if recurStatus != 200 {
		t.Fatalf("recursive list: expected 200, got %d", recurStatus)
	}

	recurData := h.ParseJSON(t, recurBody)
	recurKeys := extractKeys(recurData)
	count := 0
	for _, k := range recurKeys {
		if len(k) >= len("e2e-ci-list") && k[:len("e2e-ci-list")] == "e2e-ci-list" {
			count++
		}
	}
	if count < 3 {
		t.Fatalf("expected >= 3 e2e-ci-list entries in recursive list, got %d", count)
	}

	h.CleanupNamespaces(t, port, "e2e-ci-list/child-b", "e2e-ci-list/child-a", "e2e-ci-list")
}

// TestNamespaceIsolation verifies provider in namespace is not visible from root (T24).
func TestNamespaceIsolation(t *testing.T) {
	port := h.GetLeaderPort(t)
	h.CleanupNamespaces(t, port, "e2e-ci-iso")

	h.APIRequest(t, "POST", "sys/namespaces/e2e-ci-iso", port, "")

	// Mount provider within namespace
	h.NSAPIRequest(t, "POST", "sys/providers/ns-vault", "e2e-ci-iso", port, `{"type":"vault"}`)

	// Read from within namespace (should exist)
	nsStatus, _ := h.NSAPIRequest(t, "GET", "sys/providers/ns-vault", "e2e-ci-iso", port, "")
	if nsStatus != 200 {
		t.Fatalf("namespace read: expected 200, got %d", nsStatus)
	}

	// Read from root (should NOT exist)
	rootStatus, _ := h.APIRequest(t, "GET", "sys/providers/ns-vault", port, "")
	if rootStatus == 200 {
		t.Fatal("provider should not be visible from root namespace")
	}

	// Cleanup
	h.NSAPIRequest(t, "DELETE", "sys/providers/ns-vault", "e2e-ci-iso", port, "")
	h.CleanupNamespaces(t, port, "e2e-ci-iso")
}

// TestNamespaceViaStandby verifies namespace creation through standby (T25).
func TestNamespaceViaStandby(t *testing.T) {
	leader := h.GetLeaderPort(t)
	standby := h.GetStandbyPort(t)
	h.CleanupNamespaces(t, leader, "e2e-ci-fwd-ns")

	createStatus, _ := h.APIRequest(t, "POST", "sys/namespaces/e2e-ci-fwd-ns", standby, "")
	if createStatus != 201 {
		t.Fatalf("create via standby: expected 201, got %d", createStatus)
	}
	if status, body := h.APIRequest(t, "POST", "sys/namespaces/e2e-ci-fwd-ns", standby, ""); status != 409 {
		t.Fatalf("second create via standby: expected 409, got %d: %s", status, body)
	}

	readStatus, _ := h.APIRequest(t, "GET", "sys/namespaces/e2e-ci-fwd-ns", leader, "")
	if readStatus != 200 {
		t.Fatalf("read from leader: expected 200, got %d", readStatus)
	}

	h.CleanupNamespaces(t, leader, "e2e-ci-fwd-ns")
}

// TestNamespaceFailover verifies namespace data persists after failover (T26).
func TestNamespaceFailover(t *testing.T) {
	leader := h.GetLeaderPort(t)
	nodeNum := h.NodeNumberForPort(leader)
	h.CleanupNamespaces(t, leader, "e2e-ci-ha-ns/child", "e2e-ci-ha-ns")

	// Create parent with custom metadata
	h.APIRequest(t, "POST", "sys/namespaces/e2e-ci-ha-ns", leader,
		`{"custom_metadata":{"purpose":"failover-test"}}`)
	h.NSAPIRequest(t, "POST", "sys/namespaces/child", "e2e-ci-ha-ns", leader, "")

	// Kill leader
	h.KillNode(t, nodeNum, "TERM")
	time.Sleep(8 * time.Second)

	newLeader := h.WaitForLeader(t, 10, 2*time.Second)

	// Verify parent readable with metadata
	parentStatus, parentBody := h.APIRequest(t, "GET", "sys/namespaces/e2e-ci-ha-ns", newLeader, "")
	if parentStatus != 200 {
		t.Fatalf("parent read: expected 200, got %d", parentStatus)
	}

	purpose := h.JSONString(t, parentBody, "data.custom_metadata.purpose")
	if purpose != "failover-test" {
		t.Fatalf("expected metadata purpose 'failover-test', got %q", purpose)
	}

	// Verify child readable
	childStatus, _ := h.APIRequest(t, "GET", "sys/namespaces/e2e-ci-ha-ns/child", newLeader, "")
	if childStatus != 200 {
		t.Fatalf("child read: expected 200, got %d", childStatus)
	}

	// Restore
	h.RestartNode(t, nodeNum)
	h.WaitForCluster(t, 15, 2*time.Second)
	h.CleanupNamespaces(t, h.GetLeaderPort(t), "e2e-ci-ha-ns/child", "e2e-ci-ha-ns")
}

// TestNestedNamespaceFromRootSurvivesFailover writes nested namespaces by their
// full path from root, then fails over: the new leader loads them all, keeps
// the update, and does not bring back the deleted one.
func TestNestedNamespaceFromRootSurvivesFailover(t *testing.T) {
	leader := h.GetLeaderPort(t)
	nodeNum := h.NodeNumberForPort(leader)
	h.CleanupNamespaces(t, leader, "e2e-ci-nest/child", "e2e-ci-nest/gone", "e2e-ci-nest")

	for _, p := range []string{"e2e-ci-nest", "e2e-ci-nest/child", "e2e-ci-nest/gone"} {
		if status, body := h.APIRequest(t, "POST", "sys/namespaces/"+p, leader, ""); status != 201 {
			t.Fatalf("create %s: expected 201, got %d: %s", p, status, body)
		}
	}
	if status, body := h.APIRequest(t, "PUT", "sys/namespaces/e2e-ci-nest/child", leader,
		`{"custom_metadata":{"env":"staging"}}`); status != 200 {
		t.Fatalf("update child: expected 200, got %d: %s", status, body)
	}
	if status, body := h.APIRequest(t, "DELETE", "sys/namespaces/e2e-ci-nest/gone", leader, ""); status != 200 {
		t.Fatalf("delete gone: expected 200, got %d: %s", status, body)
	}
	time.Sleep(2 * time.Second)

	h.KillNode(t, nodeNum, "TERM")
	time.Sleep(8 * time.Second)
	newLeader := h.WaitForLeader(t, 10, 2*time.Second)

	childStatus, childBody := h.APIRequest(t, "GET", "sys/namespaces/e2e-ci-nest/child", newLeader, "")
	if childStatus != 200 {
		t.Fatalf("child read on new leader: expected 200, got %d", childStatus)
	}
	if env := h.JSONString(t, childBody, "data.custom_metadata.env"); env != "staging" {
		t.Fatalf("child metadata env: expected %q, got %q", "staging", env)
	}
	if goneStatus, _ := h.APIRequest(t, "GET", "sys/namespaces/e2e-ci-nest/gone", newLeader, ""); goneStatus != 404 {
		t.Fatalf("deleted namespace on new leader: expected 404, got %d", goneStatus)
	}

	h.RestartNode(t, nodeNum)
	h.WaitForCluster(t, 15, 2*time.Second)
	h.CleanupNamespaces(t, h.GetLeaderPort(t), "e2e-ci-nest/child", "e2e-ci-nest")
}

// TestNamespaceDeletionOrder verifies parent can't be deleted before children (T27).
func TestNamespaceDeletionOrder(t *testing.T) {
	port := h.GetLeaderPort(t)
	h.CleanupNamespaces(t, port, "e2e-ci-del-ns/child", "e2e-ci-del-ns")

	h.APIRequest(t, "POST", "sys/namespaces/e2e-ci-del-ns", port, "")
	h.NSAPIRequest(t, "POST", "sys/namespaces/child", "e2e-ci-del-ns", port, "")

	// Try to delete parent: a conflict while children exist
	delParentStatus, delParentBody := h.APIRequest(t, "DELETE", "sys/namespaces/e2e-ci-del-ns", port, "")
	if delParentStatus != 409 {
		t.Fatalf("parent delete with children: expected 409, got %d: %s", delParentStatus, delParentBody)
	}

	time.Sleep(2 * time.Second)

	// Delete child
	delChildStatus, _ := h.APIRequest(t, "DELETE", "sys/namespaces/e2e-ci-del-ns/child", port, "")
	if delChildStatus != 200 {
		t.Fatalf("child delete: expected 200, got %d", delChildStatus)
	}

	time.Sleep(2 * time.Second)

	// Now delete parent
	delParent2Status, _ := h.APIRequest(t, "DELETE", "sys/namespaces/e2e-ci-del-ns", port, "")
	if delParent2Status != 200 {
		t.Fatalf("parent delete after child removed: expected 200, got %d", delParent2Status)
	}

	time.Sleep(1 * time.Second)

	// Verify gone
	verifyStatus, _ := h.APIRequest(t, "GET", "sys/namespaces/e2e-ci-del-ns", port, "")
	if verifyStatus == 200 {
		t.Fatal("parent should not exist after deletion")
	}
}

// TestNamespaceRestrictedAPIs verifies restricted APIs return 400 in namespace (T28).
func TestNamespaceRestrictedAPIs(t *testing.T) {
	port := h.GetLeaderPort(t)
	h.CleanupNamespaces(t, port, "e2e-ci-restrict")

	h.APIRequest(t, "POST", "sys/namespaces/e2e-ci-restrict", port, "")

	// The restricted APIs are refused before any credential is read, so the
	// requests carry none.
	inNamespace := map[string]string{"X-Warden-Namespace": "e2e-ci-restrict"}
	for _, path := range []string{"sys/seal", "sys/key-status"} {
		status, body := h.DoRequest(t, "GET", fmt.Sprintf("%s/v1/%s", h.NodeURL(port), path), inNamespace, "")
		if status != 400 {
			t.Fatalf("%s: expected 400, got %d: %s", path, status, body)
		}
	}

	// sys/namespaces should NOT be restricted
	listStatus, _ := h.NSAPIRequest(t, "GET", "sys/namespaces?warden-list=true", "e2e-ci-restrict", port, "")
	if listStatus != 200 {
		t.Fatalf("sys/namespaces: expected 200, got %d", listStatus)
	}

	h.CleanupNamespaces(t, port, "e2e-ci-restrict")
}

// extractKeys gets the keys array from a list response.
func extractKeys(data map[string]interface{}) []string {
	dataField, _ := data["data"].(map[string]interface{})
	if dataField == nil {
		return nil
	}
	keysRaw, _ := dataField["keys"].([]interface{})
	if keysRaw == nil {
		// Try parsing from raw JSON if interface conversion fails
		if keysJSON, ok := dataField["keys"]; ok {
			b, _ := json.Marshal(keysJSON)
			var keys []string
			json.Unmarshal(b, &keys)
			return keys
		}
		return nil
	}
	keys := make([]string, 0, len(keysRaw))
	for _, k := range keysRaw {
		if s, ok := k.(string); ok {
			keys = append(keys, s)
		}
	}
	return keys
}
