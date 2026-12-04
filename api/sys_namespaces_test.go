package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestSys_CreateNamespace(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/v1/sys/namespaces/ns1" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"id":"ns-123","path":"ns1/","message":"namespace created","custom_metadata":{"env":"prod"}}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	out, err := client.Sys().CreateNamespace("ns1", &CreateNamespaceInput{
		CustomMetadata: map[string]string{"env": "prod"},
	})
	if err != nil {
		t.Fatalf("CreateNamespace failed: %v", err)
	}
	if out.ID != "ns-123" {
		t.Errorf("expected id ns-123, got %s", out.ID)
	}
	if out.Path != "ns1/" {
		t.Errorf("expected path ns1/, got %s", out.Path)
	}
	if out.Message != "namespace created" {
		t.Errorf("unexpected message: %s", out.Message)
	}
	if out.CustomMetadata["env"] != "prod" {
		t.Errorf("expected custom_metadata env=prod, got %v", out.CustomMetadata)
	}
}

func TestSys_CreateNamespace_NilInput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"id":"ns-456","path":"ns2/"}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	out, err := client.Sys().CreateNamespace("ns2", nil)
	if err != nil {
		t.Fatalf("CreateNamespace with nil input failed: %v", err)
	}
	if out.ID != "ns-456" {
		t.Errorf("expected id ns-456, got %s", out.ID)
	}
}

func TestSys_GetNamespace(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"id":"ns-123","path":"ns1/","locked":false,"tainted":true,"uuid":"abc-def","custom_metadata":{"team":"infra"}}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	out, err := client.Sys().GetNamespace("ns1")
	if err != nil {
		t.Fatalf("GetNamespace failed: %v", err)
	}
	if out.ID != "ns-123" {
		t.Errorf("expected id ns-123, got %s", out.ID)
	}
	if !out.Tainted {
		t.Error("expected tainted=true")
	}
	if out.Locked {
		t.Error("expected locked=false")
	}
	if out.Uuid != "abc-def" {
		t.Errorf("expected uuid abc-def, got %s", out.Uuid)
	}
	if out.CustomMetadata["team"] != "infra" {
		t.Errorf("unexpected custom_metadata: %v", out.CustomMetadata)
	}
}

func TestSys_ListNamespaces(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("warden-list") != "true" {
			t.Error("expected warden-list=true")
		}
		if r.URL.Query().Get("recursive") != "true" {
			t.Error("expected recursive=true")
		}
		if r.URL.Query().Get("include_parent") != "true" {
			t.Error("expected include_parent=true")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"namespaces":[{"id":"ns-1","path":"ns1/"},{"id":"ns-2","path":"ns2/","custom_metadata":{"k":"v"}}]}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	nss, err := client.Sys().ListNamespaces(true, true)
	if err != nil {
		t.Fatalf("ListNamespaces failed: %v", err)
	}
	if len(nss) != 2 {
		t.Fatalf("expected 2 namespaces, got %d", len(nss))
	}
	if nss[0].ID != "ns-1" {
		t.Errorf("expected ns-1, got %s", nss[0].ID)
	}
	if nss[1].CustomMetadata["k"] != "v" {
		t.Errorf("expected custom_metadata k=v, got %v", nss[1].CustomMetadata)
	}
}

func TestSys_ListNamespaces_Empty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	nss, err := client.Sys().ListNamespaces(false, false)
	if err != nil {
		t.Fatalf("ListNamespaces failed: %v", err)
	}
	if len(nss) != 0 {
		t.Errorf("expected empty, got %d", len(nss))
	}
}

func TestSys_UpdateNamespace(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"id":"ns-123","path":"ns1/","message":"namespace updated","custom_metadata":{"env":"staging"}}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	out, err := client.Sys().UpdateNamespace("ns1", &UpdateNamespaceInput{
		CustomMetadata: map[string]string{"env": "staging"},
	})
	if err != nil {
		t.Fatalf("UpdateNamespace failed: %v", err)
	}
	if out.Message != "namespace updated" {
		t.Errorf("unexpected message: %s", out.Message)
	}
	if out.CustomMetadata["env"] != "staging" {
		t.Errorf("unexpected custom_metadata: %v", out.CustomMetadata)
	}
}

func TestSys_UpdateNamespace_NilInput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"id":"ns-123","path":"ns1/","message":"ok"}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	_, err := client.Sys().UpdateNamespace("ns1", nil)
	if err != nil {
		t.Fatalf("UpdateNamespace with nil input failed: %v", err)
	}
}

func TestSys_DeleteNamespace(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		if r.URL.Path != "/v1/sys/namespaces/ns1" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	err := client.Sys().DeleteNamespace("ns1")
	if err != nil {
		t.Fatalf("DeleteNamespace failed: %v", err)
	}
}

// A delete returns the server's answer: its status, message and warnings. A
// 204 gives an empty output and no error; a refusal gives an error and no
// output.
func TestSys_DeleteNamespaceWithWarnings(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   *DeleteNamespaceOutput // nil: refused
	}{
		{"in progress", http.StatusOK,
			`{"data":{"status":"in_progress","message":"Deleting namespace ns1"},"warnings":["w"]}`,
			&DeleteNamespaceOutput{Status: NamespaceDeleteInProgress, Message: "Deleting namespace ns1", Warnings: []string{"w"}}},
		{"absent", http.StatusOK,
			`{"data":{"status":"absent","message":"Namespace ns1 does not exist; nothing to delete"}}`,
			&DeleteNamespaceOutput{Status: NamespaceDeleteAbsent, Message: "Namespace ns1 does not exist; nothing to delete"}},
		{"no content", http.StatusNoContent, ``, &DeleteNamespaceOutput{}},
		{"refused", http.StatusConflict, `{"errors":["namespace has child namespaces"]}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodDelete || r.URL.Path != "/v1/sys/namespaces/ns1" {
					t.Errorf("got %s %s, want DELETE /v1/sys/namespaces/ns1", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			}))
			defer server.Close()
			config := DefaultConfig()
			config.Address = server.URL
			config.MaxRetries = 0
			client, err := NewClient(config)
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}

			got, err := client.Sys().DeleteNamespaceWithWarnings(context.Background(), "ns1")
			if tc.want == nil {
				if err == nil || got != nil {
					t.Errorf("got %+v, %v; want no output and an error", got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("DeleteNamespaceWithWarnings failed: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Create, read and update return the server's warnings: those in the data and
// those of the response, each once. A response without any gives nil.
func TestSys_NamespaceWarnings(t *testing.T) {
	var mu sync.Mutex
	body := `{"data":{"id":"ns-1","path":"ns1/","warnings":["in the data","in both"]},"warnings":["in both","in the response"]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		answer := body
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(answer))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)
	want := []string{"in the data", "in both", "in the response"}

	created, err := client.Sys().CreateNamespace("ns1", nil)
	if err != nil {
		t.Fatalf("CreateNamespace failed: %v", err)
	}
	if !slices.Equal(created.Warnings, want) {
		t.Errorf("create warnings: got %q, want %q", created.Warnings, want)
	}
	read, err := client.Sys().GetNamespace("ns1")
	if err != nil {
		t.Fatalf("GetNamespace failed: %v", err)
	}
	if !slices.Equal(read.Warnings, want) {
		t.Errorf("read warnings: got %q, want %q", read.Warnings, want)
	}
	updated, err := client.Sys().UpdateNamespace("ns1", nil)
	if err != nil {
		t.Fatalf("UpdateNamespace failed: %v", err)
	}
	if !slices.Equal(updated.Warnings, want) {
		t.Errorf("update warnings: got %q, want %q", updated.Warnings, want)
	}

	mu.Lock()
	body = `{"data":{"id":"ns-1","path":"ns1/"}}`
	mu.Unlock()
	read, err = client.Sys().GetNamespace("ns1")
	if err != nil {
		t.Fatalf("GetNamespace failed: %v", err)
	}
	if read.Warnings != nil {
		t.Errorf("no warnings: got %q, want nil", read.Warnings)
	}
}

// An update sends custom_metadata only when it is non-nil: nil keeps the
// namespace's metadata, an empty map clears it.
func TestSys_UpdateNamespace_CustomMetadataBody(t *testing.T) {
	var mu sync.Mutex
	var sent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		sent = string(raw)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"id":"ns-1","path":"ns1/"}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)
	on := true

	for _, tc := range []struct {
		name  string
		input *UpdateNamespaceInput
		want  string
	}{
		{"nil keeps", &UpdateNamespaceInput{EnableBuiltinRoles: &on}, `{"enable_builtin_roles":true}`},
		{"empty clears", &UpdateNamespaceInput{CustomMetadata: map[string]string{}}, `{"custom_metadata":{}}`},
		{"set replaces", &UpdateNamespaceInput{CustomMetadata: map[string]string{"env": "prod"}}, `{"custom_metadata":{"env":"prod"}}`},
	} {
		if _, err := client.Sys().UpdateNamespace("ns1", tc.input); err != nil {
			t.Fatalf("%s: UpdateNamespace failed: %v", tc.name, err)
		}
		mu.Lock()
		got := strings.TrimSpace(sent)
		mu.Unlock()
		if got != tc.want {
			t.Errorf("%s: sent %s, want %s", tc.name, got, tc.want)
		}
	}
}
