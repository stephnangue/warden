package credential

import (
	"testing"
	"time"
)

// BenchmarkIssueCredentialHit measures the cache-hit path, which every gateway
// request with a warm credential takes.
func BenchmarkIssueCredentialHit(b *testing.B) {
	benchmarkIssueCredentialHit(b, Caller{TokenID: "token-bench", TokenTTL: time.Hour})
}

// BenchmarkIssueCredentialHitEntity is the same hit path for a caller an entity
// claims, whose key carries the ":e:" dimension.
func BenchmarkIssueCredentialHitEntity(b *testing.B) {
	benchmarkIssueCredentialHit(b, Caller{TokenID: "token-bench", TokenTTL: time.Hour, EntityID: "7c1e2f4a-5b6d-4e8f-9a0b-1c2d3e4f5a6b"})
}

// BenchmarkIssueCredentialHitOrigin is the hit path for a request whose audit
// entry rides on the caller: a hit signs nothing, so it costs nothing.
func BenchmarkIssueCredentialHitOrigin(b *testing.B) {
	benchmarkIssueCredentialHit(b, Caller{TokenID: "token-bench", TokenTTL: time.Hour, Origin: &struct{ id string }{"req-1"}})
}

// BenchmarkIssueCredentialHitUser is the hit path for a caller with a user, on a
// spec that acts for no one; BenchmarkIssueCredentialHitActsForUser is the same
// caller on one that acts for that user.
func BenchmarkIssueCredentialHitUser(b *testing.B) {
	benchmarkIssueCredentialHit(b, callerFor(userNamed("alice")))
}

func BenchmarkIssueCredentialHitActsForUser(b *testing.B) {
	manager, _ := createUserTestManager(b, &userMintDriver{})
	benchmarkHits(b, manager, callerFor(userNamed("alice")), "as-user")
}

func benchmarkIssueCredentialHit(b *testing.B, caller Caller) {
	manager, configStore, _ := createTestManager(b)
	defer manager.Stop()

	configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "test-spec", Type: TypeVaultToken, Source: "test-source", Config: NewConfig(map[string]string{})})
	benchmarkHits(b, manager, caller, "test-spec")
}

func benchmarkHits(b *testing.B, manager *Manager, caller Caller, specName string) {
	ctx := createNamespaceContext()
	if _, err := manager.IssueCredential(ctx, caller, specName, nil); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := manager.IssueCredential(ctx, caller, specName, nil); err != nil {
				b.Error(err) // FailNow may not run off the benchmark goroutine
				return
			}
		}
	})
}
