package core

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// setupTestSkillStore creates a SkillStore backed by an unsealed in-memory
// barrier — enough to exercise CRUD without spinning up a full Core.
func setupTestSkillStore(t *testing.T) (*SkillStore, context.Context) {
	t.Helper()

	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	physical, _ := inmem.NewInmem(nil, nil)
	barrier, err := NewAESGCMBarrier(physical)
	if err != nil {
		t.Fatalf("create barrier: %v", err)
	}
	testKey, _ := barrier.GenerateKey(rand.Reader)
	if err := barrier.Initialize(context.Background(), testKey, nil, rand.Reader); err != nil {
		t.Fatalf("initialize barrier: %v", err)
	}
	if err := barrier.Unseal(context.Background(), testKey); err != nil {
		t.Fatalf("unseal barrier: %v", err)
	}

	core := &Core{
		barrier: barrier,
		logger:  log,
	}
	store := NewSkillStore(core)
	store.storage = NewBarrierView(barrier, skillStorePath)

	return store, context.Background()
}

// validSkill returns a fresh, schema-valid Skill suitable for CRUD tests.
func validSkill(name string) *Skill {
	return &Skill{
		Name:        name,
		Description: "test skill",
		Category:    SkillCategoryCustom,
		Body:        "# body\n",
	}
}

func TestSkillStore_CreateAndGet(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	skill := validSkill("runbook-1")
	if err := store.Create(ctx, skill); err != nil {
		t.Fatalf("Create: %v", err)
	}

	got, err := store.Get(ctx, "runbook-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Name != "runbook-1" {
		t.Errorf("Name = %q, want runbook-1", got.Name)
	}
	if got.Origin != SkillOriginUser {
		t.Errorf("Origin = %q, want %q (default for empty)", got.Origin, SkillOriginUser)
	}
	if got.Version != 1 {
		t.Errorf("Version = %d, want 1", got.Version)
	}
	if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Errorf("timestamps not set: created=%v updated=%v", got.CreatedAt, got.UpdatedAt)
	}
}

func TestSkillStore_CreateDuplicateRejected(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	if err := store.Create(ctx, validSkill("dup")); err != nil {
		t.Fatalf("first Create: %v", err)
	}
	err := store.Create(ctx, validSkill("dup"))
	if !errors.Is(err, ErrSkillAlreadyExists) {
		t.Fatalf("expected ErrSkillAlreadyExists, got %v", err)
	}
}

func TestSkillStore_GetMissingReturnsNotFound(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	_, err := store.Get(ctx, "missing")
	if !errors.Is(err, ErrSkillNotFound) {
		t.Fatalf("expected ErrSkillNotFound, got %v", err)
	}
}

func TestSkillStore_UpdateMergesAndBumpsVersion(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	original := validSkill("evolves")
	original.Description = "first"
	original.Body = "# v1\n"
	if err := store.Create(ctx, original); err != nil {
		t.Fatalf("Create: %v", err)
	}

	updated, err := store.Update(ctx, "evolves", func(s *Skill) { s.Description = "second" })
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Description != "second" {
		t.Errorf("Description = %q, want second", updated.Description)
	}
	if updated.Body != "# v1\n" {
		t.Errorf("Body should be preserved, got %q", updated.Body)
	}
	if updated.Version != 2 {
		t.Errorf("Version = %d, want 2", updated.Version)
	}
	if !updated.CreatedAt.Equal(original.CreatedAt) {
		t.Errorf("CreatedAt drift: original=%v updated=%v", original.CreatedAt, updated.CreatedAt)
	}
}

func TestSkillStore_UpdatePreservesOrigin(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	seed := validSkill("seedling")
	seed.Origin = SkillOriginSeed
	if err := store.Create(ctx, seed); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// An update that flips Origin to user, renames the skill or moves its
	// creation time is ignored on those three.
	updated, err := store.Update(ctx, "seedling", func(s *Skill) {
		s.Origin = SkillOriginUser
		s.Name = "renamed"
		s.CreatedAt = time.Time{}
		s.Description = "patched"
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Origin != SkillOriginSeed {
		t.Errorf("Origin = %q, want %q (must be preserved)", updated.Origin, SkillOriginSeed)
	}
	if updated.Name != "seedling" {
		t.Errorf("Name = %q, want seedling (must be preserved)", updated.Name)
	}
	if !updated.CreatedAt.Equal(seed.CreatedAt) {
		t.Errorf("CreatedAt = %v, want %v (must be preserved)", updated.CreatedAt, seed.CreatedAt)
	}
	if updated.Description != "patched" {
		t.Errorf("Description = %q, want patched", updated.Description)
	}
}

func TestSkillStore_UpdateMissingReturnsNotFound(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	_, err := store.Update(ctx, "ghost", func(s *Skill) { s.Description = "x" })
	if !errors.Is(err, ErrSkillNotFound) {
		t.Fatalf("expected ErrSkillNotFound, got %v", err)
	}
}

// An update sets each field its apply changes, empty included: an optional
// field is cleared, and a required one is refused with 400, the record left
// as it was.
func TestSkillStore_UpdateClearsOptionalRefusesRequired(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	skill := validSkill("clearable")
	skill.Upstream = "github"
	skill.Provider = "github"
	if err := store.Create(ctx, skill); err != nil {
		t.Fatalf("Create: %v", err)
	}
	updated, err := store.Update(ctx, "clearable", func(s *Skill) {
		s.Upstream = ""
		s.Provider = ""
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Upstream != "" || updated.Provider != "" {
		t.Errorf("upstream %q, provider %q: want both cleared", updated.Upstream, updated.Provider)
	}

	guide := validSkill("guide")
	guide.Category = SkillCategoryProviderGuide
	guide.Provider = "github"
	if err := store.Create(ctx, guide); err != nil {
		t.Fatalf("Create: %v", err)
	}
	for name, refused := range map[string]struct {
		skill string
		apply func(*Skill)
	}{
		"description":               {"clearable", func(s *Skill) { s.Description = "" }},
		"category":                  {"clearable", func(s *Skill) { s.Category = "" }},
		"body":                      {"clearable", func(s *Skill) { s.Body = "" }},
		"provider-guide's provider": {"guide", func(s *Skill) { s.Provider = "" }},
	} {
		before, err := store.Get(ctx, refused.skill)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		_, err = store.Update(ctx, refused.skill, refused.apply)
		if code := logical.GetErrorCode(err); code != http.StatusBadRequest {
			t.Errorf("clearing the %s: got %v (code %d), want 400", name, err, code)
		}
		after, err := store.Get(ctx, refused.skill)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if !reflect.DeepEqual(after, before) {
			t.Errorf("clearing the %s changed the record: %+v, was %+v", name, after, before)
		}
	}
}

// Concurrent updates each apply to the record the one before wrote, so none
// is lost.
func TestSkillStore_ConcurrentUpdatesAllLand(t *testing.T) {
	store, ctx := setupTestSkillStore(t)
	if err := store.Create(ctx, validSkill("busy")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	const n = 20
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if _, err := store.Update(ctx, "busy", func(s *Skill) {
				s.Requires = append(s.Requires, fmt.Sprintf("dep-%d", i))
			}); err != nil {
				t.Errorf("Update %d: %v", i, err)
			}
		})
	}
	wg.Wait()

	got, err := store.Get(ctx, "busy")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(got.Requires) != n {
		t.Errorf("requires has %d entries, want %d: an update was lost", len(got.Requires), n)
	}
	if got.Version != 1+n {
		t.Errorf("Version = %d, want %d", got.Version, 1+n)
	}
}

// Of concurrent creates of one name, exactly one succeeds; the others are
// refused, not written over it.
func TestSkillStore_ConcurrentCreatesOneWins(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	const n = 20
	var wg sync.WaitGroup
	var created, refused atomic.Int32
	for i := range n {
		wg.Go(func() {
			skill := validSkill("contested")
			skill.Description = fmt.Sprintf("writer %d", i)
			switch err := store.Create(ctx, skill); {
			case err == nil:
				created.Add(1)
			case errors.Is(err, ErrSkillAlreadyExists):
				refused.Add(1)
			default:
				t.Errorf("Create %d: %v", i, err)
			}
		})
	}
	wg.Wait()

	if created.Load() != 1 || refused.Load() != n-1 {
		t.Errorf("created %d, refused %d; want 1 and %d", created.Load(), refused.Load(), n-1)
	}
}

// A provider skill seeded while operators update skills completes, as do the
// updates: they share the store's one write lock.
func TestSkillStore_SeedRacingUpdate(t *testing.T) {
	store, ctx := setupTestSkillStore(t)
	if err := store.Create(ctx, validSkill("busy")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for i := range 10 {
			wg.Go(func() {
				if _, err := store.Update(ctx, "busy", func(s *Skill) {
					s.Description = fmt.Sprintf("update %d", i)
				}); err != nil {
					t.Errorf("Update %d: %v", i, err)
				}
			})
		}
		wg.Go(func() {
			if err := store.SeedProviderSkill(ctx, "testprov", providerSkillMD); err != nil {
				t.Errorf("SeedProviderSkill: %v", err)
			}
		})
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("seeding and updates did not complete")
	}

	if _, err := store.Get(ctx, "testprov"); err != nil {
		t.Errorf("seeded skill: %v", err)
	}
}

func TestSkillStore_Delete(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	if err := store.Create(ctx, validSkill("trash")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := store.Delete(ctx, "trash"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	_, err := store.Get(ctx, "trash")
	if !errors.Is(err, ErrSkillNotFound) {
		t.Fatalf("expected ErrSkillNotFound after delete, got %v", err)
	}
}

func TestSkillStore_DeleteMissingReturnsNotFound(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	err := store.Delete(ctx, "ghost")
	if !errors.Is(err, ErrSkillNotFound) {
		t.Fatalf("expected ErrSkillNotFound, got %v", err)
	}
}

func TestSkillStore_List(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	for _, name := range []string{"alpha", "bravo", "charlie"} {
		if err := store.Create(ctx, validSkill(name)); err != nil {
			t.Fatalf("Create %q: %v", name, err)
		}
	}

	skills, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(skills) != 3 {
		t.Fatalf("len = %d, want 3", len(skills))
	}
	seen := map[string]bool{}
	for _, s := range skills {
		seen[s.Name] = true
	}
	for _, want := range []string{"alpha", "bravo", "charlie"} {
		if !seen[want] {
			t.Errorf("missing %q in list", want)
		}
	}
}

func TestSkillStore_ListFiltersInternalMetaKeys(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	if err := store.Create(ctx, validSkill("real")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Simulate a future _meta/seeded marker; List must skip it.
	if err := store.storage.Put(ctx, &sdklogical.StorageEntry{
		Key:   "_meta/seeded",
		Value: []byte("1"),
	}); err != nil {
		t.Fatalf("put marker: %v", err)
	}

	skills, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(skills) != 1 {
		t.Fatalf("len = %d, want 1 (real only)", len(skills))
	}
	if skills[0].Name != "real" {
		t.Errorf("name = %q, want real", skills[0].Name)
	}
}

func TestValidateSkill_Rejects(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(s *Skill)
		wantSub string
	}{
		{"empty name", func(s *Skill) { s.Name = "" }, "invalid skill name"},
		{"bad name uppercase", func(s *Skill) { s.Name = "BadName" }, "invalid skill name"},
		{"bad name leading hyphen", func(s *Skill) { s.Name = "-bad" }, "invalid skill name"},
		{"bad name trailing hyphen", func(s *Skill) { s.Name = "bad-" }, "invalid skill name"},
		{"bad name underscore", func(s *Skill) { s.Name = "mcp_aws" }, "invalid skill name"},
		{"bad name consecutive hyphens", func(s *Skill) { s.Name = "a--b" }, "invalid skill name"},
		{"bad name too long", func(s *Skill) { s.Name = strings.Repeat("a", 65) }, "invalid skill name"},
		{"empty description", func(s *Skill) { s.Description = "" }, "description"},
		{"unknown category", func(s *Skill) { s.Category = "weird" }, "invalid skill category"},
		{"empty body", func(s *Skill) { s.Body = "" }, "body"},
		{"oversize body", func(s *Skill) { s.Body = strings.Repeat("x", maxSkillBodyBytes+1) }, "body exceeds"},
		{"too many requires", func(s *Skill) {
			s.Requires = make([]string, maxSkillRequiresLen+1)
			for i := range s.Requires {
				s.Requires[i] = "ok"
			}
		}, "requires exceeds"},
		{"bad require entry", func(s *Skill) { s.Requires = []string{"BAD"} }, "invalid requires entry"},
		{"underscore require entry", func(s *Skill) { s.Requires = []string{"mcp_aws"} }, "invalid requires entry"},
		{"provider-guide missing provider", func(s *Skill) {
			s.Category = SkillCategoryProviderGuide
			s.Provider = ""
		}, "provider field is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validSkill("ok")
			tc.mutate(s)
			err := validateSkill(s)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestValidateSkill_Accepts(t *testing.T) {
	good := validSkill("good")
	if err := validateSkill(good); err != nil {
		t.Errorf("expected nil, got %v", err)
	}

	providerGuide := validSkill("aws")
	providerGuide.Category = SkillCategoryProviderGuide
	providerGuide.Provider = "aws"
	if err := validateSkill(providerGuide); err != nil {
		t.Errorf("provider-guide with provider should pass: %v", err)
	}
}

func TestSkillStore_CreateRejectsInvalid(t *testing.T) {
	store, ctx := setupTestSkillStore(t)

	bad := validSkill("ok")
	bad.Body = ""
	err := store.Create(ctx, bad)
	if err == nil {
		t.Fatalf("expected validation error, got nil")
	}
	if !strings.Contains(err.Error(), "body") {
		t.Errorf("error should mention body, got %q", err.Error())
	}
}

func TestSkillStore_ClosedStoreReturnsError(t *testing.T) {
	store, ctx := setupTestSkillStore(t)
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := store.Create(ctx, validSkill("late")); !errors.Is(err, ErrSkillStoreClosed) {
		t.Errorf("Create after close: got %v, want ErrSkillStoreClosed", err)
	}
	if _, err := store.Get(ctx, "x"); !errors.Is(err, ErrSkillStoreClosed) {
		t.Errorf("Get after close: got %v, want ErrSkillStoreClosed", err)
	}
	if _, err := store.List(ctx); !errors.Is(err, ErrSkillStoreClosed) {
		t.Errorf("List after close: got %v, want ErrSkillStoreClosed", err)
	}
	if err := store.Delete(ctx, "x"); !errors.Is(err, ErrSkillStoreClosed) {
		t.Errorf("Delete after close: got %v, want ErrSkillStoreClosed", err)
	}
	if _, err := store.Update(ctx, "x", nil); !errors.Is(err, ErrSkillStoreClosed) {
		t.Errorf("Update after close: got %v, want ErrSkillStoreClosed", err)
	}
}
