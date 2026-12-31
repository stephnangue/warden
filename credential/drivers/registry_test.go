package drivers

import (
	"go/types"
	"reflect"
	"strings"
	"testing"

	"github.com/stephnangue/warden/credential"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/packages"
)

func TestRegisterBuiltinDrivers(t *testing.T) {
	registry := credential.NewDriverRegistry(testDriverLogger())
	err := RegisterBuiltinDrivers(registry)
	require.NoError(t, err)

	// Every builtin driver, not a subset — an under-enumerated list reads as
	// "all registered" while silently skipping whatever was added last.
	expectedTypes := []string{
		credential.SourceTypeLocal,
		credential.SourceTypeVault,
		credential.SourceTypeAWS,
		credential.SourceTypeAzure,
		credential.SourceTypeGCP,
		credential.SourceTypeGitLab,
		credential.SourceTypeGitHub,
		credential.SourceTypeAPIKey,
		credential.SourceTypeOAuth2,
		credential.SourceTypeAlicloud,
		credential.SourceTypeElastic,
		credential.SourceTypeGrafana,
		credential.SourceTypeIBM,
		credential.SourceTypeKubernetes,
		credential.SourceTypeOVH,
		credential.SourceTypeScaleway,
		credential.SourceTypeTokenExchange,
		credential.SourceTypeAnthropic,
		credential.SourceTypeCloudflare,
		credential.SourceTypeOpenAI,
		credential.SourceTypeWardenAssertion,
	}
	for _, typeName := range expectedTypes {
		factory, err := registry.GetFactory(typeName)
		assert.NoError(t, err, "type=%s should be registered", typeName)
		assert.NotNil(t, factory, "type=%s factory should not be nil", typeName)
	}
}

// A driver that rotates names the keys its rotation rewrites: one it misses is
// not listed rotation_managed on reads, and a client that declares the config
// sends the revoked value back. Found from this package's types, so a new
// driver can't be left out: every type whose pointer implements
// credential.Rotatable rotates sources, every one implementing
// credential.SpecRotatable rotates specs, methods promoted from an embedded
// type included. The factory of each, the type's name with Factory, declares
// a list for what it rotates and none for what it doesn't.
func TestRotatingDriversDeclareRotationManagedFields(t *testing.T) {
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedImports,
	}, ".")
	require.NoError(t, err)
	require.Zero(t, packages.PrintErrors(pkgs), "errors loading the package")
	require.Len(t, pkgs, 1)
	pkg := pkgs[0].Types

	var cred *types.Package
	for _, imp := range pkg.Imports() {
		if imp.Path() == "github.com/stephnangue/warden/credential" {
			cred = imp
		}
	}
	require.NotNil(t, cred, "the package doesn't import credential")
	iface := func(name string) *types.Interface {
		t.Helper()
		obj := cred.Scope().Lookup(name)
		require.NotNil(t, obj, "credential.%s", name)
		return obj.Type().Underlying().(*types.Interface)
	}
	rotatable, specRotatable := iface("Rotatable"), iface("SpecRotatable")

	rotates, specRotates := map[string]bool{}, map[string]bool{}
	for _, name := range pkg.Scope().Names() {
		tn, ok := pkg.Scope().Lookup(name).(*types.TypeName)
		if !ok || tn.IsAlias() || types.IsInterface(tn.Type()) {
			continue
		}
		ptr := types.NewPointer(tn.Type())
		if types.Implements(ptr, rotatable) {
			rotates[name] = true
		}
		if types.Implements(ptr, specRotatable) {
			specRotates[name] = true
		}
	}
	require.NotEmpty(t, rotates, "no type implements credential.Rotatable: the type scan is broken")

	registry := credential.NewDriverRegistry(testDriverLogger())
	require.NoError(t, RegisterBuiltinDrivers(registry))
	for _, name := range registry.ListFactories() {
		factory, err := registry.GetFactory(name)
		require.NoError(t, err)
		typ := reflect.TypeOf(factory)
		if typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		driver := strings.TrimSuffix(typ.Name(), "Factory")
		var source, spec []string
		if managed, ok := factory.(credential.RotationManagedConfig); ok {
			source, spec = managed.RotationManagedFields()
		}
		assert.Equal(t, rotates[driver], len(source) > 0,
			"%s: rotates sources %v, declares source keys %q", driver, rotates[driver], source)
		assert.Equal(t, specRotates[driver], len(spec) > 0,
			"%s: rotates specs %v, declares spec keys %q", driver, specRotates[driver], spec)
		delete(rotates, driver)
		delete(specRotates, driver)
	}
	assert.Empty(t, rotates, "drivers that rotate sources with no registered factory")
	assert.Empty(t, specRotates, "drivers that rotate specs with no registered factory")
}

// assertRotationRewritesOnlyDeclared fails when a rotation set, rewrote or
// removed a config key its factory doesn't declare rotation managed: of the
// source's config, or of the spec's when spec is true. It also fails when the
// rotation changed nothing. A declared key it left alone passes: a list covers
// every auth method of a driver.
func assertRotationRewritesOnlyDeclared(t *testing.T, factory credential.RotationManagedConfig, spec bool,
	before credential.Config, after map[string]string) {
	t.Helper()
	declared, specDeclared := factory.RotationManagedFields()
	if spec {
		declared = specDeclared
	}
	var changed []string
	for k, v := range after {
		if old, ok := before.Lookup(k); !ok || old != v {
			changed = append(changed, k)
		}
	}
	for k := range before.All() {
		if _, ok := after[k]; !ok {
			changed = append(changed, k)
		}
	}
	assert.NotEmpty(t, changed, "the rotation changed no config key")
	for _, k := range changed {
		assert.Contains(t, declared, k, "the rotation changed %q, which its factory doesn't declare rotation managed", k)
	}
}

// =============================================================================
// readLimitedBody Tests
// =============================================================================
