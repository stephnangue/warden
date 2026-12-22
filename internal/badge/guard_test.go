package badge

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const badgePath = "github.com/stephnangue/warden/internal/badge"

// The server's own identity stays out of reach of every source, spec,
// provider and auth method: only the server's start, the seal's wiring and
// core may import this package, and core in one file only. A request is served
// by the rest of core, so an import there could let one act as the server.
func TestOnlyTheServerImportsBadge(t *testing.T) {
	walkModule(t, func(rel string, f *ast.File) {
		for _, imp := range imports(f) {
			if (imp == badgePath || strings.HasPrefix(imp, badgePath+"/")) && !mayImportBadge(rel) {
				t.Errorf("%s imports %s: the server's own identity is for its storage, seal, signer and publishers only", rel, imp)
			}
		}
	})
}

// mayImportBadge reports whether the file at rel, from the module's root, may
// import this package or one under it.
func mayImportBadge(rel string) bool {
	switch dir := path.Dir(rel); dir {
	case "cmd/server", "internal/configutil", "internal/badge":
		return true
	case "core":
		return rel == "core/badge.go" || strings.HasSuffix(rel, "_test.go")
	default:
		return strings.HasPrefix(dir, "internal/badge/")
	}
}

func TestMayImportBadge(t *testing.T) {
	for _, rel := range []string{
		"cmd/server/server.go", "internal/configutil/kms.go", "internal/badge/set.go",
		"internal/badge/vault/vault.go", "core/badge.go", "core/badge_test.go",
	} {
		assert.True(t, mayImportBadge(rel), rel)
	}
	for _, rel := range []string{
		"core/core.go", "core/badge/badge.go", "credential/drivers/aws.go", "provider/aws/backend.go",
		"auth/jwt/backend.go", "cmd/login/login.go", "internal/badges/x.go", "config/custodian.go",
	} {
		assert.False(t, mayImportBadge(rel), rel)
	}
}

// ambientPackages find a credential in the machine the server runs on: its
// environment, its files or its metadata service.
var ambientPackages = []string{
	"github.com/aws/aws-sdk-go-v2/config",
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds",
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds",
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds",
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity",
	"cloud.google.com/go/compute/metadata",
}

// googlePath is of use without its functions that find a credential.
const googlePath = "golang.org/x/oauth2/google"

var ambientGoogleFuncs = []string{
	"DefaultClient", "DefaultTokenSource", "ComputeTokenSource",
	"FindDefaultCredentials", "FindDefaultCredentialsWithParams",
}

// A source, provider or auth method uses the credential its operator gave it,
// never the one of the machine under the server: that one is the server's own.
func TestNoAmbientCredentialInTheCredentialLayer(t *testing.T) {
	walkModule(t, func(rel string, f *ast.File) {
		top, _, _ := strings.Cut(rel, "/")
		if !slices.Contains([]string{"credential", "provider", "auth"}, top) {
			return
		}
		for _, use := range ambientUses(f) {
			t.Errorf("%s uses %s, which finds the credential of the machine the server runs on", rel, use)
		}
	})
}

// ambientUses returns the ambient packages f imports, and the ambient
// functions it names.
func ambientUses(f *ast.File) []string {
	var uses []string
	for _, imp := range imports(f) {
		if slices.ContainsFunc(ambientPackages, func(p string) bool { return imp == p || strings.HasPrefix(imp, p+"/") }) {
			uses = append(uses, imp)
		}
	}
	google := importName(f, googlePath)
	if google == "" {
		return uses
	}
	if google == "." {
		return append(uses, googlePath+" with a dot import")
	}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || !slices.Contains(ambientGoogleFuncs, sel.Sel.Name) {
			return true
		}
		if x, ok := sel.X.(*ast.Ident); ok && x.Name == google {
			uses = append(uses, googlePath+"."+sel.Sel.Name)
		}
		return true
	})
	return uses
}

func TestAmbientUses(t *testing.T) {
	for src, want := range map[string][]string{
		`import "github.com/aws/aws-sdk-go-v2/config"`:                               {"github.com/aws/aws-sdk-go-v2/config"},
		`import "github.com/aws/aws-sdk-go-v2/credentials"`:                          nil,
		`import "golang.org/x/oauth2/google"; var _ = google.FindDefaultCredentials`: {googlePath + ".FindDefaultCredentials"},
		`import g "golang.org/x/oauth2/google"; var _ = g.DefaultClient`:             {googlePath + ".DefaultClient"},
		`import . "golang.org/x/oauth2/google"`:                                      {googlePath + " with a dot import"},
		`import "golang.org/x/oauth2/google"; var _ = google.JWTConfigFromJSON`:      nil,
		`import "net/http"; var _ = http.DefaultClient`:                              nil,
	} {
		f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x; "+src, 0)
		require.NoError(t, err, src)
		assert.Equal(t, want, ambientUses(f), src)
	}
}

func imports(f *ast.File) []string {
	paths := make([]string, 0, len(f.Imports))
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		paths = append(paths, p)
	}
	return paths
}

// importName returns the name f uses for the package at importPath, "" if it
// doesn't import it.
func importName(f *ast.File, importPath string) string {
	for i, p := range imports(f) {
		if p != importPath {
			continue
		}
		if name := f.Imports[i].Name; name != nil {
			return name.Name
		}
		return path.Base(p)
	}
	return ""
}

// walkModule calls fn on every Go file of the module, with its path from the
// module's root, in slashes.
func walkModule(t *testing.T, fn func(rel string, f *ast.File)) {
	t.Helper()
	root := moduleRoot(t)
	fset := token.NewFileSet()
	files := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata", "site":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if perr != nil {
			return nil // not this test's concern; the compiler reports it
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files++
		fn(filepath.ToSlash(rel), f)
		return nil
	})
	require.NoError(t, err)
	require.NotZero(t, files)
}

// moduleRoot walks up from the package directory to the directory holding go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		require.NotEqual(t, dir, parent, "go.mod not found above the package directory")
		dir = parent
	}
}
