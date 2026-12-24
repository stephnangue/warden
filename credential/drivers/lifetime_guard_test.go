package drivers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A lease or expiry built from expires_in by hand has wrapped past its cap,
// served a token past its expiry for want of a buffer, and cached a token with no
// expires_in for a whole session. LeaseFromExpiresIn and ExpiryFromExpiresIn are
// the only conversions; this fails on any product of an expiry-named value and
// time.Second elsewhere in the module.
func TestExpiresInIsOnlyConvertedByTheLifetimeHelpers(t *testing.T) {
	root := lifetimeGuardModuleRoot(t)
	fset := token.NewFileSet()
	eachModuleFile(t, root, fset, func(rel string, file *ast.File) {
		if rel == "credential/drivers/oauth_token.go" {
			return
		}
		ast.Inspect(file, func(n ast.Node) bool {
			bin, ok := n.(*ast.BinaryExpr)
			if !ok || bin.Op != token.MUL {
				return true
			}
			if (namesAnExpiry(bin.X) && mentionsTimeSecond(bin.Y)) || (namesAnExpiry(bin.Y) && mentionsTimeSecond(bin.X)) {
				t.Errorf("%s:%d converts expires_in by hand; use LeaseFromExpiresIn or ExpiryFromExpiresIn",
					rel, fset.Position(bin.Pos()).Line)
			}
			return true
		})
	})
}

// eachModuleFile calls fn with every non-test Go file of the module, parsed, and
// its slash-separated path relative to root. Directories no build of Warden
// compiles are skipped.
func eachModuleFile(t *testing.T, root string, fset *token.FileSet, fn func(rel string, file *ast.File)) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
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
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return nil // the compiler reports it
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		fn(filepath.ToSlash(rel), file)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// namesAnExpiry reports whether any identifier in e names an expiry (expires_in,
// ExpiresIn, expiry, expiration…), however it is wrapped: parentheses, a
// conversion, arithmetic on it.
func namesAnExpiry(e ast.Expr) bool {
	return anyNode(e, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		return ok && strings.Contains(strings.ToLower(id.Name), "expir")
	})
}

// mentionsTimeSecond reports whether e holds time.Second anywhere, so
// (time.Second) or time.Duration(1)*time.Second still count.
func mentionsTimeSecond(e ast.Expr) bool {
	return anyNode(e, func(n ast.Node) bool {
		sel, ok := n.(ast.Expr)
		return ok && isSelector(sel, "time", "Second")
	})
}

func anyNode(e ast.Node, match func(ast.Node) bool) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if n != nil && match(n) {
			found = true
		}
		return !found
	})
	return found
}

func isSelector(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}

func lifetimeGuardModuleRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the package directory")
		}
		dir = parent
	}
}

// Every JWT Warden signs reaches the assertion gate between being signed and being
// sent, so an audit device has taken its entry before it leaves. This fails when
// code added later could sign out of the gate's sight:
//
//   - a call in signingCalls made by a function its entry does not list;
//   - an import in signingImports, of a library that signs inside itself, by a
//     file its entry does not list.
//
// A listed caller either signs in turn (another entry lists its own callers),
// hands what it signed to the gate (it calls Release or releaseClientAssertion,
// or returns a *credential.SignedAssertion for its caller to), or is allowed for
// the reason given beside it. A listed caller or file that no longer calls or imports
// fails too, so the lists stay exact. HMAC-signed JWTs are not covered: Warden
// signs none.
func TestEveryJWTIsSignedWhereTheGateSeesIt(t *testing.T) {
	root := lifetimeGuardModuleRoot(t)
	module := modulePath(t, root)
	fset := token.NewFileSet()

	defs := map[string]bool{}
	for _, c := range signingCalls {
		for _, d := range c.defs {
			defs[d] = true
		}
	}
	called := make([]map[string]bool, len(signingCalls))
	for i := range called {
		called[i] = map[string]bool{}
	}
	imported := make([]map[string]bool, len(signingImports))
	for i := range imported {
		imported[i] = map[string]bool{}
	}
	released := map[string]bool{}

	eachModuleFile(t, root, fset, func(rel string, file *ast.File) {
		f := newGuardedFile(module, rel, file)
		for path := range f.imports {
			for i, imp := range signingImports {
				if path != imp.path && !strings.HasPrefix(path, imp.path+"/") {
					continue
				}
				imported[i][rel] = true
				if !slices.Contains(imp.files, rel) {
					t.Errorf("%s imports %s, which signs JWTs inside itself, out of the assertion gate's sight", rel, path)
				}
			}
		}
		for _, decl := range file.Decls {
			name, body := "(package level)", ast.Node(decl)
			if fd, ok := decl.(*ast.FuncDecl); ok {
				if fd.Body == nil {
					continue
				}
				name, body = funcName(fd), fd.Body
				released[rel+":"+name] = releasesWhatItSigns(fd)
			}
			caller := rel + ":" + name
			f.inspect(body, func(n ast.Node) {
				for i, c := range signingCalls {
					if !c.match(f, n) {
						continue
					}
					called[i][caller] = true
					if _, ok := c.callers[caller]; !ok {
						t.Errorf("%s:%d: %s calls %s, which only the functions listed for it in signingCalls may",
							rel, fset.Position(n.Pos()).Line, name, c.name)
					}
				}
			})
		}
	})

	for i, c := range signingCalls {
		for caller, role := range c.callers {
			switch {
			case !called[i][caller]:
				t.Errorf("%s is listed as calling %s, and no longer does: drop it from the list", caller, c.name)
			case role == signs && !defs[caller]:
				t.Errorf("%s calls %s as a signer in its own right, yet no entry of signingCalls lists its callers", caller, c.name)
			case role == releases && !released[caller]:
				t.Errorf("%s calls %s, yet neither releases what it signed nor returns a *credential.SignedAssertion", caller, c.name)
			}
		}
	}
	for i, imp := range signingImports {
		for _, file := range imp.files {
			if !imported[i][file] {
				t.Errorf("%s is listed as importing %s, and no longer does: drop it from the list", file, imp.path)
			}
		}
	}
}

// callerRole is why a function may make a signing call.
type callerRole int

const (
	// signs: the caller is itself one of an entry's defs, so its callers are
	// checked in turn.
	signs callerRole = iota
	// releases: the caller hands what it signed to the gate before it leaves.
	releases
	// allowed: the reason is given beside the entry.
	allowed
)

// signingCall is a call that signs, or that takes a signed JWT out of its opaque
// wrapper, and the functions allowed to make it, keyed "path:Func" or
// "path:Type.Method".
type signingCall struct {
	name    string
	defs    []string // the functions it calls, when they are Warden's own
	match   func(f *guardedFile, n ast.Node) bool
	callers map[string]callerRole
}

const (
	remotesignPath = "github.com/stephnangue/warden/internal/remotesign"
	driversPath    = "github.com/stephnangue/warden/credential/drivers"
)

var signingCalls = []signingCall{
	{
		name:  "remotesign.SignCompactJWS",
		defs:  []string{"internal/remotesign/jws.go:SignCompactJWS"},
		match: pkgFunc(remotesignPath, "SignCompactJWS"),
		callers: map[string]callerRole{
			"credential/drivers/jwt_sign.go:signRSAJWT":                   signs,
			"core/oidc_issuer.go:signJWT":                                 signs,
			"internal/remotesign/capability.go:CapabilitySigners.SignJWS": signs,
		},
	},
	{
		name:  "(*remotesign.CapabilitySigners).SignJWS",
		defs:  []string{"internal/remotesign/capability.go:CapabilitySigners.SignJWS"},
		match: method("", "SignJWS", 0),
		callers: map[string]callerRole{
			"credential/drivers/client_assertion.go:signWithCapability": signs,
		},
	},
	{
		name:  "signRSAJWT",
		defs:  []string{"credential/drivers/jwt_sign.go:signRSAJWT"},
		match: pkgFunc(driversPath, "signRSAJWT"),
		callers: map[string]callerRole{
			"credential/drivers/jwt_sign.go:signRS256JWT":                         signs,
			"credential/drivers/client_assertion.go:signCertClientAssertionLocal": releases,
		},
	},
	{
		name:  "signRS256JWT",
		defs:  []string{"credential/drivers/jwt_sign.go:signRS256JWT"},
		match: pkgFunc(driversPath, "signRS256JWT"),
		callers: map[string]callerRole{
			"credential/drivers/client_assertion.go:signClientAssertionLocal": releases,
			"credential/drivers/github_driver.go:generateAppJWT":              releases,
		},
	},
	{
		name:  "signWithCapability",
		defs:  []string{"credential/drivers/client_assertion.go:signWithCapability"},
		match: pkgFunc(driversPath, "signWithCapability"),
		callers: map[string]callerRole{
			"credential/drivers/client_assertion.go:signClientAssertionWithCapability":     releases,
			"credential/drivers/client_assertion.go:signCertClientAssertionWithCapability": releases,
		},
	},
	{
		name:  "the issuer's signJWT",
		defs:  []string{"core/oidc_issuer.go:signJWT"},
		match: pkgFunc("github.com/stephnangue/warden/core", "signJWT"),
		callers: map[string]callerRole{
			"core/oidc_issuer.go:OIDCIssuer.MintIdentityAssertion": releases,
		},
	},
	{
		// crypto.Signer's Sign(rand, digest, opts), and the remote backends' Sign
		// behind it.
		name: "a Sign method",
		defs: []string{
			"internal/remotesign/backend.go:Signer.Sign",
			"internal/remotesign/transit.go:TransitBackend.Sign",
		},
		match: method("", "Sign", 3),
		callers: map[string]callerRole{
			"internal/remotesign/jws.go:SignCompactJWS":  signs,
			"internal/remotesign/backend.go:Signer.Sign": signs,
		},
	},
	{
		name:  "(*remotesign.TransitBackend).signPath",
		defs:  []string{"internal/remotesign/transit.go:TransitBackend.signPath"},
		match: method(remotesignPath, "signPath", 0),
		callers: map[string]callerRole{
			"internal/remotesign/transit.go:TransitBackend.Sign": signs,
		},
	},
	{
		name:  "transit's sign path",
		match: literal("/sign/"),
		callers: map[string]callerRole{
			"internal/remotesign/transit.go:TransitBackend.signPath": signs,
		},
	},
	{
		name:  "Google's IAM signJwt or signBlob API",
		match: literal(":signJwt", ":signBlob"),
		callers: map[string]callerRole{
			"credential/drivers/gcp_delegated.go:gcpJWTSigner.sign": signs,
		},
	},
	{
		name:  "(gcpJWTSigner).sign",
		defs:  []string{"credential/drivers/gcp_delegated.go:gcpJWTSigner.sign"},
		match: method(driversPath, "sign", 0),
		callers: map[string]callerRole{
			"credential/drivers/gcp_delegated.go:gcpJWTSigner.SignJWT": releases,
		},
	},
	{
		name:  "clientassertion.NewJWT*",
		match: pkgFunc("github.com/hashicorp/cap/oidc/clientassertion", "NewJWT*"),
		callers: map[string]callerRole{
			"auth/method/oidc/path_login.go:newClientAssertion": releases,
		},
	},
	{
		// A token source x/oauth2 builds from a service-account key signs a grant
		// each time it is asked for a token.
		name:  "golang.org/x/oauth2/google",
		match: pkgFunc("golang.org/x/oauth2/google", "*"),
		callers: map[string]callerRole{
			"internal/googlesa/googlesa.go:Token":    allowed, // its transport releases each grant before it is sent
			"internal/googlesa/googlesa.go:Validate": allowed, // parses the key, and never asks for a token
		},
	},
	{
		name: "a crypto signing function",
		match: anyOf(
			pkgFunc("crypto/ecdsa", "Sign"), pkgFunc("crypto/ecdsa", "SignASN1"),
			pkgFunc("crypto/rsa", "SignPKCS1v15"), pkgFunc("crypto/rsa", "SignPSS"),
			pkgFunc("crypto/ed25519", "Sign"),
		),
		callers: map[string]callerRole{
			"api/dpop/dpop.go:Key.Sign": allowed, // a client's proof of possession, signed by the client
		},
	},
	{
		// A dpop.Key signs proofs: only clients hold one.
		name:  "dpop.GenerateKey or dpop.ParseKey",
		match: anyOf(pkgFunc("github.com/stephnangue/warden/api/dpop", "GenerateKey"), pkgFunc("github.com/stephnangue/warden/api/dpop", "ParseKey")),
		callers: map[string]callerRole{
			"cmd/login/login.go:signIn":                 allowed,
			"api/session/key.go:Store.loadKey":          allowed,
			"e2e/helpers/oidc_helpers.go:SessionTicket": allowed,
		},
	},
	{
		name:  "opaque.Reveal",
		match: pkgFunc("github.com/stephnangue/warden/helper/opaque", "Reveal"),
		callers: map[string]callerRole{
			"credential/assertion_audit.go:AssertionGate.Release": allowed, // the gate: once recorded, the JWT goes out
			"core/assertion_audit.go:Core.RecordAssertion":        allowed, // the recorder reads the claims
			"audit/format_json_encode.go:jsonEncoder.tokenHMAC":   allowed, // the encoder writes token_hmac
		},
	},
}

// signingImports are libraries that sign JWTs inside themselves, by import path
// and every path below it, with the files allowed to import them.
var signingImports = []struct {
	path  string
	files []string
}{
	// Stand-ins for what is outside Warden, whose tokens are its own: the
	// playground's IdP, and the platform the e2e tests' nodes run on.
	{"github.com/go-jose", []string{"internal/playground/idp.go", "e2e/helpers/platform_helpers.go"}},
	{"gopkg.in/square/go-jose", nil},
	{"github.com/golang-jwt", nil},
	{"github.com/lestrrat-go/jwx", nil},
	// Its NewJWT calls are in signingCalls.
	{"github.com/hashicorp/cap/oidc/clientassertion", []string{"auth/method/oidc/path_login.go"}},
	// Its calls are in signingCalls.
	{"golang.org/x/oauth2/google", []string{"internal/googlesa/googlesa.go"}},
	{"golang.org/x/oauth2/jwt", nil},
	{"golang.org/x/oauth2/jws", nil},
	{"github.com/Azure/azure-sdk-for-go/sdk/azidentity", nil},
	{"cloud.google.com/go", nil},
	{"google.golang.org/api", nil},
	// The seal's KMS clients, at startup, before any audit device exists.
	{"github.com/openbao/go-kms-wrapping/wrappers/azurekeyvault", []string{"internal/configutil/kms.go"}},
	{"github.com/openbao/go-kms-wrapping/wrappers/gcpckms", []string{"internal/configutil/kms.go"}},
}

// guardedFile is what the matchers need to know about a file: its package's
// import path, and the package each local import name stands for.
type guardedFile struct {
	pkg     string
	imports map[string]string // import path → local name
	names   map[string]string // local name → import path
}

func newGuardedFile(module, rel string, file *ast.File) *guardedFile {
	f := &guardedFile{
		pkg:     module + "/" + filepath.ToSlash(filepath.Dir(rel)),
		imports: map[string]string{},
		names:   map[string]string{},
	}
	for _, spec := range file.Imports {
		path := strings.Trim(spec.Path.Value, `"`)
		name := importName(path)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		f.imports[path] = name
		f.names[name] = path
	}
	return f
}

// importName is the name a package is used under when its import gives none: the
// last element of its path, or the one before a major version.
func importName(path string) string {
	elems := strings.Split(path, "/")
	name := elems[len(elems)-1]
	if len(elems) > 1 && len(name) > 1 && name[0] == 'v' && strings.Trim(name[1:], "0123456789") == "" {
		name = elems[len(elems)-2]
	}
	return name
}

// inspect calls visit on every node under n. A selector's Sel is not visited on its
// own, so x.Name never passes for a bare Name.
func (f *guardedFile) inspect(n ast.Node, visit func(ast.Node)) {
	ast.Inspect(n, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		visit(n)
		if sel, ok := n.(*ast.SelectorExpr); ok {
			f.inspect(sel.X, visit)
			return false
		}
		return true
	})
}

// isImport reports whether e names an imported package of the file.
func (f *guardedFile) isImport(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && f.names[id.Name] != ""
}

// pkgFunc matches a reference to the function name of package path, called or
// not: path.name from outside, a bare name inside. A name ending in * matches
// every name it begins.
func pkgFunc(path, name string) func(*guardedFile, ast.Node) bool {
	matches := func(s string) bool {
		if prefix, ok := strings.CutSuffix(name, "*"); ok {
			return strings.HasPrefix(s, prefix)
		}
		return s == name
	}
	return func(f *guardedFile, n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			id, ok := n.X.(*ast.Ident)
			return ok && f.names[id.Name] == path && matches(n.Sel.Name)
		case *ast.Ident:
			return f.pkg == path && matches(n.Name)
		}
		return false
	}
}

// method matches x.name, x not a package, in package pkg ("" for any). With
// minArgs above zero, only a call passing at least that many arguments matches.
func method(pkg, name string, minArgs int) func(*guardedFile, ast.Node) bool {
	return func(f *guardedFile, n ast.Node) bool {
		if pkg != "" && f.pkg != pkg {
			return false
		}
		if minArgs > 0 {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < minArgs {
				return false
			}
			n = call.Fun
		}
		sel, ok := n.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == name && !f.isImport(sel.X)
	}
}

// literal matches a string literal holding any of subs.
func literal(subs ...string) func(*guardedFile, ast.Node) bool {
	return func(_ *guardedFile, n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return false
		}
		for _, s := range subs {
			if strings.Contains(lit.Value, s) {
				return true
			}
		}
		return false
	}
}

func anyOf(ms ...func(*guardedFile, ast.Node) bool) func(*guardedFile, ast.Node) bool {
	return func(f *guardedFile, n ast.Node) bool {
		for _, m := range ms {
			if m(f, n) {
				return true
			}
		}
		return false
	}
}

// funcName is "Func", or "Type.Method" for a method.
func funcName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	return typeName(fd.Recv.List[0].Type) + "." + fd.Name.Name
}

// typeName is the name of the type e spells, without pointer, package or type
// arguments.
func typeName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.StarExpr:
		return typeName(e.X)
	case *ast.IndexExpr:
		return typeName(e.X)
	case *ast.IndexListExpr:
		return typeName(e.X)
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.Ident:
		return e.Name
	}
	return ""
}

// releasesWhatItSigns reports whether fd hands a JWT to the gate: it calls
// Release(ctx, assertion) or releaseClientAssertion, or returns a
// *SignedAssertion for its caller to release.
func releasesWhatItSigns(fd *ast.FuncDecl) bool {
	if fd.Type.Results != nil {
		for _, r := range fd.Type.Results.List {
			if star, ok := r.Type.(*ast.StarExpr); ok && typeName(star.X) == "SignedAssertion" {
				return true
			}
		}
	}
	return fd.Body != nil && anyNode(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return false
		}
		switch fun := call.Fun.(type) {
		case *ast.SelectorExpr:
			return fun.Sel.Name == "Release" && len(call.Args) == 2
		case *ast.Ident:
			return fun.Name == "releaseClientAssertion"
		}
		return false
	})
}

// modulePath is the module's path, from root's go.mod.
func modulePath(t *testing.T, root string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(data)) {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.TrimSpace(path)
		}
	}
	t.Fatal("go.mod names no module")
	return ""
}
