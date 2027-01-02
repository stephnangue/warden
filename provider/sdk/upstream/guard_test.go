package upstream

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// parseAllowed lists the provider code that parses a URL from a non-constant
// string, and why that string cannot carry a request path that would be
// decoded a second time. Keyed by "<path under provider/>:<owner>", the owner
// being the top-level function, or the package-level variable whose value
// (a function literal in a spec, say) holds the call.
var parseAllowed = map[string]string{
	"ovh/provider.go:s3Host":                      "operator-configured URL, only its host is used",
	"msgraph/provider.go:checkGraphURL":           "operator-configured URL, validated",
	"sdk/httpproxy/links.go:checkExternalURL":     "operator-configured URL, validated; only compared with links, never sent to",
	"gws/config.go:checkOverrideURL":              "operator-configured URL, end-to-end builds only, validated",
	"mcp_aws/provider.go:resolveConfig":           "operator-configured URL",
	"aws/path_gateway.go:processRequest":          "only scheme and host are taken; the path is the request's own or TransformedPath with its encoding",
	"sdk/sigv4/sigv4.go:ForwardDirectOpts":        "re-serializes an already-built *url.URL, which round-trips",
	"sdk/dualgateway/gateway.go:handleAPIRequest": "re-serializes the *url.URL upstream.URL built, then sets it as is",
}

// urlParsers maps each function or method that turns a string into a URL, or
// sends a request to one, to the index of that string among its arguments.
var urlParsers = map[string]int{
	"net/url.Parse":                  0,
	"net/url.ParseRequestURI":        0,
	"(*net/url.URL).Parse":           0,
	"net/http.NewRequest":            1,
	"net/http.NewRequestWithContext": 2,
	"net/http.Get":                   0,
	"net/http.Head":                  0,
	"net/http.Post":                  0,
	"net/http.PostForm":              0,
	"(*net/http.Client).Get":         0,
	"(*net/http.Client).Head":        0,
	"(*net/http.Client).Post":        0,
	"(*net/http.Client).PostForm":    0,
}

// TestProvidersParseOnlyReviewedURLs guards the bug class this package
// removes: a provider that builds an upstream URL as a string and parses it
// decodes the request path a second time, so the upstream can receive a path
// other than the one the request was authorized on. Build the URL with URL
// instead.
//
// Every call under provider/ that parses a URL from a non-constant string must
// be listed in parseAllowed with the reason it is safe, so a new one is a
// reviewed choice. Calls are matched by type, so an aliased import or a method
// on a *url.URL or *http.Client is seen, and every top-level declaration is
// walked, function literals in package-level variables included.
func TestProvidersParseOnlyReviewedURLs(t *testing.T) {
	seen := map[string]bool{}
	files := 0
	for _, sf := range sourceFiles(t, "./provider/...") {
		rel := strings.TrimPrefix(sf.rel, "provider/")
		if strings.HasPrefix(rel, "sdk/upstream/") {
			continue
		}
		files++
		info := sf.pkg.TypesInfo
		for _, decl := range sf.file.Decls {
			owner := declOwner(decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				arg := urlArgument(info, call)
				if arg == nil {
					return true
				}
				if tv, ok := info.Types[arg]; ok && tv.Value != nil {
					return true // a constant
				}
				key := rel + ":" + owner
				if _, ok := parseAllowed[key]; !ok {
					t.Errorf("%s: %s parses a URL from a string; build it with upstream.URL, or list %q in parseAllowed with the reason it is safe",
						sf.pkg.Fset.Position(call.Pos()), owner, key)
				}
				seen[key] = true
				return true
			})
		}
	}
	if files < 50 {
		t.Fatalf("checked %d files; the provider load is broken", files)
	}
	for key := range parseAllowed {
		if !seen[key] {
			t.Errorf("parseAllowed lists %q, which parses no URL from a string any more; remove it", key)
		}
	}
}

// headerReaders are the methods that read a header by name.
var headerReaders = map[string]bool{
	"(net/http.Header).Get":             true,
	"(net/http.Header).Values":          true,
	"(net/textproto.MIMEHeader).Get":    true,
	"(net/textproto.MIMEHeader).Values": true,
}

// TestOnlyStripHopByHopReadsConnection guards the order every gateway
// depends on: the headers a client's Connection lines name are removed before
// Warden sets its own, so a client cannot name, and so remove, a credential or
// a scope header Warden set. connectionNames, which StripHopByHop removes by,
// is the one place that reads Connection; a second reader, run after Warden set
// its headers, could remove them.
//
// A read is a Get or Values call, or an index into a header, with a constant
// equal to Connection in any case.
func TestOnlyStripHopByHopReadsConnection(t *testing.T) {
	const allowed = "provider/sdk/upstream/headers.go:connectionNames"
	seen := false
	files := 0
	for _, sf := range sourceFiles(t, "./provider/...", "./framework/...") {
		files++
		info := sf.pkg.TypesInfo
		for _, decl := range sf.file.Decls {
			owner := sf.rel + ":" + declOwner(decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				var name ast.Expr
				switch n := n.(type) {
				case *ast.IndexExpr:
					if isHeader(info.TypeOf(n.X)) {
						name = n.Index
					}
				case *ast.CallExpr:
					if f := calledFunc(info, n.Fun); f != nil && headerReaders[f.FullName()] && len(n.Args) == 1 {
						name = n.Args[0]
					}
				}
				if name == nil || !isConstant(info, name, "Connection") {
					return true
				}
				if owner == allowed {
					seen = true
					return true
				}
				t.Errorf("%s: %s reads the Connection header; remove what it names with upstream.StripHopByHop, before any header is set",
					sf.pkg.Fset.Position(n.Pos()), declOwner(decl))
				return true
			})
		}
	}
	if files < 80 {
		t.Fatalf("checked %d files; the load is broken", files)
	}
	if !seen {
		t.Errorf("%s reads no Connection header any more; the guard is checking the wrong function", allowed)
	}
}

// forwardSites lists the provider code that sends a client's request on to an
// upstream, keyed by "<path under provider/>:<owner>". Each names the
// function that removes the client's hop-by-hop headers from that request,
// with upstream.StripHopByHop, before Warden sets its own. A reviewer checks
// that it runs first; the guard checks that it calls StripHopByHop.
var forwardSites = map[string]string{
	"sdk/httpproxy/gateway.go:handleGateway":      "sdk/httpproxy/headers.go:StripInboundHeaders",
	"vault/path_gateway.go:handleGateway":         "vault/path_gateway.go:prepareHeaders",
	"gcp/path_gateway.go:handleGateway":           "gcp/path_gateway.go:prepareHeaders",
	"azure/path_gateway.go:handleGateway":         "azure/path_gateway.go:prepareHeaders",
	"sdk/dualgateway/gateway.go:handleAPIRequest": "sdk/dualgateway/gateway.go:handleAPIRequest",
	"sdk/sigv4/sigv4.go:ForwardDirectOpts":        "sdk/sigv4/sigv4.go:NormalizeRequest", // each caller normalizes before it signs
	"alicloud/path_gateway.go:forward":            "alicloud/path_gateway.go:handleAPIRequest",
}

// forwarders are the methods that send a request on.
var forwarders = map[string]bool{
	"(*net/http/httputil.ReverseProxy).ServeHTTP": true,
	"(net/http.RoundTripper).RoundTrip":           true,
	"(*net/http.Transport).RoundTrip":             true,
}

// TestGatewaysForwardFromReviewedSites keeps every place a provider sends a
// request on in forwardSites, so a new gateway is reviewed for the order
// TestOnlyStripHopByHopReadsConnection depends on. A use of a forwarder,
// called or taken as a method value, is matched by type.
func TestGatewaysForwardFromReviewedSites(t *testing.T) {
	seen := map[string]bool{}
	strips := map[string]bool{}
	files := 0
	for _, sf := range sourceFiles(t, "./provider/...") {
		files++
		rel := strings.TrimPrefix(sf.rel, "provider/")
		info := sf.pkg.TypesInfo
		for _, decl := range sf.file.Decls {
			key := rel + ":" + declOwner(decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					if f := calledFunc(info, n.Fun); f != nil && f.FullName() == "github.com/stephnangue/warden/provider/sdk/upstream.StripHopByHop" {
						strips[key] = true
					}
				case *ast.SelectorExpr:
					if f := calledFunc(info, n); f != nil && forwarders[f.FullName()] {
						if _, ok := forwardSites[key]; !ok {
							t.Errorf("%s: %s sends a request on; list %q in forwardSites with the function that removes its hop-by-hop headers",
								sf.pkg.Fset.Position(n.Pos()), key, key)
						}
						seen[key] = true
					}
				}
				return true
			})
		}
	}
	if files < 50 {
		t.Fatalf("checked %d files; the provider load is broken", files)
	}
	for site, stripper := range forwardSites {
		if !seen[site] {
			t.Errorf("forwardSites lists %q, which sends no request on any more; remove it", site)
		}
		if !strips[stripper] {
			t.Errorf("forwardSites says %q removes the hop-by-hop headers for %q, but it does not call upstream.StripHopByHop", stripper, site)
		}
	}
}

// normalizers are sigv4.NormalizeRequest and the functions that return its
// result as their own.
var normalizers = map[string]bool{
	"github.com/stephnangue/warden/provider/sdk/sigv4.NormalizeRequest":         true,
	"(*github.com/stephnangue/warden/provider/aws.awsBackend).normalizeRequest": true,
}

// TestNormalizeRequestErrorStopsTheRequest guards what a gateway does with a
// body that does not decode: it returns, and forwards nothing. Each call to one
// of normalizers must be followed at once by an "if err != nil" that returns,
// unless one of normalizers returns the call itself. Assigning the error is not
// enough: the gateways reuse one err variable, so the compiler does not notice
// that it is never read.
func TestNormalizeRequestErrorStopsTheRequest(t *testing.T) {
	calls, handled := map[string]bool{}, map[string]bool{}
	for _, sf := range sourceFiles(t, "./provider/...") {
		info := sf.pkg.TypesInfo
		normalizes := func(expr ast.Expr) bool {
			call, ok := expr.(*ast.CallExpr)
			if !ok {
				return false
			}
			f := calledFunc(info, call.Fun)
			return f != nil && normalizers[f.FullName()]
		}
		at := func(n ast.Node) string { return sf.pkg.Fset.Position(n.Pos()).String() }
		for _, decl := range sf.file.Decls {
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					if normalizes(n) {
						calls[at(n)] = true
					}
				case *ast.ReturnStmt:
					if fn, ok := decl.(*ast.FuncDecl); ok && len(n.Results) == 1 && normalizes(n.Results[0]) {
						if f, ok := info.Defs[fn.Name].(*types.Func); ok && normalizers[f.FullName()] {
							handled[at(n.Results[0])] = true
						}
					}
				case *ast.BlockStmt:
					for i, stmt := range n.List[:max(len(n.List)-1, 0)] {
						assign, ok := stmt.(*ast.AssignStmt)
						if !ok || len(assign.Rhs) != 1 || !normalizes(assign.Rhs[0]) {
							continue
						}
						if returnsOn(n.List[i+1], assign.Lhs[len(assign.Lhs)-1]) {
							handled[at(assign.Rhs[0])] = true
						}
					}
				}
				return true
			})
		}
	}
	if len(calls) < 5 {
		t.Fatalf("found %d calls; the guard is checking the wrong functions", len(calls))
	}
	for call := range calls {
		if !handled[call] {
			t.Errorf("%s: a body that does not decode must not be forwarded; follow the call with an \"if err != nil\" that answers 400 and returns", call)
		}
	}
}

// returnsOn reports whether stmt is "if err != nil { ...; return }" for the
// variable err. An "if err := f(); err != nil" tests another err.
func returnsOn(stmt ast.Stmt, err ast.Expr) bool {
	name, ok := err.(*ast.Ident)
	check, isIf := stmt.(*ast.IfStmt)
	if !ok || !isIf || check.Init != nil || len(check.Body.List) == 0 {
		return false
	}
	cond, ok := check.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ {
		return false
	}
	x, ok := cond.X.(*ast.Ident)
	y, isNil := cond.Y.(*ast.Ident)
	if !ok || !isNil || x.Name != name.Name || y.Name != "nil" {
		return false
	}
	_, returns := check.Body.List[len(check.Body.List)-1].(*ast.ReturnStmt)
	return returns
}

// sourceFile is a non-test Go file of a loaded package.
type sourceFile struct {
	rel  string // slash-separated, from the module root
	file *ast.File
	pkg  *packages.Package
}

// sourceFiles loads the packages matching patterns from the module root, with
// their types, and returns their non-test files.
func sourceFiles(t *testing.T, patterns ...string) []sourceFile {
	t.Helper()
	root := moduleRoot(t)
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax |
			packages.NeedTypes | packages.NeedTypesInfo,
		Dir: root,
	}
	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		t.Fatal(err)
	}
	if n := packages.PrintErrors(pkgs); n > 0 {
		t.Fatalf("%d errors loading %v", n, patterns)
	}
	var files []sourceFile
	for _, pkg := range pkgs {
		for _, f := range pkg.Syntax {
			rel, err := filepath.Rel(root, pkg.Fset.File(f.Pos()).Name())
			if err != nil {
				t.Fatal(err)
			}
			if rel = filepath.ToSlash(rel); !strings.HasSuffix(rel, "_test.go") {
				files = append(files, sourceFile{rel: rel, file: f, pkg: pkg})
			}
		}
	}
	return files
}

// calledFunc returns the function or method expr names, as a selector or a
// bare (dot-imported) name, or nil.
func calledFunc(info *types.Info, expr ast.Expr) *types.Func {
	var id *ast.Ident
	switch e := expr.(type) {
	case *ast.SelectorExpr:
		id = e.Sel
	case *ast.Ident:
		id = e
	default:
		return nil
	}
	f, _ := info.Uses[id].(*types.Func)
	return f
}

// isHeader reports whether t is http.Header or textproto.MIMEHeader.
func isHeader(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return false
	}
	switch named.Obj().Pkg().Path() + "." + named.Obj().Name() {
	case "net/http.Header", "net/textproto.MIMEHeader":
		return true
	}
	return false
}

// isConstant reports whether expr is a string constant equal to want in any
// case.
func isConstant(info *types.Info, expr ast.Expr, want string) bool {
	tv, ok := info.Types[expr]
	return ok && tv.Value != nil && tv.Value.Kind() == constant.String &&
		strings.EqualFold(constant.StringVal(tv.Value), want)
}

// declOwner names a top-level declaration: a function by its name, a variable
// or constant declaration by its first name.
func declOwner(decl ast.Decl) string {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		return d.Name.Name
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			if vs, ok := spec.(*ast.ValueSpec); ok && len(vs.Names) > 0 {
				return vs.Names[0].Name
			}
		}
	}
	return "?"
}

// urlArgument returns the URL argument of a call to one of urlParsers, or nil.
func urlArgument(info *types.Info, call *ast.CallExpr) ast.Expr {
	f := calledFunc(info, call.Fun)
	if f == nil {
		return nil
	}
	i, ok := urlParsers[f.FullName()]
	if !ok || i >= len(call.Args) {
		return nil
	}
	return call.Args[i]
}

// moduleRoot returns the directory holding go.mod, walking up from the test's.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
