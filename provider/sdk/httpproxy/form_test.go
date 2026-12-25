package httpproxy

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	formData = `Content-Disposition: form-data; `
	// formType labels the bodies of these tests: their boundary is "b".
	formType = "multipart/form-data; boundary=b"
)

// formBody is a form of one part per header block given, each with the content
// "v", between lines of boundary.
func formBody(boundary string, heads ...string) string {
	var s strings.Builder
	for i, head := range heads {
		if i > 0 {
			s.WriteString("\r\n")
		}
		s.WriteString("--" + boundary + "\r\n" + head + "\r\n\r\nv")
	}
	if len(heads) > 0 {
		s.WriteString("\r\n")
	}
	return s.String() + "--" + boundary + "--\r\n"
}

func writtenForm(t *testing.T, f *Form) string {
	t.Helper()
	b, err := io.ReadAll(f.body())
	require.NoError(t, err)
	assert.EqualValues(t, len(b), f.size, "the length announced is the length written")
	return string(b)
}

func TestFormBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, encoding string
		labels         []string
		want           string
		status         int
	}{
		{name: "a boundary", labels: []string{formType}, want: "b"},
		{name: "quoted, another case", labels: []string{`Multipart/Form-Data; charset=utf-8; Boundary="a b"`}, want: "a b"},
		{name: "no boundary", labels: []string{"multipart/form-data"}, status: 400},
		{name: "an empty boundary", labels: []string{`multipart/form-data; boundary=""`}, status: 400},
		{name: "two boundaries", labels: []string{"multipart/form-data; boundary=b; boundary=c"}, status: 400},
		{name: "a boundary outside ASCII", labels: []string{`multipart/form-data; boundary="é"`}, status: 400},
		{name: "two labels", labels: []string{formType, formType}, status: 400},
		{name: "a list in one label", labels: []string{formType + ", text/plain"}, status: 400},
		{name: "multipart/mixed", labels: []string{"multipart/mixed; boundary=b"}, status: 415},
		{name: "multipart/related", labels: []string{"multipart/related; boundary=b"}, status: 415},
		{name: "encoded", labels: []string{formType}, encoding: "gzip", status: 415},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", nil)
			r.Header["Content-Type"] = tc.labels
			if tc.encoding != "" {
				r.Header.Set("Content-Encoding", tc.encoding)
			}
			got, status, err := formBoundary(r)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.status != 0, err != nil)
		})
	}
}

// Each form is read one way, and written in one layout whatever the client's.
func TestParseForm(t *testing.T) {
	const file = formData + `name="f"; filename=`
	for _, tc := range []struct {
		name, body string
		// want holds the header blocks of the written form.
		want []string
	}{
		{"a field", formBody("b", formData+`name="a"`), []string{formData + `name="a"`}},
		{"two fields of one name", formBody("b", formData+`name="a[]"`, formData+`name="a[]"`), []string{formData + `name="a[]"`, formData + `name="a[]"`}},
		{"no final CRLF", strings.TrimSuffix(formBody("b", formData+`name="a"`), "\r\n"), []string{formData + `name="a"`}},
		{"no part", "--b--\r\n", nil},
		{"a name without quotes, another case", formBody("b", `content-disposition: Form-Data; NAME=a`), []string{formData + `name="a"`}},
		{"a name with a colon", formBody("b", formData+`name=":action"`), []string{formData + `name=":action"`}},
		{"an extended name", formBody("b", formData+`name*=utf-8''a%62`), []string{formData + `name="ab"`}},
		{"a file", formBody("b", file+"\"t.txt\"\r\nContent-Type: text/plain"), []string{file + "\"t.txt\"\r\nContent-Type: text/plain"}},
		{"a file, the name last", formBody("b", formData+`filename="t.txt"; name="f"`), []string{file + `"t.txt"`}},
		{"an empty file name", formBody("b", file+`""`), []string{file + `""`}},
		{"a file name with a quote", formBody("b", file+`"a\"b"`), []string{file + `"a\"b"`}},
		{"a file name with a percent that escapes nothing", formBody("b", file+`"100% %x2 %2.txt%4"`), []string{file + `"100% %x2 %2.txt%4"`}},
		{"a file name with a colon", formBody("b", file+`"content-plan: v2"`), []string{file + `"content-plan: v2"`}},
		{"a file name with a semicolon", formBody("b", file+`"a; b"`), []string{file + `"a; b"`}},
		{"a file name in UTF-8", formBody("b", file+`"é.txt"`), []string{file + `"é.txt"`}},
		{"an extended file name", formBody("b", file+`"e.txt"; filename*=utf-8''%C3%A9.txt`), []string{file + `"é.txt"`}},
		{"a part type with a charset", formBody("b", formData+"name=\"a\"\r\nContent-Type: Text/Plain;charset=UTF-8"), []string{formData + "name=\"a\"\r\nContent-Type: text/plain; charset=UTF-8"}},
		{"an identity transfer encoding", formBody("b", formData+"name=\"a\"\r\nContent-Transfer-Encoding: Binary"), []string{formData + `name="a"`}},
		{"other headers", formBody("b", "X-Other: 1\r\n"+formData+"name=\"a\"\r\nContent-ID: c\r\nContent-Length: 9"), []string{formData + `name="a"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := parseForm([]byte(tc.body), "b", "new")
			require.NoError(t, err)
			assert.Equal(t, formBody("new", tc.want...), writtenForm(t, f))
			assert.Equal(t, "multipart/form-data; boundary=new", f.contentType())
		})
	}

	many := make([]string, maxFormParts+1)
	for i := range many {
		many[i] = formData + `name="a"`
	}
	long := formData + `name="a"` + "\r\nX-Long: " + strings.Repeat("x", maxFormPartHead)
	field := formData + `name="a"`
	for _, tc := range []struct {
		name, body string
		err        error
	}{
		{"a preamble", "x\r\n" + formBody("b", field), errFormFraming},
		{"a space before the boundary", " " + formBody("b", field), errFormFraming},
		{"a space after the boundary", strings.Replace(formBody("b", field), "--b\r\n", "--b \r\n", 1), errFormFraming},
		{"lines ending in LF", strings.ReplaceAll(formBody("b", field), "\r\n", "\n"), errFormFraming},
		{"another boundary", formBody("c", field), errFormFraming},
		{"a boundary right after the blank line", "--b\r\n" + field + "\r\n\r\n--b\r\n" + field + "\r\n\r\nv\r\n--b--\r\n", errFormFraming},
		{"the closing boundary right after the blank line", "--b\r\n" + field + "\r\n\r\n--b--\r\n", errFormFraming},
		{"a content that starts with the boundary", "--b\r\n" + field + "\r\n\r\n--bx\r\n--b--\r\n", errFormFraming},
		{"no closing boundary", "--b\r\n" + field + "\r\n\r\nv", errFormFraming},
		{"cut after a boundary line", "--b\r\n" + field + "\r\n\r\nv\r\n--b\r\n", errFormHead},
		{"a content line that starts with the boundary", "--b\r\n" + field + "\r\n\r\nv\r\n--bx\r\n--b--\r\n", errFormFraming},
		{"an epilogue", formBody("b", field) + "x", errFormFraming},
		{"a part after the closing boundary", formBody("b", field) + formBody("b", field), errFormFraming},
		{"too many parts", formBody("b", many...), errFormParts},
		{"a header block too long", formBody("b", long), errFormHead},
		{"a folded header", formBody("b", formData+"\r\n name=\"a\""), errFormHead},
		{"a header without a colon", formBody("b", field+"\r\nx"), errFormHead},
		{"a header without a name", formBody("b", field+"\r\n: x"), errFormHead},
		{"a header name with a space", formBody("b", field+"\r\nX : x"), errFormHead},
		{"a header name outside ASCII", formBody("b", field+"\r\nÉ: x"), errFormHead},
		{"a CR in a header", formBody("b", field+"\rX: x"), errFormHead},
		{"an LF in a header", formBody("b", field+"\nX: x"), errFormHead},
		{"a NUL in a header", formBody("b", field+"\x00"), errFormHead},
		{"a part without headers", "--b\r\n\r\nv\r\n--b--\r\n", errFormDisp},
		{"no disposition", formBody("b", "Content-ID: a"), errFormDisp},
		{"two dispositions", formBody("b", field+"\r\n"+field), errFormDisp},
		{"another disposition", formBody("b", `Content-Disposition: attachment; name="a"`), errFormDisp},
		{"another parameter", formBody("b", field+`; x="y"`), errFormDisp},
		{"a name given twice", formBody("b", field+`; name="c"`), errFormDisp},
		{"a file name in another charset", formBody("b", field+`; filename*=iso-8859-1''%E9`), errFormDisp},
		{"no name", formBody("b", formData+`filename="x"`), errFormName},
		{"an empty name", formBody("b", formData+`name=""`), errFormName},
		{"a name with a quote", formBody("b", formData+`name="a\"b"`), errFormName},
		{"a name with a backslash", formBody("b", formData+`name="a\b"`), errFormName},
		{"a name with a semicolon", formBody("b", formData+`name="a;b"`), errFormName},
		{"a name with a tab", formBody("b", formData+`name*=utf-8''a%09`), errFormName},
		{"a name outside ASCII", formBody("b", formData+`name="é"`), errFormName},
		{"a name with a part header", formBody("b", formData+`name="Content-Type: text/html"`), errFormName},
		{"a file name with a part type", formBody("b", formData+`name="a"; filename="CONTENT-type: text/html .png"`), errFormFileName},
		{"a file name with a disposition", formBody("b", formData+`name="a"; filename="content-disposition:x"`), errFormFileName},
		{"a file name with a percent escape", formBody("b", formData+`name="a"; filename="x%2ephp"`), errFormFileName},
		{"a file name that ends in one", formBody("b", formData+`name="a"; filename="x%5C"`), errFormFileName},
		{"an extended file name with a percent escape", formBody("b", formData+`name="a"; filename*=utf-8''x%252Ephp`), errFormFileName},
		{"a file name with a path", formBody("b", formData+`name="a"; filename="dir/f"`), errFormFileName},
		{"a file name with a backslash", formBody("b", formData+`name="a"; filename="C:\dir\f"`), errFormFileName},
		{"a file name that is not UTF-8", formBody("b", formData+"name=\"a\"; filename=\"\xff\""), errFormFileName},
		{"a file name with a control character", formBody("b", formData+`name="a"; filename*=utf-8''x%0D%0A`), errFormFileName},
		{"a file name with a parameter", formBody("b", formData+`name="a"; filename="x; NAME=b"`), errFormFileName},
		{"two part types", formBody("b", field+"\r\nContent-Type: text/plain\r\nContent-Type: text/plain"), errFormPartType},
		{"an empty part type", formBody("b", field+"\r\nContent-Type:"), errFormPartType},
		{"a part type with a parameter", formBody("b", field+"\r\nContent-Type: text/plain; filename=x"), errFormPartType},
		{"a part charset that is no token", formBody("b", field+"\r\nContent-Type: text/plain; charset=\"a;b\""), errFormPartType},
		{"a list of part types", formBody("b", field+"\r\nContent-Type: text/plain, text/html"), errFormPartType},
		{"an encoded content", formBody("b", field+"\r\nContent-Transfer-Encoding: quoted-printable"), errFormTransfer},
		{"two transfer encodings", formBody("b", field+"\r\nContent-Transfer-Encoding: 8bit\r\nContent-Transfer-Encoding: 8bit"), errFormTransfer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := parseForm([]byte(tc.body), "b", "new")
			assert.ErrorIs(t, err, tc.err)
			assert.Nil(t, f)
		})
	}

	t.Run("contents are forwarded byte for byte", func(t *testing.T) {
		contents := []string{"", "\r", "\r\n", "a\r\n\r\nb", "x--b--", "\r\n--", "\r\n-b", "\x00\xff", "--new\r\n"}
		var body strings.Builder
		for i, c := range contents {
			fmt.Fprintf(&body, "--b\r\n%sname=\"p%d\"\r\n\r\n%s\r\n", formData, i, c)
		}
		f, err := parseForm([]byte(body.String()+"--b--\r\n"), "b", "fresh")
		require.NoError(t, err)
		require.Len(t, f.Parts, len(contents))
		mr := multipart.NewReader(strings.NewReader(writtenForm(t, f)), "fresh")
		for i, want := range contents {
			assert.Equal(t, want, string(f.Parts[i].Content))
			p, err := mr.NextRawPart()
			require.NoError(t, err)
			got, err := io.ReadAll(p)
			require.NoError(t, err)
			assert.Equal(t, want, string(got))
		}
	})

	t.Run("what a hook does to the parts is not forwarded", func(t *testing.T) {
		f, err := parseForm([]byte(formBody("b", field, field)), "b", "new")
		require.NoError(t, err)
		f.Parts[0].Name, f.Parts = "z", f.Parts[:1]
		assert.Equal(t, formBody("new", field, field), writtenForm(t, f))
		assert.Equal(t, formBody("new", field, field), writtenForm(t, f), "read twice")
	})

	// The file name written is read back as the one that was read.
	t.Run("file names round-trip", func(t *testing.T) {
		rng := rand.New(rand.NewSource(7))
		pieces := []string{"x", `"`, ";", ":", " ", "é", "%", "(", "=", ".txt", `""`}
		for range 20000 {
			var name string
			for n := 1 + rng.Intn(6); n > 0; n-- {
				name += pieces[rng.Intn(len(pieces))]
			}
			require.True(t, fileNameOK(name), name)
			p := FormPart{Name: "f", IsFile: true, FileName: name}
			_, line, _ := strings.Cut(string(p.head("b", true)), "Content-Disposition: ")
			_, params, err := mime.ParseMediaType(strings.TrimSuffix(line, "\r\n\r\n"))
			require.NoError(t, err, line)
			require.Equal(t, map[string]string{"name": "f", "filename": name}, params, line)
		}
	})

	// Contents are not copied: a larger file costs no allocation more.
	t.Run("allocations do not grow with the file", func(t *testing.T) {
		allocs := func(size int) float64 {
			_, body := uploadBody(size)
			return testing.AllocsPerRun(20, func() {
				f, err := parseForm(body, "b", "new")
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, f.body())
			})
		}
		assert.Equal(t, allocs(1<<10), allocs(10<<20))
	})
}

func TestHasMultipartLabel(t *testing.T) {
	for _, tc := range []struct {
		labels []string
		want   bool
	}{
		{[]string{formType}, true},
		{[]string{" \tMultipart/Mixed"}, true},
		{[]string{"text/plain", formType}, true},
		{[]string{"application/json"}, false},
		{[]string{"multipart"}, false},
		{nil, false},
	} {
		h := http.Header{"Content-Type": tc.labels}
		assert.Equal(t, tc.want, hasMultipartLabel(h), tc.labels)
		assert.Zero(t, testing.AllocsPerRun(100, func() { hasMultipartLabel(h) }), tc.labels)
	}
}

// --- recorded vectors ---

var updateFormVectors = flag.Bool("update", false, "rewrite testdata/form_vectors.json; scripts/rack-form-vectors.rb then adds Rack's readings")

const formVectorsFile = "testdata/form_vectors.json"

// formVector is a multipart body, what the gateway makes of it, and how Rack
// reads the form the gateway writes.
type formVector struct {
	Name    string      `json:"name"`
	Body    []byte      `json:"body"`
	Refused string      `json:"refused,omitempty"`
	Written []byte      `json:"written,omitempty"`
	Rack    *rackReader `json:"rack,omitempty"`
}

type rackReader struct {
	Version string `json:"version"`
	Method  string `json:"method"`
	// Fields are Rack's, by name; a part with an empty file name is not one.
	Fields map[string]rackField `json:"fields"`
}

// rackField is a field as Rack gives it to an application, which gets a file
// name and a type for a file only.
type rackField struct {
	File     bool   `json:"file,omitempty"`
	FileName string `json:"filename,omitempty"`
	Type     string `json:"type,omitempty"`
	Content  []byte `json:"content"`
}

// TestFormVectors holds the reader and the writer to recorded forms, and to how
// the parser of Rack applications reads what is written: the same fields, files
// with their names and types, and contents, and the method the request was sent
// with. To regenerate:
//
//	go test ./provider/sdk/httpproxy -run TestFormVectors -update
//	gem fetch rack -v 2.2.25 && gem unpack rack-2.2.25.gem --target /tmp/rack
//	ruby scripts/rack-form-vectors.rb /tmp/rack/rack-2.2.25 provider/sdk/httpproxy/testdata/form_vectors.json
func TestFormVectors(t *testing.T) {
	if *updateFormVectors {
		writeFormVectors(t)
		return
	}
	raw, err := os.ReadFile(formVectorsFile)
	require.NoError(t, err)
	var vectors []formVector
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.Len(t, vectors, formVectorCount)

	for _, v := range vectors {
		f, err := parseForm(v.Body, "b", "new")
		if v.Refused != "" {
			assert.EqualError(t, err, v.Refused, v.Name)
			continue
		}
		require.NoError(t, err, v.Name)
		assert.Equal(t, string(v.Written), writtenForm(t, f), v.Name)

		require.NotNil(t, v.Rack, "%s: no Rack reading: run scripts/rack-form-vectors.rb", v.Name)
		assert.Equal(t, "POST", v.Rack.Method, v.Name)
		want := map[string]rackField{}
		for _, p := range f.Parts {
			field := rackField{Content: append([]byte{}, p.Content...)}
			if p.IsFile {
				field.File, field.FileName, field.Type = true, p.FileName, p.ContentType
			}
			if !p.IsFile || p.FileName != "" {
				want[p.Name] = field
			}
		}
		assert.Equal(t, want, v.Rack.Fields, v.Name)
	}
}

const formVectorCount = 200

// writeFormVectors writes bodies edited at random from three seeds. Only
// names Rack keeps apart are recorded: one part per name, no brackets.
func writeFormVectors(t *testing.T) {
	seeds := []string{
		formBody("b", formData+`name="a"`),
		formBody("b", formData+`name="a"`, formData+"name=\"f\"; filename=\"t.txt\"\r\nContent-Type: text/plain"),
		formBody("b", formData+"name=\"f\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary", formData+`name=c`),
	}
	edits := []string{"\r\n", "\n", "\r", " ", "\t", "--b", "--b--", "\r\n--b\r\n", `"`, `\`, ";", ":", "=", ",", "*", "%", "%22", "%2e", "é", `\"`, "Content-Type: a/b", "\x00", "v", "name=", "; name=c", `; name="c"`, "; filename=", `filename="x"`, formData + `name="c"`, "Content-ID: c", "X-", "Content-Type: text/plain", "Content-Transfer-Encoding: quoted-printable\r\n", "*=utf-8''c", "\r\n\r\n", "--", "b"}
	rng := rand.New(rand.NewSource(1))
	var vectors []formVector
	seen := map[string]bool{}
	var forwarded, refused int
	for forwarded+refused < formVectorCount {
		body := seeds[rng.Intn(len(seeds))]
		for n := rng.Intn(4); n > 0; n-- {
			at := rng.Intn(len(body) + 1)
			end := at
			if rng.Intn(3) == 0 {
				end = min(len(body), at+rng.Intn(6))
			}
			body = body[:at] + edits[rng.Intn(len(edits))] + body[end:]
		}
		if seen[body] {
			continue
		}
		seen[body] = true
		v := formVector{Body: []byte(body)}
		f, err := parseForm(v.Body, "b", "new")
		switch {
		case err != nil && refused < formVectorCount/2:
			refused++
			v.Refused = err.Error()
		case err == nil && forwarded < formVectorCount/2 && flatNames(f):
			forwarded++
			v.Written = []byte(writtenForm(t, f))
		default:
			continue
		}
		v.Name = fmt.Sprintf("form %d", len(vectors)+1)
		vectors = append(vectors, v)
	}

	// One vector per line, as the Ruby script writes them.
	lines := make([]string, len(vectors))
	for i, v := range vectors {
		line, err := json.Marshal(v)
		require.NoError(t, err)
		lines[i] = string(line)
	}
	require.NoError(t, os.MkdirAll("testdata", 0o755))
	require.NoError(t, os.WriteFile(formVectorsFile, []byte("[\n"+strings.Join(lines, ",\n")+"\n]\n"), 0o644))
}

func flatNames(f *Form) bool {
	names := map[string]bool{}
	for _, p := range f.Parts {
		if names[p.Name] || strings.ContainsAny(p.Name, "[] ") {
			return false
		}
		names[p.Name] = true
	}
	return true
}

// --- benchmarks ---

// uploadBody is a form of a field and a file of size bytes, and its label.
func uploadBody(size int) (string, []byte) {
	var b bytes.Buffer
	b.WriteString("--b\r\n" + formData + "name=\"a\"\r\n\r\nv\r\n--b\r\n" + formData + "name=\"file\"; filename=\"f.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n")
	b.Write(bytes.Repeat([]byte("x"), size))
	b.WriteString("\r\n--b--\r\n")
	return formType, b.Bytes()
}

func BenchmarkForm_NotMultipart(b *testing.B) {
	h := http.Header{"Content-Type": {"application/json"}}
	b.ReportAllocs()
	for b.Loop() {
		hasMultipartLabel(h)
	}
}

func benchmarkForm(b *testing.B, size int) {
	label, body := uploadBody(size)
	pb := &proxyBackend{spec: &ProviderSpec{CheckForm: func(*logical.Request, *Form, map[string]any) (int, error) { return 0, nil }}}
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		r := &http.Request{Method: "POST", Header: http.Header{"Content-Type": {label}}, ContentLength: int64(len(body))}
		req := &logical.Request{HTTPRequest: r}
		req.SetBufferedBody(body)
		if _, err := pb.readForm(req, nil, 100<<20); err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, r.Body)
	}
}

func BenchmarkForm_Fields(b *testing.B)      { benchmarkForm(b, 1) }
func BenchmarkForm_Upload10MiB(b *testing.B) { benchmarkForm(b, 10<<20) }
