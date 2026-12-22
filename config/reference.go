package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// A reference names where a value is kept instead of holding it: the file a
// "file://" reference names, or the environment variable an "env://" one
// names. A value is a reference only when it starts with exactly one of the
// two prefixes, in lower case, with something after it. "env:X", "ENV://X",
// "string://x" and a bare prefix are plain values.
const (
	referenceFile = "file://"
	referenceEnv  = "env://"
)

// ErrReferenceEmpty is wrapped in the error of a reference that resolves to
// nothing once trimmed. Unlike one that doesn't resolve, which a check of a
// config in CI may tolerate, it is wrong wherever it is checked.
var ErrReferenceEmpty = errors.New("empty")

// ErrReferenceToReference is wrapped in the error of a reference whose value
// is itself one, which a seal's library would resolve again. Like an empty
// one, it is wrong wherever it is checked.
var ErrReferenceToReference = errors.New("names a value that is itself a reference, which the seal would resolve again")

// ErrReferenceNotAbsolute is wrapped in the error of a "file://" reference
// whose path is relative. Like an empty one, it is wrong wherever it is
// checked: no server resolves it.
var ErrReferenceNotAbsolute = errors.New("not an absolute path")

// ReferenceWrongEverywhere reports whether err, a reference's error, is one
// that no server would resolve either (empty, a reference to a reference, a
// relative path): a check of a config in CI reports it as an error, where a
// file or a variable absent there is a warning.
func ReferenceWrongEverywhere(err error) bool {
	return errors.Is(err, ErrReferenceEmpty) || errors.Is(err, ErrReferenceToReference) ||
		errors.Is(err, ErrReferenceNotAbsolute)
}

// IsReference reports whether value is a reference.
func IsReference(value string) bool {
	_, _, ok := splitReference(value)
	return ok
}

// IsBareReference reports whether value is a reference prefix with nothing
// after it: "file://" or "env://". It is not a reference, and a value that
// may hold one refuses it.
func IsBareReference(value string) bool {
	return value == referenceFile || value == referenceEnv
}

// splitReference returns the scheme ("file" or "env") and the target (the
// path or the variable name) of value, and whether it is a reference.
func splitReference(value string) (scheme, target string, ok bool) {
	switch {
	case strings.HasPrefix(value, referenceFile) && len(value) > len(referenceFile):
		return "file", value[len(referenceFile):], true
	case strings.HasPrefix(value, referenceEnv) && len(value) > len(referenceEnv):
		return "env", value[len(referenceEnv):], true
	}
	return "", "", false
}

// maxReferencedFile bounds a file a "file://" reference names: a secret, a
// CA bundle, a URL, never more.
const maxReferencedFile = 1 << 20

// utf8BOM is the byte order mark some editors put at the start of a file,
// which would otherwise become part of the value.
const utf8BOM = "\xef\xbb\xbf"

// ResolveValue returns value with its reference resolved: the contents of the
// file a "file://" reference names, or the value of the variable an "env://"
// one names, with surrounding whitespace and a leading UTF-8 byte order mark
// trimmed. ok is false when value is not a reference, and value is then
// returned untouched, byte for byte.
//
// A file is named by an absolute path, read the same wherever the server is
// started from, and is a regular file of at most 1 MiB: a device or a FIFO
// would never end, or block the start.
//
// field names the value in errors, which name the scheme and the file or the
// variable, and never hold the value, resolved or not, nor an error text
// from the operating system. A reference that resolves to nothing once
// trimmed is an error.
func ResolveValue(field, value string) (resolved string, ok bool, err error) {
	scheme, target, ok := splitReference(value)
	if !ok {
		return value, false, nil
	}
	var raw string
	switch scheme {
	case "file":
		b, err := ReadBoundedFile(target, maxReferencedFile)
		if err != nil {
			return "", true, fmt.Errorf("%s: file %s: %w", field, target, err)
		}
		raw = strings.TrimPrefix(string(b), utf8BOM)
	case "env":
		v, set := os.LookupEnv(target)
		if !set {
			return "", true, fmt.Errorf("%s: env %s: not set", field, target)
		}
		raw = v
	}
	resolved = strings.TrimSpace(raw)
	if resolved == "" {
		return "", true, fmt.Errorf("%s: %s %s: %w", field, scheme, target, ErrReferenceEmpty)
	}
	return resolved, true, nil
}

// ReadBoundedFile reads the file at path, checked first: an absolute path, a
// regular file once symlinks are followed (checked before it is opened, since
// opening a FIFO blocks), at most limit bytes. Its error is the reason alone,
// with neither the path nor the operating system's own text.
func ReadBoundedFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, ErrReferenceNotAbsolute
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, errors.New(fileErrorReason(err))
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New(fileErrorReason(err))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, errors.New(fileErrorReason(err))
	}
	if int64(len(b)) > limit {
		if limit%(1<<20) == 0 {
			return nil, fmt.Errorf("larger than %d MiB", limit>>20)
		}
		return nil, fmt.Errorf("larger than %d KiB", limit>>10)
	}
	return b, nil
}

// fileErrorReason words why a file can't be read without the operating
// system's own text, which may quote more than the path.
func fileErrorReason(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "no such file"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	}
	return "can't be read"
}
