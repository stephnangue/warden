package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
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

// ResolveValue returns value with its reference resolved: the contents of the
// file a "file://" reference names, or the value of the variable an "env://"
// one names, with surrounding whitespace trimmed. ok is false when value is
// not a reference, and value is then returned untouched, byte for byte.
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
		b, err := os.ReadFile(target)
		if err != nil {
			return "", true, fmt.Errorf("%s: file %s: %s", field, target, fileErrorReason(err))
		}
		raw = string(b)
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
