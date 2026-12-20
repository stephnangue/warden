// Package opaque holds a value that nothing prints: formatting, marshalling
// and logging it all write a placeholder, and only Reveal reads it.
//
// It is for a value that must reach one reader, such as a signed JWT on its
// way to the audit encoder, past code that logs what it handles: a panic
// logged with its value, a struct printed with %v, a test failure that dumps
// what it compared.
package opaque

import (
	"fmt"
	"io"
	"log/slog"
)

// Placeholder is what a Value is written as, whatever it holds.
const Placeholder = "[opaque]"

// Value holds a T that only Reveal reads.
//
// The zero Value holds T's zero value. A Value is immutable and may be copied
// and read from several goroutines at once.
type Value[T any] struct {
	// get returns the value. A function and not a field holding it: a dump
	// that reads fields by reflection, as %v does for an unexported field and
	// testify does with methods disabled, finds no value to print in a func.
	get func() T
}

// New returns a Value holding v.
func New[T any](v T) Value[T] {
	return Value[T]{get: func() T { return v }}
}

// Reveal returns the value v holds. Every reader of a Value goes through it,
// so the readers are the callers of Reveal.
func Reveal[T any](v Value[T]) T {
	if v.get == nil {
		var zero T
		return zero
	}
	return v.get()
}

// IsZero reports whether v is the zero Value: one New did not make.
func (v Value[T]) IsZero() bool { return v.get == nil }

// String implements fmt.Stringer.
func (Value[T]) String() string { return Placeholder }

// GoString implements fmt.GoStringer, for %#v.
func (Value[T]) GoString() string { return Placeholder }

// Format implements fmt.Formatter: every verb and flag writes the
// placeholder.
func (Value[T]) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, Placeholder) }

// MarshalJSON implements json.Marshaler.
func (Value[T]) MarshalJSON() ([]byte, error) { return []byte(`"` + Placeholder + `"`), nil }

// MarshalText implements encoding.TextMarshaler.
func (Value[T]) MarshalText() ([]byte, error) { return []byte(Placeholder), nil }

// LogValue implements slog.LogValuer.
func (Value[T]) LogValue() slog.Value { return slog.StringValue(Placeholder) }
