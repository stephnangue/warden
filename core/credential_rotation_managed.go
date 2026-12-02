package core

import (
	"context"
	"errors"
	"slices"

	"github.com/stephnangue/warden/credential"
)

// rotationManagedFields returns the keys a rotation by a driver of sourceType
// rewrites: in a source's config, and in the config of a spec drawing on the
// source. Both are nil for a driver that declares none, and for a type no
// driver serves.
func (c *Core) rotationManagedFields(sourceType string) (source, spec []string) {
	if c.credentialDriverRegistry == nil {
		return nil, nil
	}
	factory, err := c.credentialDriverRegistry.GetFactory(sourceType)
	if err != nil {
		return nil, nil
	}
	managed, ok := factory.(credential.RotationManagedConfig)
	if !ok {
		return nil, nil
	}
	return managed.RotationManagedFields()
}

// specRotationManagedFields returns the keys a rotation rewrites in the config
// of a spec drawing on the source named sourceName: its driver rotates the
// spec's credential. Nil for a source that no longer exists, whose driver
// rotates nothing. Any other failure to read the source is an error: a read
// that left the list out would pass the rotation's values off as the
// operator's.
func (c *Core) specRotationManagedFields(ctx context.Context, sourceName string) ([]string, error) {
	if c.credConfigStore == nil {
		return nil, nil
	}
	source, err := c.credConfigStore.GetSource(ctx, sourceName)
	if errors.Is(err, ErrSourceNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_, spec := c.rotationManagedFields(source.Type)
	return spec, nil
}

// withRotationManaged adds rotation_managed to a read or list entry: those of
// the declared keys config holds a value for, when there are any. A client
// that keeps config declared elsewhere stops comparing them: from the first
// rotation on, their values are the rotation's.
func withRotationManaged(data map[string]any, config credential.Config, declared []string) map[string]any {
	if held := config.Present(declared...); len(held) > 0 {
		data["rotation_managed"] = held
	}
	return data
}

// undeclaredRotationKeys returns, sorted, the keys a rotation set, rewrote or
// removed between before and after that declared doesn't name.
func undeclaredRotationKeys(before credential.Config, after map[string]string, declared []string) []string {
	var out []string
	for k, v := range after {
		if old, ok := before.Lookup(k); (!ok || old != v) && !slices.Contains(declared, k) {
			out = append(out, k)
		}
	}
	for k := range before.All() {
		if _, ok := after[k]; !ok && !slices.Contains(declared, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}
