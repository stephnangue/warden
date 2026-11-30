package core

import (
	"context"
	"fmt"
	"sync"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
	"github.com/stephnangue/warden/core/seal"
	"github.com/stephnangue/warden/logger"
)

type TestSealOpts struct {
	Logger     *logger.GatedLogger
	StoredKeys seal.StoredKeysSupport
	Secret     []byte
	Name       wrapping.WrapperType
}

func NewTestSeal(opts *TestSealOpts) (seal.Access, *ToggleableWrapper) {
	if opts == nil {
		opts = new(TestSealOpts)
	}

	w := &ToggleableWrapper{Wrapper: wrapping.NewTestWrapper(opts.Secret)}
	if opts.Name != "" {
		w.wrapperType = &opts.Name
	}
	return seal.NewAccess(w), w
}

func NewToggleableTestSeal(opts *TestSealOpts) (seal.Access, func(error)) {
	if opts == nil {
		opts = new(TestSealOpts)
	}

	w := &ToggleableWrapper{Wrapper: wrapping.NewTestWrapper(opts.Secret)}
	return seal.NewAccess(w), w.SetError
}

type ToggleableWrapper struct {
	wrapping.Wrapper
	wrapperType *wrapping.WrapperType
	error       error
	l           sync.RWMutex
}

func (t *ToggleableWrapper) Encrypt(ctx context.Context, bytes []byte, opts ...wrapping.Option) (*wrapping.BlobInfo, error) {
	t.l.RLock()
	defer t.l.RUnlock()
	if t.error != nil {
		return nil, t.error
	}
	return t.Wrapper.Encrypt(ctx, bytes, opts...)
}

func (t *ToggleableWrapper) Decrypt(ctx context.Context, info *wrapping.BlobInfo, opts ...wrapping.Option) ([]byte, error) {
	t.l.RLock()
	defer t.l.RUnlock()
	if t.error != nil {
		return nil, t.error
	}
	return t.Wrapper.Decrypt(ctx, info, opts...)
}

func (t *ToggleableWrapper) SetError(err error) {
	t.l.Lock()
	defer t.l.Unlock()
	t.error = err
}

func (t *ToggleableWrapper) Type(ctx context.Context) (wrapping.WrapperType, error) {
	if t.wrapperType != nil {
		return *t.wrapperType, nil
	}
	return t.Wrapper.Type(ctx)
}

var _ wrapping.Wrapper = &ToggleableWrapper{}

// RotatingTestWrapper is a test seal wrapper with one key per key ID, as a KMS
// whose key was rotated: it encrypts under the current ID, decrypts with the
// key a blob names, and fails once that key is dropped. wrapping.TestWrapper
// decrypts with its one secret whatever ID a blob names, so it can't show a
// blob left under a key that is gone.
type RotatingTestWrapper struct {
	l       sync.RWMutex
	current string
	keys    map[string]*wrapping.TestWrapper
}

// NewRotatingTestWrapper returns a wrapper whose current key has the ID id.
func NewRotatingTestWrapper(id string) *RotatingTestWrapper {
	r := &RotatingTestWrapper{keys: make(map[string]*wrapping.TestWrapper)}
	r.Rotate(id)
	return r
}

// Rotate adds a key with the ID id and makes it the current one. The keys
// before it still decrypt until they are dropped.
func (r *RotatingTestWrapper) Rotate(id string) {
	w := wrapping.NewTestWrapper([]byte("rotating-test-seal-" + id))
	w.SetKeyId(id)
	r.l.Lock()
	defer r.l.Unlock()
	r.keys[id] = w
	r.current = id
}

// Drop destroys the key with the ID id: a blob encrypted under it no longer
// decrypts.
func (r *RotatingTestWrapper) Drop(id string) {
	r.l.Lock()
	defer r.l.Unlock()
	delete(r.keys, id)
}

func (r *RotatingTestWrapper) Type(context.Context) (wrapping.WrapperType, error) {
	return wrapping.WrapperTypeTest, nil
}

func (r *RotatingTestWrapper) KeyId(context.Context) (string, error) {
	r.l.RLock()
	defer r.l.RUnlock()
	return r.current, nil
}

func (r *RotatingTestWrapper) SetConfig(context.Context, ...wrapping.Option) (*wrapping.WrapperConfig, error) {
	return &wrapping.WrapperConfig{}, nil
}

func (r *RotatingTestWrapper) Encrypt(ctx context.Context, plaintext []byte, opts ...wrapping.Option) (*wrapping.BlobInfo, error) {
	r.l.RLock()
	w := r.keys[r.current]
	r.l.RUnlock()
	return w.Encrypt(ctx, plaintext, opts...)
}

func (r *RotatingTestWrapper) Decrypt(ctx context.Context, info *wrapping.BlobInfo, opts ...wrapping.Option) ([]byte, error) {
	var id string
	if info != nil && info.KeyInfo != nil {
		id = info.KeyInfo.KeyId
	}
	r.l.RLock()
	w, ok := r.keys[id]
	r.l.RUnlock()
	if !ok {
		return nil, fmt.Errorf("no key with the ID %q: it was dropped", id)
	}
	return w.Decrypt(ctx, info, opts...)
}

var _ wrapping.Wrapper = (*RotatingTestWrapper)(nil)
