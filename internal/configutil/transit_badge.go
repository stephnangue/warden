package configutil

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync/atomic"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
	"github.com/openbao/go-kms-wrapping/wrappers/transit/v2"
	"github.com/openbao/openbao/api/v2"

	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/internal/badge"
)

// badgeTransit is the transit seal when it signs in with a badge. The library's
// own wrapper can't: it keeps one token, and its client takes its address, its
// namespace and its TLS settings from environment variables too, so a variable
// could send the badge's token elsewhere. What the two seal is the same, so a
// badge is added to a seal, or taken away, with nothing to seal again.
type badgeTransit struct {
	client      *api.Client
	mountPath   string
	keyName     string
	keyIDPrefix string
	keyID       atomic.Pointer[string]
}

var (
	_ wrapping.Wrapper       = (*badgeTransit)(nil)
	_ wrapping.InitFinalizer = (*badgeTransit)(nil)
)

// newBadgeTransit builds the seal kms declares, which calls its KMS through
// session. It seals one value at once, to learn the key's version and to prove
// that the badge, the mount and the key work together.
func newBadgeTransit(ctx context.Context, kms *config.KMS, session badge.TokenSession) (*badgeTransit, error) {
	if kms.MountPath == "" {
		return nil, errors.New("mount_path is required")
	}
	if kms.KeyName == "" {
		return nil, errors.New("key_name is required")
	}
	transport, err := session.Transport()
	if err != nil {
		return nil, err
	}
	// Not the default one, which reads the environment. Its own timeout and
	// retries are the library's wrapper's too.
	conf := api.NewConfig()
	conf.Address = session.Address()
	conf.HttpClient = &http.Client{Transport: transport}
	client, err := api.NewClient(conf)
	if err != nil {
		return nil, err
	}
	if ns := session.Namespace(); ns != "" {
		client.SetNamespace(ns)
	}
	w := &badgeTransit{client: client, mountPath: kms.MountPath, keyName: kms.KeyName, keyIDPrefix: kms.KeyIDPrefix}
	if _, err := w.Encrypt(ctx, []byte("a")); err != nil {
		return nil, err
	}
	return w, nil
}

// info describes the seal, for the banner.
func (w *badgeTransit) info() map[string]string {
	info := map[string]string{
		"Transit Address":    w.client.Address(),
		"Transit Mount Path": w.mountPath,
		"Transit Key Name":   w.keyName,
	}
	if ns := w.client.Namespace(); ns != "" {
		info["Transit Namespace"] = ns
	}
	return info
}

// Type implements wrapping.Wrapper.
func (w *badgeTransit) Type(context.Context) (wrapping.WrapperType, error) { return transit.Type, nil }

// KeyId implements wrapping.Wrapper: the last version of the key that sealed.
func (w *badgeTransit) KeyId(context.Context) (string, error) {
	if id := w.keyID.Load(); id != nil {
		return *id, nil
	}
	return "", nil
}

// SetConfig implements wrapping.Wrapper. The seal is configured as it is built.
func (w *badgeTransit) SetConfig(context.Context, ...wrapping.Option) (*wrapping.WrapperConfig, error) {
	return nil, errors.New("a transit seal with a badge is configured once")
}

// Init implements wrapping.InitFinalizer.
func (w *badgeTransit) Init(context.Context, ...wrapping.Option) error { return nil }

// Finalize implements wrapping.InitFinalizer. The badge is its owner's to
// forget.
func (w *badgeTransit) Finalize(context.Context, ...wrapping.Option) error { return nil }

// Encrypt implements wrapping.Wrapper.
func (w *badgeTransit) Encrypt(ctx context.Context, plaintext []byte, _ ...wrapping.Option) (*wrapping.BlobInfo, error) {
	ciphertext, err := w.call(ctx, "encrypt", "plaintext", base64.StdEncoding.EncodeToString(plaintext), "ciphertext")
	if err != nil {
		return nil, err
	}
	// A prefix, the version of the key that sealed ("v3") and what it sealed.
	parts := strings.Split(ciphertext, ":")
	if len(parts) != 3 {
		return nil, errors.New("transit encrypt: the answer holds no ciphertext as transit writes it")
	}
	keyID := w.keyIDPrefix + parts[1]
	if last := w.keyID.Load(); last == nil || *last != keyID {
		w.keyID.Store(&keyID)
	}
	return &wrapping.BlobInfo{Ciphertext: []byte(ciphertext), KeyInfo: &wrapping.KeyInfo{KeyId: keyID}}, nil
}

// Decrypt implements wrapping.Wrapper.
func (w *badgeTransit) Decrypt(ctx context.Context, in *wrapping.BlobInfo, _ ...wrapping.Option) ([]byte, error) {
	plaintext, err := w.call(ctx, "decrypt", "ciphertext", string(in.Ciphertext), "plaintext")
	if err != nil {
		return nil, err
	}
	decoded, err := base64.StdEncoding.DecodeString(plaintext)
	if err != nil {
		// Not the decoder's own error, which may quote the plaintext.
		return nil, errors.New("transit decrypt: the plaintext is not base64")
	}
	return decoded, nil
}

// call has the key do op on value, sent as the field in, and returns the
// answer's field out.
func (w *badgeTransit) call(ctx context.Context, op, in, value, out string) (string, error) {
	secret, err := w.client.Logical().WriteWithContext(ctx, path.Join(w.mountPath, op, w.keyName), map[string]any{in: value})
	if err != nil {
		return "", err
	}
	if secret != nil {
		// Empty is an answer: that of an empty plaintext.
		if s, ok := secret.Data[out].(string); ok {
			return s, nil
		}
	}
	return "", fmt.Errorf("transit %s: the answer holds no %s", op, out)
}
