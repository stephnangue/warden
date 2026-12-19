package login

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// getAsync requests url as a browser would, and delivers the page it is
// answered with: a redirect carrying a code is answered once the login ends.
func getAsync(t *testing.T, url string) <-chan string {
	t.Helper()
	page := make(chan string, 1)
	go func() {
		resp, err := http.Get(url)
		if err != nil {
			page <- "error: " + err.Error()
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		page <- string(body)
	}()
	return page
}

// within returns the page delivered on page, failing after a few seconds.
func within(t *testing.T, page <-chan string) string {
	t.Helper()
	select {
	case p := <-page:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("the browser was not answered")
		return ""
	}
}

// Only the redirect carrying the login's state completes it; anything else is
// a 404 and the listener keeps waiting.
func TestCallbackListener(t *testing.T) {
	l, err := newCallbackListener(0)
	require.NoError(t, err)
	defer l.Close()
	assert.Regexp(t, `^http://localhost:\d+/oidc/callback$`, l.RedirectURI())
	l.Serve("st-1")

	for _, q := range []string{"", "?state=wrong&code=evil", "?code=evil"} {
		status, _ := get(t, l.RedirectURI()+q)
		assert.Equal(t, http.StatusNotFound, status, q)
	}
	status, _ := get(t, l.RedirectURI()[:len(l.RedirectURI())-len(callbackPath)]+"/other?state=st-1&code=c")
	assert.Equal(t, http.StatusNotFound, status, "another path")

	page := getAsync(t, l.RedirectURI()+"?state=st-1&code=code-1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r, err := l.Wait(ctx)
	require.NoError(t, err)
	assert.Equal(t, "code-1", r.Code)
	l.Finish(nil)
	assert.Contains(t, within(t, page), "Signed in")

	// A second matching redirect is answered but changes nothing.
	status, body := get(t, l.RedirectURI()+"?state=st-1&code=code-2")
	assert.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, "Signed in")
	short, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	_, err = l.Wait(short)
	assert.Error(t, err, "the first code stands; nothing more is delivered")
}

func TestCallbackListener_ErrorAndTimeout(t *testing.T) {
	l, err := newCallbackListener(0)
	require.NoError(t, err)
	defer l.Close()
	l.Serve("st-1")
	_, body := get(t, l.RedirectURI()+"?state=st-1&error=access_denied&error_description=no")
	assert.Contains(t, body, "Sign-in failed")
	r, err := l.Wait(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "access_denied", r.Error)
	assert.Equal(t, "no", r.ErrorDescription)

	l2, err := newCallbackListener(0)
	require.NoError(t, err)
	defer l2.Close()
	l2.Serve("st-2")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = l2.Wait(ctx)
	assert.ErrorContains(t, err, "timed out")
}

// The page a code is answered with waits for the login to end: the identity
// provider signing the person in does not mean Warden admits them.
func TestCallbackListener_PageWaitsForTheLogin(t *testing.T) {
	for name, end := range map[string]struct {
		finish func(*callbackListener)
		want   string
	}{
		"issued":  {func(l *callbackListener) { l.Finish(nil) }, "Signed in"},
		"refused": {func(l *callbackListener) { l.Finish(errors.New("refused")) }, "Sign-in failed"},
		"closed":  {func(l *callbackListener) { l.Close() }, "Sign-in failed"},
	} {
		t.Run(name, func(t *testing.T) {
			l, err := newCallbackListener(0)
			require.NoError(t, err)
			defer l.Close()
			l.Serve("st-1")
			page := getAsync(t, l.RedirectURI()+"?state=st-1&code=code-1")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err = l.Wait(ctx)
			require.NoError(t, err)
			select {
			case p := <-page:
				t.Fatalf("the browser was answered before the login ended: %s", p)
			case <-time.After(100 * time.Millisecond):
			}
			end.finish(l)
			assert.Contains(t, within(t, page), end.want)
		})
	}
}

// freePort returns a port nothing listens on, on 127.0.0.1 and, where the
// host has it, ::1.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := newCallbackListener(0)
	require.NoError(t, err)
	l.Close()
	return l.port
}

func hasIPv6Loopback() bool {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

func TestCallbackListener_DefaultPort(t *testing.T) {
	assert.Equal(t, "8251", LoginCmd.Flags().Lookup("callback-port").DefValue)
}

// A fixed port gives a redirect URI an identity provider can match exactly.
func TestCallbackListener_FixedPort(t *testing.T) {
	port := freePort(t)
	l, err := newCallbackListener(port)
	require.NoError(t, err)
	defer l.Close()
	assert.Equal(t, fmt.Sprintf("http://localhost:%d/oidc/callback", port), l.RedirectURI())
}

// The redirect is answered on every address localhost may resolve to.
func TestCallbackListener_BothLoopbacks(t *testing.T) {
	l, err := newCallbackListener(0)
	require.NoError(t, err)
	defer l.Close()
	l.Serve("st-1")
	status, _ := get(t, fmt.Sprintf("http://127.0.0.1:%d/oidc/callback?state=other", l.port))
	assert.Equal(t, http.StatusNotFound, status)
	if !hasIPv6Loopback() {
		t.Skip("no IPv6 loopback on this host")
	}
	require.Len(t, l.lns, 2)
	status, _ = get(t, fmt.Sprintf("http://[::1]:%d/oidc/callback?state=other", l.port))
	assert.Equal(t, http.StatusNotFound, status, "::1 is served too")
}

// A port in use on either loopback is refused with a hint: whoever holds ::1
// would otherwise receive a browser's redirect.
func TestCallbackListener_PortInUse(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer held.Close()
	_, err = newCallbackListener(held.Addr().(*net.TCPAddr).Port)
	assert.ErrorContains(t, err, "-callback-port")
	assert.ErrorContains(t, err, "is in use")

	if !hasIPv6Loopback() {
		t.Skip("no IPv6 loopback on this host")
	}
	held6, err := net.Listen("tcp", "[::1]:0")
	require.NoError(t, err)
	defer held6.Close()
	port := held6.Addr().(*net.TCPAddr).Port
	_, err = newCallbackListener(port)
	assert.ErrorContains(t, err, "is in use", "::1 taken refuses the port")
	free, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err, "and 127.0.0.1 was released again")
	free.Close()
}
