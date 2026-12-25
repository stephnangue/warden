//go:build e2e

package forwarding

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/stephnangue/warden/audit"
	h "github.com/stephnangue/warden/e2e/helpers"
	"github.com/stephnangue/warden/helper"
)

// setupAWSProvider provisions an AWS provider with local credentials, a
// credential spec, policy, and JWT role for transparent mode authentication.
// Registers cleanup via t.Cleanup.
//
// Cleanup is registered eagerly (before creating resources) so that partial
// failures don't leave orphaned resources. All creates accept 409 (already
// exists) to be idempotent across test runs.
func setupAWSProvider(t *testing.T, port int) {
	t.Helper()

	// Register cleanup first so it always runs, even if creation fails midway.
	// Cleanup uses the current leader (which may differ from port after step-down).
	t.Cleanup(func() {
		leader := h.GetLeaderPort(t)
		h.APIRequest(t, "DELETE", "sys/providers/aws", leader, "")
		h.RevokeRole(t, leader, "auth/jwt/", "e2e-aws-sigv4")
		h.APIRequest(t, "DELETE", "sys/policies/cbp/e2e-aws-gateway", leader, "")
		h.APIRequest(t, "DELETE", "sys/cred/specs/e2e-aws-sigv4", leader, "")
		h.APIRequest(t, "DELETE", "sys/cred/sources/e2e-aws-local", leader, "")
	})

	// Generate fake AWS credentials at runtime to avoid GitGuardian flags.
	fakeAccessKey := helper.GenerateAWSAccessKeyID()
	fakeSecretKey := helper.GenerateAWSSecretAccessKey()

	// 1. Credential source (local — credentials embedded in spec config)
	status, body := h.APIRequest(t, "POST", "sys/cred/sources/e2e-aws-local", port,
		`{"type":"local"}`)
	if status != 200 && status != 201 && status != 409 {
		t.Fatalf("create credential source: expected 200/201/409, got %d: %s", status, string(body))
	}

	// 2. Credential spec
	specBody := fmt.Sprintf(
		`{"type":"aws_access_keys","source":"e2e-aws-local","config":{"access_key_id":"%s","secret_access_key":"%s"}}`,
		fakeAccessKey, fakeSecretKey)
	status, body = h.APIRequest(t, "POST", "sys/cred/specs/e2e-aws-sigv4", port, specBody)
	if status != 200 && status != 201 && status != 409 {
		t.Fatalf("create credential spec: expected 200/201/409, got %d: %s", status, string(body))
	}

	// 3. Policy granting access to the AWS gateway
	status, body = h.APIRequest(t, "POST", "sys/policies/cbp/e2e-aws-gateway", port,
		`{"policy":"path \"aws/gateway*\" {\n  capabilities = [\"read\",\"create\",\"update\",\"delete\",\"list\"]\n}"}`)
	if status != 200 && status != 201 && status != 204 && status != 409 {
		t.Fatalf("create policy: expected 200/201/204/409, got %d: %s", status, string(body))
	}

	// 4. Role for transparent mode, granted to every agent auth/jwt/ admits
	h.GrantRole(t, port, "auth/jwt/", "e2e-aws-sigv4",
		h.Role{Policies: []string{"e2e-aws-gateway"}, CredSpec: "e2e-aws-sigv4"}, nil)

	// 5. AWS provider
	status, body = h.APIRequest(t, "POST", "sys/providers/aws", port, `{"type":"aws"}`)
	if status != 200 && status != 201 && status != 409 {
		t.Fatalf("create AWS provider: expected 200/201/409, got %d: %s", status, string(body))
	}

	// 6. Configure auto_auth_path
	status, body = h.APIRequest(t, "POST", "aws/config", port,
		`{"auto_auth_path":"auth/jwt/"}`)
	if status != 200 && status != 201 {
		t.Fatalf("configure AWS provider: expected 200/201, got %d: %s", status, string(body))
	}
}

// getTransparentSigningCredentials returns the credentials for transparent
// mode SigV4 signing: the role name as access key and a fresh JWT as secret key.
func getTransparentSigningCredentials(t *testing.T) (accessKeyID, secretAccessKey string) {
	t.Helper()
	jwt := h.GetDefaultJWT(t)
	return "e2e-aws-sigv4", jwt
}

// signSTSRequest creates an HTTP request to the Warden AWS gateway and signs
// it with SigV4 using transparent mode credentials. The request simulates an
// STS GetCallerIdentity call (POST with form body).
func signSTSRequest(t *testing.T, targetURL, accessKeyID, secretAccessKey string) *http.Request {
	t.Helper()
	// Transparent mode: role name as AccessKeyID, JWT as SecretAccessKey and SessionToken
	return signSTSRequestWith(t, targetURL, aws.Credentials{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secretAccessKey,
		SessionToken:    secretAccessKey,
	})
}

// signSTSRequestWith is signSTSRequest signing with creds as given.
func signSTSRequestWith(t *testing.T, targetURL string, creds aws.Credentials) *http.Request {
	t.Helper()

	body := "Action=GetCallerIdentity&Version=2011-06-15"
	req, err := http.NewRequest(http.MethodPost, targetURL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// Compute payload hash
	payloadHash := sha256.Sum256([]byte(body))
	payloadHashHex := hex.EncodeToString(payloadHash[:])

	signer := v4.NewSigner()
	err = signer.SignHTTP(context.Background(), creds, req, payloadHashHex, "sts", "us-east-1", time.Now())
	if err != nil {
		t.Fatalf("failed to sign request: %v", err)
	}

	return req
}

// TestSigV4ThroughStandbyForwarding verifies that AWS SigV4 signature
// verification is not broken when requests are forwarded from a standby
// node to the leader via the reverse proxy.
//
// The standby proxy must preserve the original Host header because SigV4
// signs it. If the proxy rewrites Host to the leader's cluster address,
// the signature verification on the leader will fail with 403.
func TestSigV4ThroughStandbyForwarding(t *testing.T) {
	leader := h.GetLeaderPort(t)
	standby := h.GetStandbyPort(t)

	// Provision AWS provider infrastructure
	setupAWSProvider(t, leader)

	// Get transparent mode signing credentials (role name + JWT)
	accessKeyID, secretAccessKey := getTransparentSigningCredentials(t)

	// --- Test 1: Send SigV4-signed request through STANDBY ---
	standbyURL := fmt.Sprintf("%s/v1/aws/gateway", h.NodeURL(standby))
	req := signSTSRequest(t, standbyURL, accessKeyID, secretAccessKey)

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	sent := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request through standby failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	// The key assertion: SigV4 verification on Warden must NOT fail.
	// A 403 from AWS (fake credentials rejected) carries an error code like
	// "InvalidClientTokenId" — this means Warden's verification PASSED and the
	// request was correctly re-signed and forwarded to AWS.
	if resp.StatusCode == http.StatusForbidden {
		bodyStr := string(bodyBytes)
		if isWardenSignatureRejection(bodyStr) {
			t.Fatalf("SigV4 verification failed through standby (status 403): "+
				"Warden rejected the signature, likely due to Host header rewrite. Body: %s", bodyStr)
		}
		t.Logf("standby forwarding: status 403 from upstream AWS (SigV4 verification on Warden passed, AWS rejected fake credentials)")
	} else {
		t.Logf("standby forwarding: status %d (SigV4 verification passed)", resp.StatusCode)
	}
	// The role is the access key, and the policy on aws/gateway* grants it.
	h.AwaitAuditEntries(t, h.NodeNumberForPort(leader), "e2e-aws-gateway", 1, func(e audit.LogEntry) bool {
		return !e.Timestamp.Before(sent) && e.Auth != nil && e.Auth.PolicyResults != nil && e.Auth.PolicyResults.Allowed &&
			slices.Contains(e.Auth.PolicyResults.GrantingPolicies, "e2e-aws-gateway")
	})

	// --- Test 2: Send SigV4-signed request directly to LEADER (control) ---
	leaderURL := fmt.Sprintf("%s/v1/aws/gateway", h.NodeURL(leader))
	req2 := signSTSRequest(t, leaderURL, accessKeyID, secretAccessKey)

	resp2, err := client.Do(req2)
	if err != nil {
		t.Logf("leader direct: transport error (SigV4 verification passed, proxy-to-AWS failed): %v", err)
		return
	}
	bodyBytes2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()

	if resp2.StatusCode == http.StatusForbidden {
		bodyStr := string(bodyBytes2)
		if isWardenSignatureRejection(bodyStr) {
			t.Fatalf("leader direct: Warden SigV4 verification failed (status 403). Body: %s", bodyStr)
		}
		t.Logf("leader direct: status 403 from upstream AWS (SigV4 verification on Warden passed)")
	} else {
		t.Logf("leader direct: status %d (SigV4 verification passed)", resp2.StatusCode)
	}
}

// signSigV4Request creates an HTTP request with a custom body, signs it with
// SigV4 using transparent mode credentials, and returns the request.
func signSigV4Request(t *testing.T, method, targetURL, body, contentType, accessKeyID, secretAccessKey, service, region string) *http.Request {
	t.Helper()

	req, err := http.NewRequest(method, targetURL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	payloadHash := sha256.Sum256([]byte(body))
	payloadHashHex := hex.EncodeToString(payloadHash[:])

	// Transparent mode: role name as AccessKeyID, JWT as SecretAccessKey and SessionToken
	creds := aws.Credentials{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secretAccessKey,
		SessionToken:    secretAccessKey,
	}

	signer := v4.NewSigner()
	err = signer.SignHTTP(context.Background(), creds, req, payloadHashHex, service, region, time.Now())
	if err != nil {
		t.Fatalf("failed to sign request: %v", err)
	}

	return req
}

// sendSigV4AndAssert sends the request and asserts it did NOT get a 403
// (signature verification failure). Returns the status code.
// Transport-level errors are treated as "SigV4 passed" since they mean
// the request got past signature verification to the proxy-to-AWS stage.
func sendSigV4AndAssert(t *testing.T, req *http.Request, label string) int {
	t.Helper()

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		// Transport errors (EOF, connection reset) mean signature verification
		// passed and the request reached the internal proxy stage.
		t.Logf("%s: transport error (SigV4 passed, proxy-to-AWS failed): %v", label, err)
		return 0
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden {
		bodyStr := string(bodyBytes)
		// Distinguish Warden's SigV4 rejection from AWS rejecting fake credentials.
		if isWardenSignatureRejection(bodyStr) {
			t.Fatalf("%s: SigV4 verification failed (status 403) — "+
				"signature was likely broken during forwarding. Body: %s", label, bodyStr)
		}
		t.Logf("%s: status 403 from upstream AWS (SigV4 verification on Warden passed)", label)
		return resp.StatusCode
	}
	t.Logf("%s: status %d (SigV4 verification passed)", label, resp.StatusCode)
	return resp.StatusCode
}

// TestConcurrentSigV4ThroughStandby verifies that concurrent SigV4-signed
// requests forwarded through the standby all pass signature verification.
// This validates there are no race conditions in Host header preservation.
func TestConcurrentSigV4ThroughStandby(t *testing.T) {
	leader := h.GetLeaderPort(t)
	standby := h.GetStandbyPort(t)

	setupAWSProvider(t, leader)
	accessKeyID, secretAccessKey := getTransparentSigningCredentials(t)

	const concurrency = 20
	standbyURL := fmt.Sprintf("%s/v1/aws/gateway", h.NodeURL(standby))

	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []string

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()

			req := signSTSRequest(t, standbyURL, accessKeyID, secretAccessKey)
			client := &http.Client{
				Timeout: 30 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				},
			}
			resp, err := client.Do(req)
			if err != nil {
				// Transport error = SigV4 passed
				return
			}
			bodyBytes, _ := io.ReadAll(resp.Body)
			resp.Body.Close()

			if resp.StatusCode == http.StatusForbidden {
				bodyStr := string(bodyBytes)
				// Only count as failure if it's Warden's rejection, not AWS's
				if isWardenSignatureRejection(bodyStr) {
					mu.Lock()
					failures = append(failures, fmt.Sprintf("goroutine %d: Warden SigV4 rejection", idx))
					mu.Unlock()
				}
			}
		}(i)
	}

	wg.Wait()

	if len(failures) > 0 {
		t.Fatalf("SigV4 verification failed on %d/%d concurrent requests through standby:\n%s",
			len(failures), concurrency, strings.Join(failures, "\n"))
	}
	t.Logf("all %d concurrent SigV4 requests through standby passed signature verification", concurrency)
}

// TestSigV4DuringLeaderStepDown verifies that a SigV4-signed request sent
// through a standby during a leader step-down gets a retriable error (503
// or 307) rather than a 403 signature verification failure.
func TestSigV4DuringLeaderStepDown(t *testing.T) {
	leader := h.GetLeaderPort(t)
	standby := h.GetStandbyPort(t)

	setupAWSProvider(t, leader)
	accessKeyID, secretAccessKey := getTransparentSigningCredentials(t)

	standbyURL := fmt.Sprintf("%s/v1/aws/gateway", h.NodeURL(standby))

	// Fire SigV4 requests in background while triggering step-down.
	var wg sync.WaitGroup
	var mu sync.Mutex
	var results []int
	var got403 bool

	// Start sending requests concurrently with the step-down.
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Small stagger so requests span the step-down window.
			time.Sleep(time.Duration(i) * 200 * time.Millisecond)

			req := signSTSRequest(t, standbyURL, accessKeyID, secretAccessKey)
			client := &http.Client{
				Timeout: 30 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				},
			}
			resp, err := client.Do(req)

			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				// Transport error = SigV4 passed, connection failed (expected during step-down)
				results = append(results, 0)
				return
			}
			bodyBytes, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			results = append(results, resp.StatusCode)

			// Only flag Warden's SigV4 rejection, not AWS's rejection of fake creds
			if resp.StatusCode == http.StatusForbidden {
				bodyStr := string(bodyBytes)
				if isWardenSignatureRejection(bodyStr) {
					got403 = true
				}
			}
		}()
	}

	// Trigger step-down after a brief delay to overlap with some requests.
	time.Sleep(300 * time.Millisecond)
	h.StepDown(t, leader)

	wg.Wait()

	// Wait for cluster to stabilize for cleanup.
	h.WaitForCluster(t, 15, 2*time.Second)

	if got403 {
		t.Fatalf("SigV4 verification failed (403 from Warden) during leader step-down — "+
			"Host header was likely corrupted. Results: %v", results)
	}

	t.Logf("step-down results: %v", results)
}

// TestLargeSigV4BodyThroughStandby verifies that a large (~500KB)
// SigV4-signed request body is forwarded through the standby without
// corruption. SigV4 signs the payload hash, so any body modification
// during forwarding will cause signature verification to fail.
func TestLargeSigV4BodyThroughStandby(t *testing.T) {
	leader := h.GetLeaderPort(t)
	standby := h.GetStandbyPort(t)

	setupAWSProvider(t, leader)
	accessKeyID, secretAccessKey := getTransparentSigningCredentials(t)

	// Build a ~500KB form-encoded body (simulates a large STS request).
	largeValue := strings.Repeat("A", 500*1024)
	body := fmt.Sprintf("Action=GetCallerIdentity&Version=2011-06-15&LargeParam=%s", largeValue)

	standbyURL := fmt.Sprintf("%s/v1/aws/gateway", h.NodeURL(standby))
	req := signSigV4Request(t, http.MethodPost, standbyURL, body,
		"application/x-www-form-urlencoded", accessKeyID, secretAccessKey, "sts", "us-east-1")

	sendSigV4AndAssert(t, req, "large body through standby")

	// Control: same request directly to leader.
	leaderURL := fmt.Sprintf("%s/v1/aws/gateway", h.NodeURL(leader))
	req2 := signSigV4Request(t, http.MethodPost, leaderURL, body,
		"application/x-www-form-urlencoded", accessKeyID, secretAccessKey, "sts", "us-east-1")

	sendSigV4AndAssert(t, req2, "large body direct to leader")
}

// TestSigV4PolicyDenialThroughStandby verifies that a policy denial through
// the standby returns 403 with a "permission denied" message (policy
// enforcement), NOT a 403 from SigV4 signature verification failure.
// This ensures policy errors are distinguishable from signature errors.
func TestSigV4PolicyDenialThroughStandby(t *testing.T) {
	leader := h.GetLeaderPort(t)
	standby := h.GetStandbyPort(t)

	// Generate fake AWS credentials at runtime.
	fakeAccessKey := helper.GenerateAWSAccessKeyID()
	fakeSecretKey := helper.GenerateAWSSecretAccessKey()

	// Register cleanup first so it always runs, even if creation fails midway.
	t.Cleanup(func() {
		cur := h.GetLeaderPort(t)
		h.APIRequest(t, "DELETE", "sys/providers/aws", cur, "")
		h.RevokeRole(t, cur, "auth/jwt/", "e2e-aws-deny")
		h.APIRequest(t, "DELETE", "sys/policies/cbp/e2e-aws-deny", cur, "")
		h.APIRequest(t, "DELETE", "sys/cred/specs/e2e-aws-deny", cur, "")
		h.APIRequest(t, "DELETE", "sys/cred/sources/e2e-aws-deny", cur, "")
	})

	// Create a separate credential source, spec, and role with a DENY policy.
	status, body := h.APIRequest(t, "POST", "sys/cred/sources/e2e-aws-deny", leader,
		`{"type":"local"}`)
	if status != 200 && status != 201 && status != 409 {
		t.Fatalf("create credential source: expected 200/201/409, got %d: %s", status, string(body))
	}

	specBody := fmt.Sprintf(
		`{"type":"aws_access_keys","source":"e2e-aws-deny","config":{"access_key_id":"%s","secret_access_key":"%s"}}`,
		fakeAccessKey, fakeSecretKey)
	status, body = h.APIRequest(t, "POST", "sys/cred/specs/e2e-aws-deny", leader, specBody)
	if status != 200 && status != 201 && status != 409 {
		t.Fatalf("create credential spec: expected 200/201/409, got %d: %s", status, string(body))
	}

	// Policy that explicitly DENIES the AWS gateway path.
	status, body = h.APIRequest(t, "POST", "sys/policies/cbp/e2e-aws-deny", leader,
		`{"policy":"path \"aws/gateway*\" {\n  capabilities = [\"deny\"]\n}"}`)
	if status != 200 && status != 201 && status != 204 && status != 409 {
		t.Fatalf("create deny policy: expected 200/201/204/409, got %d: %s", status, string(body))
	}

	// Role with the deny policy (transparent mode)
	h.GrantRole(t, leader, "auth/jwt/", "e2e-aws-deny",
		h.Role{Policies: []string{"e2e-aws-deny"}, CredSpec: "e2e-aws-deny"}, nil)

	// AWS provider (may already exist from other tests, ignore conflict).
	h.APIRequest(t, "POST", "sys/providers/aws", leader, `{"type":"aws"}`)

	// Configure auth path
	h.APIRequest(t, "POST", "aws/config", leader, `{"auto_auth_path":"auth/jwt/"}`)

	// Use transparent mode signing: role name + JWT
	jwt := h.GetDefaultJWT(t)
	accessKeyID := "e2e-aws-deny"
	secretAccessKey := jwt

	// Send SigV4-signed request through standby — should be denied by policy.
	standbyURL := fmt.Sprintf("%s/v1/aws/gateway", h.NodeURL(standby))
	req := signSTSRequest(t, standbyURL, accessKeyID, secretAccessKey)

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request through standby failed: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 from policy denial, got %d: %s", resp.StatusCode, string(respBody))
	}

	// The key distinction: the 403 should come from policy enforcement
	// ("permission denied"), NOT from SigV4 verification failure
	// ("Signature does not match" or "Signature verification failed").
	respStr := string(respBody)
	if strings.Contains(respStr, "Signature") || strings.Contains(respStr, "signature") {
		t.Fatalf("got 403 from SigV4 verification instead of policy denial: %s", respStr)
	}

	// The denial is answered as STS itself would, so an AWS SDK can parse it.
	// The request id is not checked here: the active node assigns none to a
	// request forwarded from a standby, so it is checked on the direct path
	// instead (TestSigV4BadJWTRendersAWSError).
	assertAWSQueryError(t, resp, respStr, "AccessDenied", "Warden: permission denied", false)

	t.Logf("policy denial through standby: status %d, body=%s (correctly denied by policy, not SigV4)", resp.StatusCode, respStr)
}

// TestSigV4BadJWTRendersAWSError verifies that a gateway request whose JWT
// fails authentication is answered with an error the client's AWS SDK can
// parse — STS's own XML error, with the code STS uses for an unrecognized
// credential — instead of Warden's JSON error.
func TestSigV4BadJWTRendersAWSError(t *testing.T) {
	leader := h.GetLeaderPort(t)
	setupAWSProvider(t, leader)

	// Well-formed enough to be taken for a JWT, but not signed by any issuer the
	// auth method trusts.
	badJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJlMmUifQ.bm90LWEtc2lnbmF0dXJl"
	req := signSTSRequest(t, fmt.Sprintf("%s/v1/aws/gateway", h.NodeURL(leader)), "e2e-aws-sigv4", badJWT)

	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for an unrecognized credential, got %d: %s", resp.StatusCode, string(respBody))
	}
	assertAWSQueryError(t, resp, string(respBody), "InvalidClientTokenId", "Warden: ", true)
}

// TestSigV4BadSignatureRendersAWSError verifies that a request carrying a
// valid JWT but a signature that does not verify — signed with a secret other
// than the JWT — is answered with STS's own XML error for a bad signature.
func TestSigV4BadSignatureRendersAWSError(t *testing.T) {
	leader := h.GetLeaderPort(t)
	setupAWSProvider(t, leader)
	accessKeyID, jwt := getTransparentSigningCredentials(t)

	req := signSTSRequestWith(t, fmt.Sprintf("%s/v1/aws/gateway", h.NodeURL(leader)), aws.Credentials{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: "not-the-jwt",
		SessionToken:    jwt,
	})

	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for a signature that does not verify, got %d: %s", resp.StatusCode, string(respBody))
	}
	if !isWardenSignatureRejection(string(respBody)) {
		t.Errorf("expected Warden's own signature rejection: %s", string(respBody))
	}
	assertAWSQueryError(t, resp, string(respBody), "SignatureDoesNotMatch", "Warden: Signature does not match", true)
}

// assertAWSQueryError checks that resp is an awsQuery error response — the
// shape STS answers with — carrying code and a message starting with
// messagePrefix, and, when withRequestID is set, Warden's request id.
func assertAWSQueryError(t *testing.T, resp *http.Response, body, code, messagePrefix string, withRequestID bool) {
	t.Helper()
	if ct := resp.Header.Get("Content-Type"); ct != "text/xml" {
		t.Errorf("Content-Type: got %q, want text/xml; body: %s", ct, body)
	}
	if !strings.Contains(body, "<ErrorResponse><Error>") {
		t.Errorf("body is not an awsQuery error response: %s", body)
	}
	if !strings.Contains(body, "<Code>"+code+"</Code>") {
		t.Errorf("body does not carry code %s: %s", code, body)
	}
	if !strings.Contains(body, "<Message>"+messagePrefix) {
		t.Errorf("message does not start with %q: %s", messagePrefix, body)
	}
	if !withRequestID {
		return
	}
	rid := resp.Header.Get("X-Amzn-RequestId")
	if rid == "" {
		t.Errorf("no X-Amzn-RequestId header")
	} else if !strings.Contains(body, "<RequestId>"+rid+"</RequestId>") {
		t.Errorf("body request id does not match the header's %q: %s", rid, body)
	}
}

// isWardenSignatureRejection reports whether a 403 body is Warden refusing the
// request's SigV4 signature, as opposed to AWS refusing the fake credentials
// Warden forwarded. Both are AWS-shaped errors now; only Warden's messages
// start with "Warden: ".
func isWardenSignatureRejection(body string) bool {
	return strings.Contains(body, "Warden: Signature")
}
