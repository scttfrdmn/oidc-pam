package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scttfrdmn/oidc-pam/pkg/auth"
)

// createTestBroker creates a minimal broker for testing
func createTestBroker(t *testing.T) *auth.Broker {
	// Return nil for simple tests since the IPC server should handle nil broker gracefully
	return nil
}

// authResponse asserts that a handleRequest result is an authentication-shaped
// response and returns it. handleRequest returns `any` because the admin request
// types answer with their own shapes (see internal/adminapi).
func authResponse(t *testing.T, v any) *Response {
	t.Helper()
	response, ok := v.(*Response)
	if !ok {
		t.Fatalf("expected *Response, got %T", v)
	}
	return response
}

// There is deliberately no skipIfNotRootOnLinux helper any more. It skipped every
// test that spoke to the socket unless the suite ran as root on Linux, which no run
// of this project's CI has ever done, so the trust boundary's own tests were absent
// rather than passing. startSocketTestServer replaces the peer-credential lookup
// instead, so they run (#189).

func TestNewServer(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)

	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}
	if server == nil {
		t.Fatal("Expected non-nil server")
	}
}

func TestServerLifecycle(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Test start
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errChan := make(chan error, 1)
	go func() {
		errChan <- server.Start(ctx)
	}()

	// Give server time to start
	time.Sleep(100 * time.Millisecond)

	// Test that socket exists
	if _, err := os.Stat(socketPath); os.IsNotExist(err) {
		t.Error("Expected socket file to exist after start")
	}

	// Test stop
	if err := server.Stop(); err != nil {
		t.Errorf("Expected no error on stop: %v", err)
	}

	// Wait for server to finish
	select {
	case err := <-errChan:
		if err != nil && err != context.Canceled {
			t.Errorf("Server returned unexpected error: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("Server did not stop within timeout")
	}
}

// A peer that writes something other than a request does not take the server down.
//
// Non-JSON is the case that reaches the new malformed-request accounting first, since
// it fails at the decode rather than in the validator.
func TestServerConnection(t *testing.T) {
	_, socketPath := startSocketTestServer(t, createTestBroker(t), 0, 0)

	// Test connection
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("Failed to connect to server: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte("test message")); err != nil {
		t.Fatalf("Failed to write data: %v", err)
	}

	// The peer gets an answer, rather than the connection being dropped or the
	// server going down. This used to sleep and assert nothing at all, which is
	// what let it keep its root-on-Linux skip unnoticed.
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("no response to a non-JSON request: %v", err)
	}
	if resp.ErrorCode != "INVALID_REQUEST" {
		t.Errorf("got error_code=%q, want INVALID_REQUEST", resp.ErrorCode)
	}
	if resp.Success {
		t.Error("a request that did not decode was answered with success")
	}
}

func TestServerMultipleConnections(t *testing.T) {
	_, socketPath := startSocketTestServer(t, createTestBroker(t), 0, 0)

	// Test multiple simultaneous connections
	var conns []net.Conn
	for i := 0; i < 3; i++ {
		conn, err := net.Dial("unix", socketPath)
		if err != nil {
			t.Fatalf("Failed to connect (connection %d): %v", i, err)
		}
		conns = append(conns, conn)
	}

	// Clean up connections
	for _, conn := range conns {
		_ = conn.Close()
	}

	// Server should still be running
	time.Sleep(100 * time.Millisecond)
}

func TestServerInvalidSocketPath(t *testing.T) {
	// Use a path whose parent is a regular file: MkdirAll then fails with
	// ENOTDIR for any uid. A merely non-existent directory is not enough —
	// running as root (as the container-based `make verify-linux` does) it
	// would simply be created.
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatalf("Failed to create blocking file: %v", err)
	}
	invalidPath := filepath.Join(blocker, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(invalidPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	err = server.Start(ctx)
	if err == nil {
		t.Error("Expected error with invalid socket path")
		_ = server.Stop()
	}
}

func TestServerStopBeforeStart(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Test stop before start (should not panic)
	err = server.Stop()
	if err != nil {
		t.Errorf("Stop before start returned error: %v", err)
	}
}

func TestServerDoubleStop(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Start and stop server
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	go func() {
		_ = server.Start(ctx)
	}()

	time.Sleep(100 * time.Millisecond)

	// First stop
	if err := server.Stop(); err != nil {
		t.Errorf("First stop returned error: %v", err)
	}

	// Second stop (should not panic or error)
	if err := server.Stop(); err != nil {
		t.Errorf("Second stop returned error: %v", err)
	}
}

func TestServerConnectionHandling(t *testing.T) {
	_, socketPath := startSocketTestServer(t, createTestBroker(t), 0, 0)

	// Connect and verify connection is handled
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("Failed to connect: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Server should handle the connection without crashing
	time.Sleep(100 * time.Millisecond)

	// Verify server is still running by attempting another connection
	conn2, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Error("Server should still be running and accepting connections")
	} else {
		_ = conn2.Close()
	}
}

func TestServerHandleRequest(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Test invalid request type
	invalidRequest := &Request{
		Type:   "invalid_type",
		UserID: "test-user",
	}

	response := authResponse(t, server.handleRequest(invalidRequest))
	if response.Success {
		t.Error("Expected failure for invalid request type")
	}
	if response.ErrorCode != "INVALID_REQUEST_TYPE" {
		t.Errorf("Expected error code INVALID_REQUEST_TYPE, got %s", response.ErrorCode)
	}
}

func TestServerHandleRequestUnknownTypeDoesNotEcho(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Test that unknown request type is not echoed back in the response
	request := &Request{
		Type:   "secret_internal_type",
		UserID: "test-user",
	}

	response := authResponse(t, server.handleRequest(request))
	if response.Success {
		t.Error("Expected failure for unknown request type")
	}
	if response.ErrorCode != "INVALID_REQUEST_TYPE" {
		t.Errorf("Expected error code INVALID_REQUEST_TYPE, got %s", response.ErrorCode)
	}
	if strings.Contains(response.ErrorMessage, "secret_internal_type") {
		t.Errorf("Response should not echo back the unknown request type, got: %s", response.ErrorMessage)
	}
	if response.ErrorMessage != "Invalid request type" {
		t.Errorf("Expected generic error message 'Invalid request type', got: %s", response.ErrorMessage)
	}
}

func TestServerHandleAuthenticate(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Test authentication request (will fail due to nil broker, but tests the method)
	authRequest := &Request{
		Type:       "authenticate",
		UserID:     "test-user",
		SourceIP:   "192.168.1.100",
		UserAgent:  "test-agent",
		TargetHost: "test-host",
		LoginType:  "ssh",
		DeviceID:   "test-device",
		SessionID:  "test-session",
	}

	// This should panic with nil broker, which is expected behavior
	// We'll test this with proper error handling
	defer func() {
		if r := recover(); r == nil {
			t.Error("Expected panic with nil broker")
		}
	}()

	_ = server.handleAuthenticate(authRequest)
}

func TestServerHandleCheckSession(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Test session check request
	sessionRequest := &Request{
		Type:      "check_session",
		SessionID: "test-session",
	}

	// This should panic with nil broker, which is expected behavior
	defer func() {
		if r := recover(); r == nil {
			t.Error("Expected panic with nil broker")
		}
	}()

	_ = server.handleCheckSession(sessionRequest)
}

func TestServerHandleRefreshSession(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Test session refresh request
	refreshRequest := &Request{
		Type:      "refresh_session",
		SessionID: "test-session",
	}

	// This should panic with nil broker, which is expected behavior
	defer func() {
		if r := recover(); r == nil {
			t.Error("Expected panic with nil broker")
		}
	}()

	_ = server.handleRefreshSession(refreshRequest)
}

func TestServerHandleRevokeSession(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Test session revocation request
	revokeRequest := &Request{
		Type:      "revoke_session",
		SessionID: "test-session",
	}

	// This should panic with nil broker, which is expected behavior
	defer func() {
		if r := recover(); r == nil {
			t.Error("Expected panic with nil broker")
		}
	}()

	_ = server.handleRevokeSession(revokeRequest)
}

// A user_id that is a path rather than a username is refused, with a message that
// does not repeat the validator's reasoning back to the client.
//
// This carried the same root-on-Linux skip as the rate-limit test and so had never
// run either; it exercises exactly the rejection path this change moved a limiter
// into, so it runs unprivileged now (#189).
func TestServerRejectsPathTraversal(t *testing.T) {
	_, socketPath := startSocketTestServer(t, createTestBroker(t), 0, 0)

	// Connect and send a request with path traversal in UserID
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("Failed to connect to server: %v", err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Send a path traversal authenticate request
	reqJSON := `{"type":"authenticate","user_id":"../../root"}` + "\n"
	if _, err := conn.Write([]byte(reqJSON)); err != nil {
		t.Fatalf("Failed to write request: %v", err)
	}

	// Read response
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Failed to read response: %v", err)
	}

	response := string(buf[:n])
	if !strings.Contains(response, "INVALID_REQUEST") {
		t.Errorf("Expected INVALID_REQUEST error code in response, got: %s", response)
	}
	// Verify generic message is returned, not internal validation details
	if !strings.Contains(response, "Invalid request") {
		t.Errorf("Expected generic 'Invalid request' message, got: %s", response)
	}
	if strings.Contains(response, "invalid characters") {
		t.Errorf("Response should not contain internal validation details, got: %s", response)
	}
	if strings.Contains(response, "../../root") {
		t.Errorf("Response should not echo back the malicious input, got: %s", response)
	}
}

func TestServerFormatInstructions(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")
	broker := createTestBroker(t)
	server, err := NewServer(socketPath, broker, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	deviceURL := "https://example.com/device"
	deviceCode := "ABC123"
	// Test console instructions
	consoleInstructions := server.formatInstructions("console", deviceURL, deviceCode)
	if consoleInstructions == "" {
		t.Error("Expected non-empty console instructions")
	}

	// Test GUI instructions
	guiInstructions := server.formatInstructions("gui", deviceURL, deviceCode)
	if guiInstructions == "" {
		t.Error("Expected non-empty GUI instructions")
	}

	// Test default (SSH) instructions
	sshInstructions := server.formatInstructions("ssh", deviceURL, deviceCode)
	if sshInstructions == "" {
		t.Error("Expected non-empty SSH instructions")
	}

	// Test unknown login type (should default to SSH)
	unknownInstructions := server.formatInstructions("unknown", deviceURL, deviceCode)
	if unknownInstructions == "" {
		t.Error("Expected non-empty instructions for unknown login type")
	}
}

// sendRequestOverSocket connects to the unix socket, sends a JSON request, and
// returns the decoded Response. The server may respond before the client writes
// (e.g. rate limiting), so a write error is tolerated as long as a valid
// response can still be read.
func sendRequestOverSocket(t *testing.T, socketPath string, req *Request) *Response {
	t.Helper()

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("Failed to connect to socket: %v", err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Failed to marshal request: %v", err)
	}
	data = append(data, '\n')

	// Write may fail if server already closed the connection (e.g. rate limit).
	// In that case the response was already written to the socket buffer.
	_, _ = conn.Write(data)

	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	return &resp
}

// startSocketTestServer starts a Server listening on a socket in a temporary
// directory, with the peer-credential check replaced, and returns it with its socket
// path.
//
// The substitution is what lets these tests run at all. verifyPeerCredentials asks
// the kernel for the peer's uid and requires 0, so every test here that speaks to the
// socket used to skip unless the suite was running as root on Linux. CI runs as an
// unprivileged user, so they skipped on every run this project has ever made — green
// because absent — and the socket, which is the whole trust boundary, was in practice
// untested (#189).
func startSocketTestServer(t *testing.T, broker *auth.Broker, maxRequestsPerMinute, maxConcurrentAuths int) (*Server, string) {
	t.Helper()

	// os.MkdirTemp rather than t.TempDir: the latter builds the directory name out of
	// the test's name, and a socket path over sun_path's 104 bytes fails to bind on
	// macOS, so a long test name would take the socket away again.
	tempDir, err := os.MkdirTemp("", "ipc-socket")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })

	socketPath := filepath.Join(tempDir, "test.sock")
	server, err := NewServer(socketPath, broker, 0660, "", maxRequestsPerMinute, maxConcurrentAuths)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	// Stand in for the SO_PEERCRED lookup, reporting the uid every real peer has.
	server.peerVerifier = func(net.Conn) (uint32, error) { return 0, nil }

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := server.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = server.Stop() })

	return server, socketPath
}

// A peer that sends well-formed requests faster than its account's budget allows is
// refused over the socket, not just in a direct call to handleRequest.
//
// The requests have to be ones that pass validation, which is the whole point: this
// test used to send a check_session with no session_id, so every one of them was
// answered INVALID_REQUEST by the validator and the limiter was never reached. Two
// assertions passed for the wrong reason and the third could not pass at all — and
// because the test also skipped unless run as root on Linux, nothing ever noticed
// (#189).
func TestServerRateLimitOverSocket(t *testing.T) {
	// The session budget is pollsPerAuthentication times the authenticate budget, so
	// one request per minute buys exactly that many check_session calls.
	_, socketPath := startSocketTestServer(t, newTestBroker(t), 1, 0)
	budget := pollsPerAuthentication

	req := &Request{
		Type:      "check_session",
		UserID:    "test-user",
		SessionID: "no-such-session",
	}

	for i := 0; i < budget; i++ {
		resp := sendRequestOverSocket(t, socketPath, req)
		if resp.ErrorCode == "RATE_LIMITED" {
			t.Fatalf("request %d of a budget of %d was rate-limited", i+1, budget)
		}
		// The request reached the broker, which is what proves the limiter is being
		// exercised rather than the validator: an unknown session is the answer a
		// well-formed request gets here.
		if resp.ErrorCode != "SESSION_NOT_FOUND" {
			t.Fatalf("request %d got error_code=%q, want SESSION_NOT_FOUND: it never reached "+
				"a handler, so this test is asserting validation and not rate limiting", i+1, resp.ErrorCode)
		}
	}

	resp := sendRequestOverSocket(t, socketPath, req)
	if resp.ErrorCode != "RATE_LIMITED" {
		t.Fatalf("expected RATE_LIMITED on request %d, got error_code=%q", budget+1, resp.ErrorCode)
	}
	if resp.Success {
		t.Fatal("rate-limited response should not be successful")
	}
}

// Requests that no handler ever sees are counted too.
//
// Before this they were free: validateRequest ran before any limiter, so a local peer
// could send garbage as fast as it could write and the per-peer limit that exists to
// bound accept, read, decode and validate never saw a single request. Every malformed
// request was answered INVALID_REQUEST, forever, at no charge (#189).
func TestMalformedRequestsAreChargedToThePeer(t *testing.T) {
	// malformedPerAuthentication times the authenticate budget of 2.
	_, socketPath := startSocketTestServer(t, newTestBroker(t), 2, 0)
	budget := 2 * malformedPerAuthentication

	// The request from the issue: check_session names no session, so it cannot pass
	// validation and reaches no handler.
	malformed := &Request{
		Type:   "check_session",
		UserID: "test-user",
	}

	for i := 0; i < budget; i++ {
		resp := sendRequestOverSocket(t, socketPath, malformed)
		if resp.ErrorCode != "INVALID_REQUEST" {
			t.Fatalf("malformed request %d got error_code=%q, want INVALID_REQUEST", i+1, resp.ErrorCode)
		}
	}

	resp := sendRequestOverSocket(t, socketPath, malformed)
	if resp.ErrorCode != "RATE_LIMITED" {
		t.Fatalf("malformed request %d got error_code=%q, want RATE_LIMITED: malformed "+
			"requests are rejected before any limiter counts them, so a local peer can spin the "+
			"accept loop, the decode and the validator for free (#189)", budget+1, resp.ErrorCode)
	}

	// And the peer's well-formed traffic is untouched by the flood it just sent. Every
	// peer shares the malformed bucket, because every peer's uid is 0; if a spent
	// malformed budget could refuse a valid request, this would be the host-wide
	// bucket of #160 in a new place, and any local account could deny every login.
	valid := &Request{
		Type:      "check_session",
		UserID:    "test-user",
		SessionID: "no-such-session",
	}
	if resp := sendRequestOverSocket(t, socketPath, valid); resp.ErrorCode != "SESSION_NOT_FOUND" {
		t.Fatalf("a well-formed request after an exhausted malformed budget got error_code=%q, "+
			"want SESSION_NOT_FOUND: malformed traffic from one peer is denying real logins", resp.ErrorCode)
	}
}

// The concurrent-auth cap refuses a second authentication while one is in flight.
//
// This asserted it through handleRequest and never touched the socket, so the
// root-on-Linux skip it carried bought nothing and cost the assertion: CI runs
// unprivileged on Linux, which is precisely where the guard fired (#189).
func TestServerConcurrentAuthLimitOverSocket(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "ipc-authlimit-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	socketPath := filepath.Join(tempDir, "test.sock")

	// rate limiting disabled, maxConcurrentAuths=1, no broker, requirePeerAuth=false
	server, err := NewServer(socketPath, nil, 0660, "", 0, 1)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}

	// Test at the handleRequest level: hold one auth slot, then verify second
	// authenticate request gets SERVER_BUSY.

	// Acquire the single auth slot
	if !server.rateLimiter.AcquireAuth() {
		t.Fatal("failed to acquire initial auth slot")
	}

	req := &Request{
		Type:   "authenticate",
		UserID: "test-user",
	}

	resp := authResponse(t, server.handleRequest(req))
	if resp.ErrorCode != "SERVER_BUSY" {
		t.Fatalf("expected SERVER_BUSY, got error_code=%q", resp.ErrorCode)
	}
	if resp.Success {
		t.Fatal("response should not be successful when auth limit exceeded")
	}

	// Release the slot and verify we can acquire again
	server.rateLimiter.ReleaseAuth()
	if !server.rateLimiter.AcquireAuth() {
		t.Fatal("should be able to acquire after release")
	}
	server.rateLimiter.ReleaseAuth()
}

// revoke_session on a session that is not there answers SESSION_NOT_FOUND, as the
// wire contract and check_session do. It answered SESSION_REVOCATION_FAILED,
// which the contract keeps for a handler that failed; the PAM module revokes at
// session close and has to tell "already gone" from "could not" (#231).
func TestRevokingAnUnknownSessionIsSessionNotFound(t *testing.T) {
	_, socketPath := startSocketTestServer(t, newTestBroker(t), 0, 0)

	resp := sendRequestOverSocket(t, socketPath, &Request{
		Type:      "revoke_session",
		UserID:    "test-user",
		SessionID: "no-such-session",
	})
	if resp.Success || resp.Status != StatusError || resp.ErrorCode != "SESSION_NOT_FOUND" {
		t.Fatalf("revoking an unknown session: success %v, status %q, error_code %q; "+
			"want an error with SESSION_NOT_FOUND", resp.Success, resp.Status, resp.ErrorCode)
	}
}

// startRefusingTestServer is startSocketTestServer for a peer the broker must
// refuse: the stand-in peer check reports a non-root uid.
func startRefusingTestServer(t *testing.T) string {
	t.Helper()

	tempDir, err := os.MkdirTemp("", "ipc-refuse")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })

	socketPath := filepath.Join(tempDir, "test.sock")
	server, err := NewServer(socketPath, nil, 0660, "", 0, 0)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	server.peerVerifier = func(net.Conn) (uint32, error) { return 1000, errors.New("peer UID 1000 is not root") }

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := server.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = server.Stop() })
	return socketPath
}

// A refused peer's request is read before it is answered (#154). The broker
// used to answer at once and close with the request unread, and on Linux that
// close resets the connection: a client that reads the reply straight away still
// gets it, but one that stops at the reset, as nc does, saw a bare close and
// could not tell a refusal from a crash. The request is sent in two parts here,
// so a broker that answers before reading it has closed the connection by the
// time the second part is written.
func TestARefusedPeersRequestIsReadBeforeItIsAnswered(t *testing.T) {
	socketPath := startRefusingTestServer(t)

	request := `{"protocol_version":1,"type":"check_session","user_id":"alice","session_id":"s"}`
	half := len(request) / 2

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte(request[:half])); err != nil {
		t.Fatalf("write the first part: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := conn.Write([]byte(request[half:])); err != nil {
		t.Fatalf("write the rest: %v: the broker answered before reading the request", err)
	}

	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("no refusal arrived: %v", err)
	}
	if resp.Success || resp.ErrorCode != "PEER_REFUSED" {
		t.Fatalf("success %v, error_code %q; want PEER_REFUSED", resp.Success, resp.ErrorCode)
	}
}

// A peer that sends nothing is refused too, once the broker stops waiting for it.
func TestARefusedPeerThatSentNothingGetsItsRefusal(t *testing.T) {
	socketPath := startRefusingTestServer(t)

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("no refusal arrived: %v", err)
	}
	if resp.ErrorCode != "PEER_REFUSED" {
		t.Fatalf("error_code %q, want PEER_REFUSED", resp.ErrorCode)
	}
}
