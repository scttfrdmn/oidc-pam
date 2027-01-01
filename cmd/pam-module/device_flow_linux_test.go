//go:build linux

package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scttfrdmn/oidc-pam/pkg/pam"
)

// fakeBroker is a minimal stand-in for internal/ipc.Server. Like the real
// broker it serves exactly one newline-delimited JSON request per connection and
// then closes, so a module that fails to reconnect between polls cannot pass
// these tests.
type fakeBroker struct {
	socketPath string

	mu       sync.Mutex
	requests []map[string]interface{}
}

// newFakeBroker starts a broker whose reply to the n-th request (1-based) is
// whatever handler returns: a map/struct is JSON-encoded, a string is written
// verbatim so malformed responses can be tested.
func newFakeBroker(t *testing.T, handler func(reqNum int, req map[string]interface{}) interface{}) *fakeBroker {
	t.Helper()

	// Not t.TempDir(): the socket path has to fit in sockaddr_un.sun_path, and
	// the temp directory named after the test can be long.
	dir, err := os.MkdirTemp("", "oidcpam")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}

	b := &fakeBroker{socketPath: filepath.Join(dir, "b.sock")}
	ln, err := net.Listen("unix", b.socketPath)
	if err != nil {
		t.Fatalf("listen on %s: %v", b.socketPath, err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed by cleanup
			}
			b.serve(conn, handler)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
		_ = os.RemoveAll(dir)
	})

	return b
}

func (b *fakeBroker) serve(conn net.Conn, handler func(int, map[string]interface{}) interface{}) {
	defer func() { _ = conn.Close() }()

	var req map[string]interface{}
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		return
	}

	b.mu.Lock()
	b.requests = append(b.requests, req)
	n := len(b.requests)
	b.mu.Unlock()

	switch reply := handler(n, req).(type) {
	case nil:
		// Close without replying.
	case string:
		_, _ = conn.Write([]byte(reply))
	default:
		_ = json.NewEncoder(conn).Encode(reply)
	}
}

func (b *fakeBroker) received() []map[string]interface{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]map[string]interface{}, len(b.requests))
	copy(out, b.requests)
	return out
}

// deviceStarted is what the broker returns when it has only just started the
// device flow: status "pending", success=false. The user has not authenticated
// yet at this point. requires_device is the legacy hint the broker still sends;
// the module must not read it.
func deviceStarted(sessionID string) map[string]interface{} {
	return map[string]interface{}{
		"protocol_version": 1,
		"status":           "pending",
		"success":          false,
		"session_id":       sessionID,
		"device_code":      "WDJB-MJHT",
		"device_url":       "https://idp.example.com/device",
		"requires_device":  true,
		"instructions":     "Visit https://idp.example.com/device and enter WDJB-MJHT",
		"metadata": map[string]interface{}{
			"provider":         "test",
			"polling_interval": "1",
		},
	}
}

// devicePending is CheckSession's reply while the user has not finished: also
// status "pending".
func devicePending(sessionID string) map[string]interface{} {
	return map[string]interface{}{
		"protocol_version": 1,
		"status":           "pending",
		"success":          false,
		"session_id":       sessionID,
		"requires_device":  true,
		"metadata":         map[string]interface{}{"status": "pending"},
	}
}

func authenticated(sessionID string) map[string]interface{} {
	return map[string]interface{}{
		"protocol_version": 1,
		"status":           "authorized",
		"success":          true,
		"session_id":       sessionID,
		"user_id":          "testuser",
		"email":            "testuser@example.com",
	}
}

// refusalStatus is the status a version 1 broker sends with errorCode: "denied"
// for a decision about the identity, "expired" for running out of time, and
// "error" for everything else (internal/ipc's authStatus).
func refusalStatus(errorCode string) string {
	switch errorCode {
	case "POLICY_DENIED", "NO_LOCAL_ACCOUNT", "ACCESS_DENIED", "IDENTITY_MISMATCH", "MAPPING_REFUSED",
		"DEVICE_NOT_TRUSTED", "AUTHENTICATION_DENIED":
		return "denied"
	case "SESSION_EXPIRED":
		return "expired"
	default:
		return "error"
	}
}

func denied(errorCode string) map[string]interface{} {
	return map[string]interface{}{
		"protocol_version": 1,
		"status":           refusalStatus(errorCode),
		"success":          false,
		"error_code":       errorCode,
		"error_message":    "denied by test",
	}
}

// The headline regression test: the broker answers "pending" as soon as the device
// flow starts, and the identity binding and require_groups checks only happen
// afterwards. A module that decided on the initiation response would grant here,
// and with the shipped `auth sufficient pam_oidc.so` that is a login for anyone
// who can reach the broker without them ever visiting the device URL (#120, #146).
func TestPerformAuthenticationDeniesWhenDeviceFlowNeverCompletes(t *testing.T) {
	t.Parallel()

	broker := newFakeBroker(t, func(_ int, req map[string]interface{}) interface{} {
		if req["type"] == "authenticate" {
			return deviceStarted("sess-never")
		}
		return devicePending("sess-never")
	})

	if got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 2); got != pam.PAMAuthError {
		t.Fatalf("unfinished device flow: got PAM result %d, want pam.PAMAuthError (%d)", got, pam.PAMAuthError)
	}

	// One authenticate plus at least one poll: the module must actually wait for
	// the user rather than deciding on the initiation response alone.
	if n := len(broker.received()); n < 2 {
		t.Fatalf("expected the module to poll the broker, got %d request(s)", n)
	}
}

// (#179) RATE_LIMITED on a poll means slow down. The module keeps polling at a
// doubling interval and completes the login once the broker answers, rather than
// refusing a user who was only being throttled. The fake starts at a 1s interval,
// so two throttled polls make the waits 1s, 2s and 4s; without the backoff the
// same exchange is over in 3s.
func TestPerformAuthenticationBacksOffWhenAPollIsRateLimited(t *testing.T) {
	t.Parallel()

	broker := newFakeBroker(t, func(n int, _ map[string]interface{}) interface{} {
		switch {
		case n == 1:
			return deviceStarted("sess-slow")
		case n <= 3:
			return denied("RATE_LIMITED")
		default:
			return authenticated("sess-slow")
		}
	})

	started := time.Now()
	if got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30); got != pam.PAMSuccess {
		t.Fatalf("a throttled login: got PAM result %d, want pam.PAMSuccess", got)
	}
	if elapsed := time.Since(started); elapsed < 6500*time.Millisecond {
		t.Errorf("the login completed after %s; backing off from 1s should take about 7s", elapsed)
	}
	if n := len(broker.received()); n != 4 {
		t.Errorf("expected 1 authenticate + 3 polls, got %d requests", n)
	}
}

// Backing off does not extend the login: a broker that never stops throttling
// ends at the deadline, with the module's timeout denial, not a hang.
func TestPerformAuthenticationRateLimitedPollsStillTimeOut(t *testing.T) {
	t.Parallel()

	broker := newFakeBroker(t, func(n int, _ map[string]interface{}) interface{} {
		if n == 1 {
			return deviceStarted("sess-slow")
		}
		return denied("RATE_LIMITED")
	})

	started := time.Now()
	if got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 3); got != pam.PAMAuthError {
		t.Fatalf("throttled until the deadline: got PAM result %d, want pam.PAMAuthError (%d)", got, pam.PAMAuthError)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Errorf("the login ran for %s against a 3s deadline", elapsed)
	}
}

func TestPerformAuthenticationSucceedsAfterDeviceApproval(t *testing.T) {
	t.Parallel()

	broker := newFakeBroker(t, func(n int, _ map[string]interface{}) interface{} {
		switch n {
		case 1:
			return deviceStarted("sess-ok")
		case 2:
			return devicePending("sess-ok")
		default:
			return authenticated("sess-ok")
		}
	})

	if got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30); got != pam.PAMSuccess {
		t.Fatalf("completed device flow: got PAM result %d, want pam.PAMSuccess", got)
	}

	requests := broker.received()
	if len(requests) != 3 {
		t.Fatalf("expected 3 requests (authenticate + 2 polls), got %d: %v", len(requests), requests)
	}
	if requests[0]["type"] != "authenticate" {
		t.Errorf("first request type = %v, want authenticate", requests[0]["type"])
	}
	for i, req := range requests[1:] {
		if req["type"] != "check_session" {
			t.Errorf("poll %d: type = %v, want check_session", i+1, req["type"])
		}
		if req["session_id"] != "sess-ok" {
			t.Errorf("poll %d: session_id = %v, want sess-ok", i+1, req["session_id"])
		}
		// Broker.CheckSession answers FORBIDDEN when user_id does not match the
		// session owner, so the poll has to carry it.
		if req["user_id"] != "testuser" {
			t.Errorf("poll %d: user_id = %v, want testuser", i+1, req["user_id"])
		}
	}
}

// A poll that is answered with a refusal ends the login with that refusal's PAM
// result. Since #179 a failed device flow is reported on the next poll with the
// reason it failed, so the reasons arrive here as themselves; SESSION_NOT_FOUND
// now means the broker no longer knows the session — typically a restart — which
// is the service being unavailable, not the user being refused (#230).
func TestPerformAuthenticationDeniesOnTerminalPollErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		errorCode string
		want      pam.PAMResultCode
	}{
		{"ACCESS_DENIED", pam.PAMAuthError},
		{"IDENTITY_MISMATCH", pam.PAMAuthError},
		{"MAPPING_REFUSED", pam.PAMAuthError},
		{"AUTHENTICATION_DENIED", pam.PAMAuthError},
		{"SESSION_EXPIRED", pam.PAMAuthError},
		{"FORBIDDEN", pam.PAMAuthError},
		{"POLICY_DENIED", pam.PAMPermDenied},
		{"SESSION_NOT_FOUND", pam.PAMAuthInfoUnavail},
		{"AUTHENTICATION_FAILED", pam.PAMAuthInfoUnavail},
	}

	for _, tt := range tests {
		t.Run(tt.errorCode, func(t *testing.T) {
			t.Parallel()

			broker := newFakeBroker(t, func(n int, _ map[string]interface{}) interface{} {
				if n == 1 {
					return deviceStarted("sess-gone")
				}
				return denied(tt.errorCode)
			})

			if got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30); got != tt.want {
				t.Fatalf("poll answered %s: got PAM result %d, want %d", tt.errorCode, got, tt.want)
			}
		})
	}
}

// A session already active on the broker (no device step) is granted from the
// first response, without polling.
func TestPerformAuthenticationSucceedsWithoutDeviceStep(t *testing.T) {
	t.Parallel()

	broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
		return authenticated("sess-active")
	})

	if got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30); got != pam.PAMSuccess {
		t.Fatalf("active session: got PAM result %d, want pam.PAMSuccess", got)
	}
	if n := len(broker.received()); n != 1 {
		t.Fatalf("expected exactly 1 request, got %d", n)
	}
}

func TestPerformAuthenticationDeniesUpFront(t *testing.T) {
	t.Parallel()

	tests := []struct {
		errorCode string
		want      pam.PAMResultCode
	}{
		{"NO_PROVIDER", pam.PAMPermDenied},
		{"POLICY_DENIED", pam.PAMPermDenied},
		{"NO_LOCAL_ACCOUNT", pam.PAMAuthError},
		{"RATE_LIMITED", pam.PAMMaxTries},
		// (#230) Capacity and overload are the broker failing to decide.
		{"SERVER_BUSY", pam.PAMAuthInfoUnavail},
		{"SESSION_LIMIT_REACHED", pam.PAMAuthInfoUnavail},
		{"AUTH_LIMIT_REACHED", pam.PAMAuthInfoUnavail},
		{"SOURCE_AUTH_LIMIT_REACHED", pam.PAMAuthInfoUnavail},
		{"DEVICE_FLOW_FAILED", pam.PAMAuthInfoUnavail},
		{"AUTHENTICATION_FAILED", pam.PAMAuthInfoUnavail},
		{"", pam.PAMAuthInfoUnavail},
	}

	for _, tt := range tests {
		name := tt.errorCode
		if name == "" {
			name = "no_error_code"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
				return denied(tt.errorCode)
			})

			if got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30); got != tt.want {
				t.Fatalf("broker returned %s: got PAM result %d, want %d", tt.errorCode, got, tt.want)
			}
			if n := len(broker.received()); n != 1 {
				t.Fatalf("a refusal must not be polled: got %d requests", n)
			}
		})
	}
}

// Only being unable to reach an opinion — no broker, an unreadable response —
// may return PAM_AUTHINFO_UNAVAIL. Everything else has to fail closed.
func TestPerformAuthenticationUnavailable(t *testing.T) {
	t.Parallel()

	t.Run("no broker listening", func(t *testing.T) {
		t.Parallel()

		dir, err := os.MkdirTemp("", "oidcpam")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		defer func() { _ = os.RemoveAll(dir) }()

		got := performAuthentication(filepath.Join(dir, "absent.sock"), "testuser", "sshd", "10.0.0.1", "ssh", 30)
		if got != pam.PAMAuthInfoUnavail {
			t.Fatalf("absent broker: got PAM result %d, want pam.PAMAuthInfoUnavail (%d)", got, pam.PAMAuthInfoUnavail)
		}
	})

	unreadable := []struct {
		name  string
		reply interface{}
	}{
		{"malformed JSON", `{"success":`},
		{"no success field", map[string]interface{}{"session_id": "sess-1"}},
		{"connection closed without a reply", nil},
		{
			name: "device flow without a session_id",
			reply: map[string]interface{}{
				"status":  "pending",
				"success": false,
			},
		},
	}

	for _, tt := range unreadable {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
				return tt.reply
			})

			got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30)
			if got != pam.PAMAuthInfoUnavail {
				t.Fatalf("got PAM result %d, want pam.PAMAuthInfoUnavail (%d)", got, pam.PAMAuthInfoUnavail)
			}
		})
	}
}

// An over-long session_id would not survive the round trip (the broker's own
// validator caps it at 128 bytes), so it is refused rather than truncated.
func TestPerformAuthenticationRejectsOverlongSessionID(t *testing.T) {
	t.Parallel()

	long := make([]byte, 200)
	for i := range long {
		long[i] = 'a'
	}

	broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
		return deviceStarted(string(long))
	})

	got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30)
	if got != pam.PAMAuthInfoUnavail {
		t.Fatalf("over-long session_id: got PAM result %d, want pam.PAMAuthInfoUnavail (%d)", got, pam.PAMAuthInfoUnavail)
	}
	if n := len(broker.received()); n != 1 {
		t.Fatalf("expected no polling, got %d requests", n)
	}
}

// The module used to read the success field with json_object_get_boolean, which
// answers true for any non-empty JSON *string*: `"success":"false"` was a grant, and
// with `auth sufficient pam_oidc.so` a grant is a login (#168). The real broker
// emits a JSON bool, so nothing is given up by insisting on one.
func TestPerformAuthenticationRequiresABooleanSuccess(t *testing.T) {
	t.Parallel()

	// Written verbatim by the fake broker: the point is the JSON type of the field,
	// which a Go map could not express.
	replies := []struct {
		name  string
		reply string
	}{
		{"the string false", `{"success":"false","error_code":"AUTHENTICATION_FAILED"}` + "\n"},
		{"the string true", `{"success":"true","user_id":"testuser","session_id":"sess-str"}` + "\n"},
		{"the number 1", `{"success":1,"user_id":"testuser","session_id":"sess-int"}` + "\n"},
		{"null", `{"success":null,"session_id":"sess-null"}` + "\n"},
	}

	for _, tt := range replies {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
				return tt.reply
			})

			got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30)
			if got == pam.PAMSuccess {
				t.Fatalf("success=%s was classified as a grant: PAM_SUCCESS from `auth sufficient "+
					"pam_oidc.so` is a login", tt.name)
			}
			if got != pam.PAMAuthInfoUnavail {
				t.Fatalf("success=%s: got PAM result %d, want pam.PAMAuthInfoUnavail (%d)",
					tt.name, got, pam.PAMAuthInfoUnavail)
			}
		})
	}
}

// success=true is not a grant without status "authorized" (#146).
//
// These are the replies the broker sent before version 1: success=true, with
// requires_device saying whether the device step was still outstanding. That
// convention took three fixes to make safe — success read before requires_device
// (#120), then a requires_device that was not a JSON boolean read as "no device
// step", which made `{"success":true,"requires_device":null}` a login for an
// arbitrary user_id (#201) — and every one of them was a reading of requires_device.
// The module no longer reads it at all, so none of these can be a grant, whatever
// type requires_device has or whether it is there.
func TestPerformAuthenticationRefusesSuccessWithoutAnAuthorizedStatus(t *testing.T) {
	t.Parallel()

	// Written verbatim, so the JSON type is the test.
	replies := []struct {
		name  string
		reply string
	}{
		{"the pre-v1 device-flow reply", `{"success":true,"session_id":"s","requires_device":true}` + "\n"},
		{"the pre-v1 grant", `{"success":true,"session_id":"s","user_id":"testuser","requires_device":false}` + "\n"},
		{"requires_device absent", `{"success":true,"session_id":"s","user_id":"testuser"}` + "\n"},
		{"requires_device null", `{"success":true,"session_id":"s","requires_device":null}` + "\n"},
		{"requires_device an empty object", `{"success":true,"session_id":"s","requires_device":{}}` + "\n"},
		{"requires_device the string false", `{"success":true,"session_id":"s","requires_device":"false"}` + "\n"},
		{"requires_device the number 0", `{"success":true,"session_id":"s","requires_device":0}` + "\n"},
		{"an unknown status", `{"status":"approved","success":true,"user_id":"testuser"}` + "\n"},
		{"status of the wrong type", `{"status":1,"success":true,"user_id":"testuser"}` + "\n"},
	}

	for _, tt := range replies {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
				return tt.reply
			})

			got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30)
			if got == pam.PAMSuccess {
				t.Fatalf("%s: success=true was honored without status \"authorized\": PAM_SUCCESS "+
					"from `auth sufficient pam_oidc.so` is a login", tt.name)
			}
			if got != pam.PAMAuthError {
				t.Fatalf("%s: got PAM result %d, want pam.PAMAuthError (%d)", tt.name, got, pam.PAMAuthError)
			}
			// Not a pending flow either, so nothing to poll.
			if n := len(broker.received()); n != 1 {
				t.Errorf("expected exactly 1 request, got %d", n)
			}
		})
	}
}

// json_object_get_string does not read a string, it renders whatever it is given:
// a session_id of 12345 came back as the text "12345", and one of {"a":1} as
// `{ "a": 1 }` — a session the module then sent back to the broker as the one to
// poll. The broker's session ids are strings, so a session_id of another type is a
// response that cannot be interpreted (#201).
func TestPerformAuthenticationRequiresAStringSessionID(t *testing.T) {
	t.Parallel()

	replies := []struct {
		name  string
		reply string
	}{
		{"a number", `{"status":"pending","success":false,"session_id":12345}` + "\n"},
		{"a bool", `{"status":"pending","success":false,"session_id":true}` + "\n"},
		{"an object", `{"status":"pending","success":false,"session_id":{"id":"s"}}` + "\n"},
		{"an array", `{"status":"pending","success":false,"session_id":["s"]}` + "\n"},
		{"null", `{"status":"pending","success":false,"session_id":null}` + "\n"},
	}

	for _, tt := range replies {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
				return tt.reply
			})

			got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30)
			if got != pam.PAMAuthInfoUnavail {
				t.Fatalf("session_id=%s: got PAM result %d, want pam.PAMAuthInfoUnavail (%d)",
					tt.name, got, pam.PAMAuthInfoUnavail)
			}
			if n := len(broker.received()); n != 1 {
				t.Errorf("a session_id the module cannot read must not be polled: got %d requests", n)
			}
		})
	}
}

// error_code is read with the same strictness, and a denial whose error_code is
// not a string stays a denial: it maps as no code at all (PAM_AUTH_ERR) rather than
// being rendered into text that map_refusal might match — `["POLICY_DENIED"]` is
// not a policy denial.
func TestPerformAuthenticationDeniesWithANonStringErrorCode(t *testing.T) {
	t.Parallel()

	replies := []struct {
		name  string
		reply string
	}{
		{"a number", `{"protocol_version":1,"status":"denied","success":false,"error_code":404,"error_message":"nope"}` + "\n"},
		{"an array", `{"protocol_version":1,"status":"denied","success":false,"error_code":["POLICY_DENIED"],"error_message":{"m":1}}` + "\n"},
		{"null", `{"protocol_version":1,"status":"denied","success":false,"error_code":null,"error_message":null}` + "\n"},
	}

	for _, tt := range replies {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
				return tt.reply
			})

			got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30)
			if got != pam.PAMAuthError {
				t.Fatalf("error_code=%s: got PAM result %d, want pam.PAMAuthError (%d)",
					tt.name, got, pam.PAMAuthError)
			}
		})
	}
}

// metadata.polling_interval is a string in version 1, because reply metadata is a
// string map (#179), and a JSON number from a broker before that is still read.
// What must not happen is something that is not a number being read as one:
// json_object_get_int answers 1 for `true` and 30 for "30abc", so the module
// parses the string itself and accepts decimal digits and nothing else.
//
// The count is what shows it. In a 2-second budget an honoured 1-second interval
// leaves time for two polls; the 5-second default, for one.
func TestPerformAuthenticationReadsThePollInterval(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		interval string
		honoured bool
	}{
		{"a string", `"1"`, true},
		{"a number", `1`, true},
		{"a string with a unit", `"1s"`, false},
		{"a string with a sign", `"-1"`, false},
		{"a string with a space", `" 1"`, false},
		{"an empty string", `""`, false},
		{"a bool", `true`, false},
		{"null", `null`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			broker := newFakeBroker(t, func(n int, _ map[string]interface{}) interface{} {
				if n == 1 {
					return `{"protocol_version":1,"status":"pending","success":false,"session_id":"sess-pi",` +
						`"metadata":{"polling_interval":` + tt.interval + `}}` + "\n"
				}
				return devicePending("sess-pi")
			})

			if got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 2); got != pam.PAMAuthError {
				t.Fatalf("unfinished device flow: got PAM result %d, want pam.PAMAuthError (%d)", got, pam.PAMAuthError)
			}
			n := len(broker.received())
			if tt.honoured && n < 3 {
				t.Errorf("polling_interval %s: %d requests in a 2s budget; a 1s interval allows authenticate + 2 polls",
					tt.interval, n)
			}
			if !tt.honoured && n != 2 {
				t.Errorf("polling_interval %s: %d requests in a 2s budget; it should have been ignored, "+
					"leaving the 5s default and so authenticate + 1 poll", tt.interval, n)
			}
		})
	}
}

// A service can hand the module a PAM_CONV item with no conversation function in
// it. display_message called through it without looking, so showing the device-flow
// instructions dereferenced NULL and killed the process — and under sshd that
// process is the login's auth child (#168).
//
// This drives pam_sm_authenticate rather than perform_authentication so the handle
// and the module arguments both travel the path PAM uses.
func TestAServiceWithNoConversationIsRefusedAtOnce(t *testing.T) {
	// Not parallel: pam_sm_authenticate parses module arguments, which sets the
	// module's process-wide debug flag.
	//
	// (#193) A login that cannot be shown a device code cannot complete a device
	// flow. The module used to run one anyway, sleeping out its whole timeout
	// before failing, and starting a flow at the broker and the provider that
	// nobody could finish. It now refuses with PAM_CONV_ERR before it calls the
	// broker. Not PAM_IGNORE: behind `auth required`, as a second factor, an
	// ignored module is skipped and the factor would fail open. (#168) is why this
	// handle is interesting at all: calling through it used to crash the auth child.
	broker := newFakeBroker(t, func(int, map[string]interface{}) interface{} {
		return deviceStarted("sess-noconv")
	})

	handle, rc := startPAMHandleWithoutConversation("cron", "testuser")
	if rc != pam.PAMSuccess {
		t.Fatalf("pam_start: PAM result %d", rc)
	}
	defer handle.close()
	if conversationAvailable(handle) {
		t.Fatal("a handle with a NULL conversation function reads as having one")
	}

	start := time.Now()
	got := smAuthenticate(handle, []string{"socket=" + broker.socketPath, "timeout=10"})
	if got != pamConvErr {
		t.Fatalf("authentication with no conversation function: got PAM result %d, want PAM_CONV_ERR (%d)",
			got, pamConvErr)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("took %v to decide it could not show the user anything; want well under the 10s timeout", elapsed)
	}
	if n := len(broker.received()); n != 0 {
		t.Errorf("the module sent the broker %d request(s) for a login it could not complete", n)
	}
}

// Version 1 carries the QR art only in qr_code (#179), so the module draws it
// itself: after the instructions, for a login that can show it, and not at all for
// a graphical one or when the broker sent none. The instructions are shown in every
// case, since they are what the user acts on.
func TestTheModuleDrawsTheQRCodeFromItsOwnField(t *testing.T) {
	// Not parallel: the captured conversation and the module's debug flag are both
	// process-wide.
	const art = "█▀▀▀▀▀█ ▄▄▄ █▀▀▀▀▀█\n█ ███ █ ▀▄▀ █ ███ █"

	for _, tt := range []struct {
		name    string
		service string
		qrCode  interface{} // nil leaves the field out
		drawn   bool
	}{
		{"ssh login with art", "sshd", art, true},
		{"unclassified login with art", "su", art, true},
		{"graphical login with art", "gdm", art, false},
		{"empty qr_code", "sshd", "", false},
		{"no qr_code", "sshd", nil, false},
		{"non-string qr_code", "sshd", 42, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			broker := newFakeBroker(t, func(n int, _ map[string]interface{}) interface{} {
				if n == 1 {
					reply := deviceStarted("sess-qr")
					if tt.qrCode != nil {
						reply["qr_code"] = tt.qrCode
					}
					return reply
				}
				return denied("ACCESS_DENIED")
			})

			handle, rc := startPAMHandleCapturingMessages(tt.service, "testuser")
			if rc != pam.PAMSuccess {
				t.Fatalf("pam_start: PAM result %d", rc)
			}
			defer handle.close()

			if got := smAuthenticate(handle, []string{"socket=" + broker.socketPath, "timeout=10"}); got != pam.PAMAuthError {
				t.Fatalf("got PAM result %d, want pam.PAMAuthError (%d)", got, pam.PAMAuthError)
			}

			messages, dropped := capturedMessages()
			if dropped != 0 {
				t.Fatalf("%d message(s) did not fit the capture buffer", dropped)
			}
			instructions := deviceStarted("sess-qr")["instructions"]
			if len(messages) == 0 || messages[0] != instructions {
				t.Fatalf("first message shown = %q, want the instructions %q", messages, instructions)
			}

			// (#193) Everything is informational except the last message, the one
			// prompt, which is what makes sshd send the rest to the client.
			styles := capturedStyles(len(messages))
			last := len(messages) - 1
			if styles[last] != pamPromptEchoOff || !strings.Contains(messages[last], "Press Enter") {
				t.Errorf("last message = %q (style %d); want the echo-off approval prompt", messages[last], styles[last])
			}
			for i, style := range styles[:last] {
				if style != pamTextInfo {
					t.Errorf("message %d %q has style %d, want PAM_TEXT_INFO", i, messages[i], style)
				}
			}

			drawn := false
			for _, m := range messages[:last] {
				if m == art {
					drawn = true
				}
			}
			if drawn != tt.drawn {
				t.Errorf("QR art drawn = %v, want %v; messages shown: %q", drawn, tt.drawn, messages)
			}
			if !tt.drawn && len(messages) != 2 {
				t.Errorf("shown %q; want only the instructions and the prompt", messages)
			}
		})
	}
}

// `debug` is a per-invocation module argument, but the flag it set was a process
// global that was never cleared. pam_sm_authenticate runs inside sshd, which serves
// many logins from one process and may run more than one service's stack there, so a
// single `debug` anywhere — and the shipped ssh and login stacks used to pass it —
// left every later authentication in that process logging at LOG_DEBUG whatever its
// own arguments said (#168). What that logged included the whole broker response.
func TestDebugFlagDoesNotOutliveItsInvocation(t *testing.T) {
	// Not parallel: debug_enabled is process-wide, which is the subject here.
	broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
		// Refused up front: no device step, so neither authentication sleeps.
		return denied("NO_LOCAL_ACCOUNT")
	})

	handle, rc := startPAMHandleCapturingMessages("other", "testuser")
	if rc != pam.PAMSuccess {
		t.Fatalf("pam_start: PAM result %d", rc)
	}
	defer handle.close()

	socketArg := "socket=" + broker.socketPath

	if got := smAuthenticate(handle, []string{"debug", socketArg}); got != pam.PAMAuthError {
		t.Fatalf("first authentication: got PAM result %d, want pam.PAMAuthError (%d)", got, pam.PAMAuthError)
	}
	if !debugLoggingEnabled() {
		t.Fatal("the `debug` argument did not enable debug logging, so the rest of this test proves nothing")
	}

	if got := smAuthenticate(handle, []string{socketArg}); got != pam.PAMAuthError {
		t.Fatalf("second authentication: got PAM result %d, want pam.PAMAuthError (%d)", got, pam.PAMAuthError)
	}
	if debugLoggingEnabled() {
		t.Fatal("an authentication that did not ask for `debug` is still logging at LOG_DEBUG: " +
			"the flag outlived the invocation that set it, so one service's debug setting " +
			"applies to every later login in the same sshd process")
	}
}

// TestLoginTypeClassificationMatchesGo pins the C module's login-type
// classification to pam.GetLoginType's. The broker formats instructions by it and
// records it in the audit trail, so if pam_oidc.so and the Go client disagreed, the
// same login would be described differently depending on which client handled it. The C side used
// to differ on both counts covered here: it matched "gdm"/"lightdm" as
// substrings but not "sddm" at all, and it tested the TTY before the service, so
// a display manager on tty1 was classified "console".
func TestLoginTypeClassificationMatchesGo(t *testing.T) {
	cases := []struct {
		service string
		tty     string
	}{
		{"sshd", "pts/0"},
		{"sshd", "tty1"},
		{"gdm", "tty1"},
		{"lightdm", "tty7"},
		{"sddm", "tty1"},
		{"gdm3", "tty1"},
		{"login", "tty1"},
		{"login", "tty"},
		{"login", "tty12"},
		{"login", "pts/0"},
		{"su", "unknown"},
		{"sudo", ""},
		{"", ""},
		{"SSHD", "pts/0"},
	}

	for _, tc := range cases {
		t.Run(tc.service+"/"+tc.tty, func(t *testing.T) {
			want := pam.GetLoginType(tc.service, tc.tty)
			if got := classifyLoginTypeC(tc.service, tc.tty); got != want {
				t.Errorf("C classify_login_type(%q, %q) = %q, Go pam.GetLoginType = %q",
					tc.service, tc.tty, got, want)
			}
		})
	}
}

// What the module sends must be a request a version 1 broker decodes (#179):
// login_type is one of the three values or absent, and every metadata value is a
// string — the pid used to go as a JSON number, which a string map refuses.
func TestTheAuthenticateRequestIsVersion1(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		service       string
		tty           string
		wantLoginType any // nil means absent
	}{
		{"sshd", "pts/0", "ssh"},
		{"login", "tty1", "console"},
		{"su", "", nil},
		{"sudo", "pts/3", nil},
	} {
		t.Run(tc.service, func(t *testing.T) {
			t.Parallel()

			broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
				return denied("POLICY_DENIED")
			})
			performAuthentication(broker.socketPath, "testuser", tc.service, "10.0.0.1", tc.tty, 5)

			requests := broker.received()
			if len(requests) != 1 {
				t.Fatalf("expected one authenticate, got %d requests", len(requests))
			}
			req := requests[0]

			loginType, present := req["login_type"]
			if tc.wantLoginType == nil && present {
				t.Errorf("login_type = %v, want it omitted for a login that is none of ssh, console, gui", loginType)
			}
			if tc.wantLoginType != nil && loginType != tc.wantLoginType {
				t.Errorf("login_type = %v, want %v", loginType, tc.wantLoginType)
			}

			metadata, ok := req["metadata"].(map[string]interface{})
			if !ok {
				t.Fatalf("metadata = %v, want an object", req["metadata"])
			}
			for key, value := range metadata {
				if _, isString := value.(string); !isString {
					t.Errorf("metadata[%q] = %v (%T); every value must be a string", key, value, value)
				}
			}
			if metadata["pid"] == "" || metadata["pid"] == nil {
				t.Error("metadata has no pid")
			}
		})
	}
}

// TestAcctMgmtHasNoOpinion pins pam_sm_acct_mgmt's return value. The module
// performs no account-phase authorization — the broker decides during the auth
// phase — so it must answer PAM_IGNORE ("no opinion"), never PAM_SUCCESS.
//
// This is a regression test for a real misconfiguration hazard: PAM_SUCCESS from a
// module marked `sufficient` short-circuits the rest of the account stack, and the
// shipped configs used `account sufficient pam_oidc.so`. Together they disabled
// every account check that followed — pam_time, pam_nologin, pam_access, account
// expiry, pam_unix's shadow checks — for every user.
func TestAcctMgmtHasNoOpinion(t *testing.T) {
	got := acctMgmtVerdict()

	if got == pam.PAMSuccess {
		t.Fatal("pam_sm_acct_mgmt returns PAM_SUCCESS: with `account sufficient pam_oidc.so` " +
			"that short-circuits every account module after it")
	}
	if got != pam.PAMIgnore {
		t.Errorf("pam_sm_acct_mgmt returned %d, want PAM_IGNORE (%d)", got, pam.PAMIgnore)
	}
}

// oversizedResponse is a syntactically valid response too large for the module's
// buffer. It is written verbatim, so what the module sees is a prefix of it with no
// end of message in it — which is what the broker used to send whenever the QR art
// pushed a device response past 8 KiB (#162).
//
// The size here is far above the module's buffer rather than exactly one byte over
// it: the exact number is pinned from the other side, by
// TestResponseSizeMatchesTheModulesBuffer in internal/ipc.
func oversizedResponse() string {
	return `{"success":true,"session_id":"sess-big","requires_device":true,"instructions":"` +
		strings.Repeat("Q", 32<<10) + `"}` + "\n"
}

// A response the module cannot fit in its buffer must be reported as its own
// failure, not as "the broker is unavailable".
//
// Before this, receive_auth_response returned success on a full buffer with no
// newline, so the caller parsed a truncated prefix, json_tokener_parse failed, and
// the only trace was "Failed to parse broker response" — with a PAM result
// indistinguishable from a broker that is not running. An operator debugging
// "nobody can log in" was told to look at the wrong thing.
func TestPerformAuthenticationReportsAnOversizedResponse(t *testing.T) {
	t.Parallel()

	t.Run("on the initial authenticate", func(t *testing.T) {
		t.Parallel()

		broker := newFakeBroker(t, func(_ int, _ map[string]interface{}) interface{} {
			return oversizedResponse()
		})

		got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30)
		if got == pam.PAMAuthInfoUnavail {
			t.Fatal("an oversized response is reported as PAM_AUTHINFO_UNAVAIL, the same result as a " +
				"broker that is not running")
		}
		if got != pam.PAMServiceError {
			t.Fatalf("got PAM result %d, want pam.PAMServiceError (%d)", got, pam.PAMServiceError)
		}
	})

	// The poll path reads responses with the same buffer, so it must classify them
	// the same way.
	t.Run("on a poll", func(t *testing.T) {
		t.Parallel()

		broker := newFakeBroker(t, func(n int, _ map[string]interface{}) interface{} {
			if n == 1 {
				return deviceStarted("sess-big")
			}
			return oversizedResponse()
		})

		got := performAuthentication(broker.socketPath, "testuser", "sshd", "10.0.0.1", "ssh", 30)
		if got != pam.PAMServiceError {
			t.Fatalf("got PAM result %d, want pam.PAMServiceError (%d)", got, pam.PAMServiceError)
		}
	})
}

// A conversation that cannot answer the approval prompt ends the login there
// (#193). It is a failure, not a reason to poll on regardless: the user has not
// been shown the code, and under sshd's password method the "reply" would have
// been the user's password.
func TestAFailedApprovalPromptEndsTheLogin(t *testing.T) {
	// Not parallel: the captured conversation and the debug flag are process-wide.
	broker := newFakeBroker(t, func(n int, _ map[string]interface{}) interface{} {
		if n == 1 {
			return deviceStarted("sess-noprompt")
		}
		return authenticated("sess-noprompt")
	})

	handle, rc := startPAMHandleRefusingPrompts("sshd", "testuser")
	if rc != pam.PAMSuccess {
		t.Fatalf("pam_start: PAM result %d", rc)
	}
	defer handle.close()

	if got := smAuthenticate(handle, []string{"socket=" + broker.socketPath, "timeout=10"}); got != pamConvErr {
		t.Fatalf("got PAM result %d, want PAM_CONV_ERR (%d)", got, pamConvErr)
	}
	if n := len(broker.received()); n != 1 {
		t.Errorf("the module sent %d request(s); want only the authenticate, and no polling after the prompt failed", n)
	}
}
