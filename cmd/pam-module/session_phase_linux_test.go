//go:build linux

package main

import (
	"sync/atomic"
	"testing"

	"github.com/scttfrdmn/oidc-pam/pkg/pam"
)

// The session phase (#231): the auth phase leaves the broker session for the
// later phases, close_session or setcred(PAM_DELETE_CRED) revokes it once, and a
// login this module did not authenticate gets PAM_IGNORE from all of them.
//
// These tests call pam_sm_* directly, from outside a PAM dispatch, where libpam
// refuses pam_set_data. So what they exercise is the module's PAM-environment
// path, the one sshd depends on, with the variable serving as the record. That
// the variable is gone before the user's shell starts is asserted by e2e, under a
// real sshd.
//
// None of them is parallel: pam_sm_* parse module arguments, which sets the
// module's process-wide debug flag.

const sessionEnv = "PAM_OIDC_SESSION_ID"

func revoked() map[string]interface{} {
	return map[string]interface{}{
		"protocol_version": 1,
		"status":           "revoked",
		"success":          true,
	}
}

// sessionBroker authorizes sessionID through a device flow and answers every
// revoke_session with revokeReply.
func sessionBroker(t *testing.T, sessionID string, revokeReply func() interface{}) *fakeBroker {
	t.Helper()
	return newFakeBroker(t, func(_ int, req map[string]interface{}) interface{} {
		switch req["type"] {
		case "authenticate":
			return deviceStarted(sessionID)
		case "check_session":
			return authenticated(sessionID)
		case "revoke_session":
			return revokeReply()
		default:
			return denied("INVALID_REQUEST_TYPE")
		}
	})
}

func revocations(b *fakeBroker) []map[string]interface{} {
	var out []map[string]interface{}
	for _, req := range b.received() {
		if req["type"] == "revoke_session" {
			out = append(out, req)
		}
	}
	return out
}

// loggedIn returns a handle that pam_sm_authenticate has just admitted through
// broker.
func loggedIn(t *testing.T, broker *fakeBroker) (*pamHandle, []string) {
	t.Helper()
	// A conversation is required: without one the module refuses before it asks
	// the broker anything (#193).
	handle, rc := startPAMHandleCapturingMessages("other", "testuser")
	if rc != pam.PAMSuccess {
		t.Fatalf("pam_start: PAM result %d", rc)
	}
	t.Cleanup(handle.close)

	args := []string{"socket=" + broker.socketPath, "timeout=10"}
	if got := smAuthenticate(handle, args); got != pam.PAMSuccess {
		t.Fatalf("authenticate: got PAM result %d, want pam.PAMSuccess", got)
	}
	return handle, args
}

func TestALoginCarriesItsSessionToTheSessionPhase(t *testing.T) {
	broker := sessionBroker(t, "sess-carried", func() interface{} { return revoked() })
	handle, _ := loggedIn(t, broker)

	got, ok := handle.getenv(sessionEnv)
	if !ok || got != "sess-carried" {
		t.Fatalf("after authentication %s = %q (set %v), want %q: sshd's monitor learns the "+
			"session only from the PAM environment", sessionEnv, got, ok, "sess-carried")
	}
}

func TestCloseSessionRevokesTheLoginsSessionOnce(t *testing.T) {
	broker := sessionBroker(t, "sess-close", func() interface{} { return revoked() })
	handle, args := loggedIn(t, broker)

	if got := smSetcred(handle, pamEstablish, args); got != pam.PAMSuccess {
		t.Fatalf("setcred(PAM_ESTABLISH_CRED): got PAM result %d, want pam.PAMSuccess", got)
	}
	if got := smOpenSession(handle, args); got != pam.PAMSuccess {
		t.Fatalf("open_session: got PAM result %d, want pam.PAMSuccess", got)
	}
	if n := len(revocations(broker)); n != 0 {
		t.Fatalf("%d revocation(s) before the session closed", n)
	}

	if got := smCloseSession(handle, args); got != pam.PAMSuccess {
		t.Fatalf("close_session: got PAM result %d, want pam.PAMSuccess", got)
	}
	revs := revocations(broker)
	if len(revs) != 1 {
		t.Fatalf("close_session sent %d revocation(s), want 1", len(revs))
	}
	if revs[0]["session_id"] != "sess-close" || revs[0]["user_id"] != "testuser" ||
		revs[0]["protocol_version"] != float64(1) {
		t.Errorf("revocation = %v, want session_id sess-close, user_id testuser, protocol_version 1", revs[0])
	}
	if v, ok := handle.getenv(sessionEnv); ok {
		t.Errorf("%s = %q after the session was retired; want it gone", sessionEnv, v)
	}

	// sshd, login, su and sudo all delete credentials after closing the session.
	// The session is already gone, so this has nothing of the module's to delete.
	if got := smSetcred(handle, pamDeleteCred, args); got != pam.PAMIgnore {
		t.Errorf("setcred(PAM_DELETE_CRED) after close_session: got PAM result %d, want pam.PAMIgnore", got)
	}
	if n := len(revocations(broker)); n != 1 {
		t.Errorf("%d revocations in all, want 1: the session was revoked twice", n)
	}
}

// An application with no session phase still deletes credentials, and that is
// where the session ends for it.
func TestDeleteCredRevokesWithoutASessionPhase(t *testing.T) {
	broker := sessionBroker(t, "sess-delete", func() interface{} { return revoked() })
	handle, args := loggedIn(t, broker)

	if got := smSetcred(handle, pamEstablish|pamSilent, args); got != pam.PAMSuccess {
		t.Fatalf("setcred(PAM_ESTABLISH_CRED|PAM_SILENT): got PAM result %d, want pam.PAMSuccess", got)
	}
	if got := smSetcred(handle, pamDeleteCred|pamSilent, args); got != pam.PAMSuccess {
		t.Fatalf("setcred(PAM_DELETE_CRED|PAM_SILENT): got PAM result %d, want pam.PAMSuccess", got)
	}
	if revs := revocations(broker); len(revs) != 1 || revs[0]["session_id"] != "sess-delete" {
		t.Fatalf("revocations = %v, want one for sess-delete", revs)
	}
	if got := smCloseSession(handle, args); got != pam.PAMIgnore {
		t.Errorf("close_session after the session was retired: got PAM result %d, want pam.PAMIgnore", got)
	}
}

// A revocation the broker did not confirm is not recorded as done, so the second
// of the two teardown hooks tries again.
func TestAFailedRevocationIsTriedAgain(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	broker := sessionBroker(t, "sess-retry", func() interface{} {
		if fail.Load() {
			return denied("SESSION_REVOCATION_FAILED")
		}
		return revoked()
	})
	handle, args := loggedIn(t, broker)

	if got := smCloseSession(handle, args); got != pamSessionErr {
		t.Fatalf("close_session with the revocation refused: got PAM result %d, want PAM_SESSION_ERR (%d)",
			got, pamSessionErr)
	}
	fail.Store(false)
	if got := smSetcred(handle, pamDeleteCred, args); got != pam.PAMSuccess {
		t.Fatalf("setcred(PAM_DELETE_CRED) on the retry: got PAM result %d, want pam.PAMSuccess", got)
	}
	if n := len(revocations(broker)); n != 2 {
		t.Fatalf("%d revocation(s), want 2: one refused, one retried", n)
	}
}

func TestALoginThisModuleDidNotAuthenticateHasNoOpinion(t *testing.T) {
	broker := sessionBroker(t, "sess-unused", func() interface{} { return revoked() })
	handle, rc := startPAMHandleWithoutConversation("other", "testuser")
	if rc != pam.PAMSuccess {
		t.Fatalf("pam_start: PAM result %d", rc)
	}
	defer handle.close()
	args := []string{"socket=" + broker.socketPath}

	for name, flags := range map[string]int{
		"PAM_ESTABLISH_CRED":    pamEstablish,
		"PAM_DELETE_CRED":       pamDeleteCred,
		"PAM_REINITIALIZE_CRED": pamReinitialize,
		"PAM_REFRESH_CRED":      pamRefreshCred,
	} {
		if got := smSetcred(handle, flags, args); got != pam.PAMIgnore {
			t.Errorf("setcred(%s) with no session: got PAM result %d, want pam.PAMIgnore", name, got)
		}
	}
	if got := smOpenSession(handle, args); got != pam.PAMIgnore {
		t.Errorf("open_session with no session: got PAM result %d, want pam.PAMIgnore", got)
	}
	if got := smCloseSession(handle, args); got != pam.PAMIgnore {
		t.Errorf("close_session with no session: got PAM result %d, want pam.PAMIgnore", got)
	}
	if n := len(broker.received()); n != 0 {
		t.Errorf("the module sent %d request(s) about a session it never had", n)
	}
}

func TestSetcredIgnoresFlagsItDoesNotHandle(t *testing.T) {
	broker := sessionBroker(t, "sess-flags", func() interface{} { return revoked() })
	handle, args := loggedIn(t, broker)

	if got := smSetcred(handle, pamEstablish|pamDeleteCred, args); got != pam.PAMIgnore {
		t.Errorf("setcred(PAM_ESTABLISH_CRED|PAM_DELETE_CRED): got PAM result %d, want pam.PAMIgnore", got)
	}
	if n := len(revocations(broker)); n != 0 {
		t.Errorf("an ambiguous setcred revoked the session (%d revocation(s))", n)
	}
}

func TestReinitializeCredAsksTheBroker(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check interface{}
		want  pam.PAMResultCode
	}{
		{"authorized", authenticated("sess-reinit"), pam.PAMSuccess},
		{"expired", denied("SESSION_EXPIRED"), pamCredExpired},
		{"not found", denied("SESSION_NOT_FOUND"), pamCredExpired},
		{"denied", denied("POLICY_DENIED"), pamCredExpired},
		{"broker busy", denied("SERVER_BUSY"), pamCredUnavail},
		{"no reply", nil, pamCredUnavail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			polls := 0
			broker := newFakeBroker(t, func(_ int, req map[string]interface{}) interface{} {
				switch req["type"] {
				case "authenticate":
					return deviceStarted("sess-reinit")
				case "check_session":
					polls++
					if polls == 1 {
						return authenticated("sess-reinit")
					}
					return tc.check
				}
				return denied("INVALID_REQUEST_TYPE")
			})
			handle, args := loggedIn(t, broker)

			for _, flags := range []int{pamReinitialize, pamRefreshCred} {
				if got := smSetcred(handle, flags, args); got != tc.want {
					t.Errorf("setcred(%#x): got PAM result %d, want %d", flags, got, tc.want)
				}
			}
		})
	}
}

func TestTheModuleReadsTheRevocationReply(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply interface{}
		want  pam.PAMResultCode
	}{
		{"revoked", revoked(), pam.PAMSuccess},
		// Already expired or revoked: nothing is left to withdraw.
		{"not found", denied("SESSION_NOT_FOUND"), pam.PAMSuccess},
		{"forbidden", denied("FORBIDDEN"), pamSessionErr},
		{"handler failed", denied("SESSION_REVOCATION_FAILED"), pamSessionErr},
		{"rate limited", denied("RATE_LIMITED"), pamSessionErr},
		{"success without revoked", authenticated("sess-reply"), pamSessionErr},
		{"revoked without success", map[string]interface{}{
			"protocol_version": 1, "status": "revoked", "success": false,
		}, pamSessionErr},
		{"string success", map[string]interface{}{
			"protocol_version": 1, "status": "revoked", "success": "true",
		}, pamSessionErr},
		{"another protocol version", map[string]interface{}{
			"protocol_version": 2, "status": "revoked", "success": true,
		}, pamSessionErr},
		{"not JSON", "revoked\n", pamSessionErr},
		{"no reply", nil, pamSessionErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broker := newFakeBroker(t, func(int, map[string]interface{}) interface{} { return tc.reply })
			if got := revokeBrokerSession(broker.socketPath, "sess-reply", "testuser"); got != tc.want {
				t.Errorf("got PAM result %d, want %d", got, tc.want)
			}
		})
	}

	if got := revokeBrokerSession("/nonexistent/oidc-pam/broker.sock", "sess-reply", "testuser"); got != pamSessionErr {
		t.Errorf("no broker: got PAM result %d, want PAM_SESSION_ERR (%d)", got, pamSessionErr)
	}
}

// The variable is a courier, not a credential: something else in the stack can
// write it, so a value the module would not have written is dropped, not sent.
func TestAMalformedSessionVariableIsDropped(t *testing.T) {
	broker := sessionBroker(t, "sess-unused", func() interface{} { return revoked() })
	handle, rc := startPAMHandleWithoutConversation("other", "testuser")
	if rc != pam.PAMSuccess {
		t.Fatalf("pam_start: PAM result %d", rc)
	}
	defer handle.close()
	args := []string{"socket=" + broker.socketPath}

	if rc := handle.putenv(sessionEnv + "=two words"); rc != pam.PAMSuccess {
		t.Fatalf("pam_putenv: PAM result %d", rc)
	}
	if got := smCloseSession(handle, args); got != pam.PAMIgnore {
		t.Errorf("close_session with a malformed %s: got PAM result %d, want pam.PAMIgnore", sessionEnv, got)
	}
	if v, ok := handle.getenv(sessionEnv); ok {
		t.Errorf("%s = %q was left in place", sessionEnv, v)
	}
	if n := len(broker.received()); n != 0 {
		t.Errorf("the module sent %d request(s) for a malformed session ID", n)
	}
}

func TestAFailedLoginRecordsNoSession(t *testing.T) {
	broker := newFakeBroker(t, func(n int, _ map[string]interface{}) interface{} {
		if n == 1 {
			return deviceStarted("sess-denied")
		}
		return denied("POLICY_DENIED")
	})
	handle, rc := startPAMHandleCapturingMessages("other", "testuser")
	if rc != pam.PAMSuccess {
		t.Fatalf("pam_start: PAM result %d", rc)
	}
	defer handle.close()

	if got := smAuthenticate(handle, []string{"socket=" + broker.socketPath, "timeout=10"}); got != pam.PAMPermDenied {
		t.Fatalf("a POLICY_DENIED login: got PAM result %d, want pam.PAMPermDenied", got)
	}
	if v, ok := handle.getenv(sessionEnv); ok {
		t.Errorf("a denied login left %s = %q", sessionEnv, v)
	}
}
