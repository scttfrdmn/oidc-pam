package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scttfrdmn/oidc-pam/internal/testoidc"
	"github.com/scttfrdmn/oidc-pam/pkg/config"
)

// TestEndingASessionWithdrawsItsKeyAndTokens is the gate for #307. Every path that
// ends an authorized session from check_session or refresh_session has to take
// back what the login was given: the authorized_keys entry, the key pair on disk
// and the stored tokens. These paths used to drop the session from the map and
// nothing else. That put it beyond the expiry sweep's reach, so the key stayed
// until the broker restarted. Under a policy refusal, that left the user's SSH
// access working until the key's expiry-time=.
func TestEndingASessionWithdrawsItsKeyAndTokens(t *testing.T) {
	for _, tc := range []struct {
		name string
		// end puts the session in the state under test and asks the broker
		// about it.
		end      func(t *testing.T, env *pollTestEnv, session *Session) *AuthResponse
		wantCode string
		// wantEvent is the audit event the ending must leave, or "" when the path
		// audits its own reason under a name it already had.
		wantEvent string
	}{
		{
			name: "check_session on an expired session",
			end: func(t *testing.T, env *pollTestEnv, session *Session) *AuthResponse {
				expired := *session
				expired.ExpiresAt = time.Now().Add(-time.Minute)
				env.broker.setSession(&expired)
				resp, err := env.broker.CheckSession(session.ID, session.UserID)
				if err != nil {
					t.Fatalf("CheckSession: %v", err)
				}
				return resp
			},
			wantCode:  "SESSION_EXPIRED",
			wantEvent: "session_expired",
		},
		{
			name: "refresh_session on an expired session",
			end: func(t *testing.T, env *pollTestEnv, session *Session) *AuthResponse {
				expired := *session
				expired.ExpiresAt = time.Now().Add(-time.Minute)
				env.broker.setSession(&expired)
				resp, err := env.broker.RefreshSession(session.ID, session.UserID)
				if err != nil {
					t.Fatalf("RefreshSession: %v", err)
				}
				return resp
			},
			wantCode:  "SESSION_EXPIRED",
			wantEvent: "session_expired",
		},
		{
			name: "refresh_session past max_session_duration",
			end: func(t *testing.T, env *pollTestEnv, session *Session) *AuthResponse {
				aged := *session
				aged.CreatedAt = time.Now().Add(-2 * time.Hour)
				aged.MaxDuration = time.Hour
				env.broker.setSession(&aged)
				resp, err := env.broker.RefreshSession(session.ID, session.UserID)
				if err != nil {
					t.Fatalf("RefreshSession: %v", err)
				}
				return resp
			},
			wantCode:  "SESSION_EXPIRED",
			wantEvent: "session_expired",
		},
		{
			// The case that matters: the operator has added a group requirement
			// this identity does not meet, which is how access is taken away.
			name: "refresh_session that policy no longer allows",
			end: func(t *testing.T, env *pollTestEnv, session *Session) *AuthResponse {
				env.broker.config.Authentication.Policies = map[string]config.AuthenticationPolicy{
					"default": {RequireGroups: []string{"production-access"}},
				}
				env.broker.policyEngine = newTestPolicyEngine(t, env.broker.config)
				resp, err := env.broker.RefreshSession(session.ID, session.UserID)
				if err != nil {
					t.Fatalf("RefreshSession: %v", err)
				}
				return resp
			},
			wantCode:  "POLICY_DENIED",
			wantEvent: "session_refresh_denied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newPollTestEnv(t)
			env.idp.Script(testoidc.Grant)
			env.run(t)

			session := env.activeSession()
			if session == nil || session.SSHKeyID == "" || session.TokenID == "" {
				t.Fatalf("the login did not leave a session with a key and a token to withdraw: %+v", session)
			}
			authorizedKeys := filepath.Join(env.homeDir, session.UserID, ".ssh", "authorized_keys")
			if got := oidcKeyCount(t, authorizedKeys); got != 1 {
				t.Fatalf("before ending the session authorized_keys has %d oidc-pam key(s), want 1", got)
			}

			resp := tc.end(t, env, session)
			if resp.Success || resp.ErrorCode != tc.wantCode {
				t.Fatalf("response = success %v, error_code %q; want a refusal with %s",
					resp.Success, resp.ErrorCode, tc.wantCode)
			}

			if env.broker.getSession(session.ID) != nil {
				t.Error("the session is still in the store")
			}
			if got := oidcKeyCount(t, authorizedKeys); got != 0 {
				t.Errorf("authorized_keys still has %d oidc-pam key(s): the ended session's key was not withdrawn", got)
			}
			if _, err := env.broker.keyManager.LoadKey(session.SSHKeyID); err == nil {
				t.Error("the ended session's key pair is still on disk")
			}
			if _, err := env.broker.tokenManager.GetToken(session.TokenID, session.UserID); err == nil {
				t.Error("the ended session's tokens are still in the token store")
			}
			if tc.wantEvent != "" {
				_ = env.auditEvent(t, tc.wantEvent)
			}
		})
	}
}

// oidcKeyCount counts the keys oidc-pam installed in an authorized_keys file. A
// file that is gone holds none.
func oidcKeyCount(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- a path under this test's temp dir
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatalf("reading %s: %v", path, err)
	}
	return strings.Count(string(data), "@oidc-pam-")
}
