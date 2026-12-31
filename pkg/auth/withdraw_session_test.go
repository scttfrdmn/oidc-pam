package auth

import (
	"errors"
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

// TestRevokingASessionWithdrawsItOnce is the broker half of #231: the PAM module
// sends revoke_session when the login closes, from close_session and again from
// setcred(PAM_DELETE_CRED) if the first did not get through. The owner's
// revocation withdraws the key and tokens and audits session_revoked exactly
// once; a second answers ErrSessionNotFound, which the module reads as already
// done; another account's is ErrSessionForbidden and changes nothing.
func TestRevokingASessionWithdrawsItOnce(t *testing.T) {
	env := newPollTestEnv(t)
	env.idp.Script(testoidc.Grant)
	env.run(t)

	session := env.activeSession()
	if session == nil || session.SSHKeyID == "" || session.TokenID == "" {
		t.Fatalf("the login did not leave a session with a key and a token to withdraw: %+v", session)
	}
	authorizedKeys := filepath.Join(env.homeDir, session.UserID, ".ssh", "authorized_keys")

	if err := env.broker.RevokeSession(session.ID, "someone-else"); !errors.Is(err, ErrSessionForbidden) {
		t.Fatalf("another account's revocation: got %v, want ErrSessionForbidden", err)
	}
	if env.broker.getSession(session.ID) == nil || oidcKeyCount(t, authorizedKeys) != 1 {
		t.Fatal("a refused cross-user revocation withdrew the session")
	}

	if err := env.broker.RevokeSession(session.ID, session.UserID); err != nil {
		t.Fatalf("the owner's revocation: %v", err)
	}
	if env.broker.getSession(session.ID) != nil {
		t.Error("the session is still in the store")
	}
	if got := oidcKeyCount(t, authorizedKeys); got != 0 {
		t.Errorf("authorized_keys still has %d oidc-pam key(s) after logout", got)
	}
	if _, err := env.broker.tokenManager.GetToken(session.TokenID, session.UserID); err == nil {
		t.Error("the revoked session's tokens are still in the token store")
	}

	if err := env.broker.RevokeSession(session.ID, session.UserID); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("a second revocation: got %v, want ErrSessionNotFound", err)
	}
	// A request that found the session before the first removed it must not
	// withdraw it again either.
	env.broker.withdrawSession(session, "session_revoked")

	event := env.auditEvent(t, "session_revoked")
	if event.SessionID != session.ID || event.UserID != session.UserID {
		t.Errorf("session_revoked = %+v, want session %s for %s", event, session.ID, session.UserID)
	}
}
