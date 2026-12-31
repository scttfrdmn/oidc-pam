package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/scttfrdmn/oidc-pam/pkg/config"
	"github.com/scttfrdmn/oidc-pam/pkg/security"
)

// refreshOutcomeBroker returns a broker holding one authorized session inside
// the refresh threshold, whose provider's token endpoint answers with handler.
func refreshOutcomeBroker(t *testing.T, handler http.HandlerFunc) (*Broker, *Session) {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	provider := &OIDCProvider{
		Name:         "test-provider",
		Config:       config.OIDCProvider{ClientID: "test-client", Scopes: []string{"openid"}},
		OAuth2Config: &oauth2.Config{Endpoint: oauth2.Endpoint{TokenURL: server.URL + "/token"}},
		httpClient:   server.Client(),
	}

	auditLogger, err := security.NewAuditLogger(config.AuditConfig{Enabled: false})
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	cfg := &config.Config{
		Authentication: config.AuthenticationConfig{
			TokenLifetime:    time.Hour,
			RefreshThreshold: 15 * time.Minute,
		},
	}
	tokenManager := newTestTokenManager(t)
	broker := &Broker{
		config:       cfg,
		sessions:     make(map[string]*Session),
		sessionMutex: sync.RWMutex{},
		policyEngine: newTestPolicyEngine(t, cfg),
		providers:    map[string]*OIDCProvider{"test-provider": provider},
		auditLogger:  auditLogger,
		tokenManager: tokenManager,
	}

	tokenID, err := tokenManager.StoreToken(&Token{
		AccessToken:  "old-access-token",
		RefreshToken: "old-refresh-token",
		ExpiresAt:    time.Now().Add(5 * time.Minute),
		Fingerprint:  "old-fingerprint",
	}, "test-user", "refresh-outcome")
	if err != nil {
		t.Fatalf("StoreToken: %v", err)
	}
	session := &Session{
		ID:               "refresh-outcome",
		UserID:           "test-user",
		Provider:         "test-provider",
		IsActive:         true,
		TokenFingerprint: "old-fingerprint",
		TokenID:          tokenID,
		CreatedAt:        time.Now(),
		ExpiresAt:        time.Now().Add(5 * time.Minute),
		LastAccessed:     time.Now(),
	}
	broker.setSession(session)
	return broker, session
}

// TestARefusedRefreshGrantEndsTheSession covers the definitive half of #306. A
// provider that answers invalid_grant has revoked the refresh token or let it
// lapse, so there is nothing left to keep the session alive with. Protocol
// version 1 says that is SESSION_EXPIRED with the session removed, which is also
// what a client needs to hear to start a new authenticate. Before #306 the broker
// answered REFRESH_FAILED, kept the session, and failed the same way on every
// later refresh until the session ran out.
func TestARefusedRefreshGrantEndsTheSession(t *testing.T) {
	broker, session := refreshOutcomeBroker(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Token is revoked <script>"}`))
	})

	resp, err := broker.RefreshSession(session.ID, session.UserID)
	if err != nil {
		t.Fatalf("RefreshSession: %v", err)
	}
	if resp.Success || resp.ErrorCode != "SESSION_EXPIRED" {
		t.Fatalf("response = success %v, error_code %q; want SESSION_EXPIRED", resp.Success, resp.ErrorCode)
	}
	if strings.Contains(resp.ErrorMessage, "revoked") || strings.Contains(resp.ErrorMessage, "<script>") {
		t.Errorf("error_message %q carries text the provider sent; it must be a fixed string", resp.ErrorMessage)
	}
	if broker.getSession(session.ID) != nil {
		t.Error("the session survived a refresh grant the provider refused")
	}
	if _, err := broker.tokenManager.GetToken(session.TokenID, session.UserID); err == nil {
		t.Error("the dead grant's tokens are still in the token store")
	}
}

// TestATransientRefreshFailureLeavesTheSessionAlone covers the other half. A
// provider that is down, or answers something that isn't a token response, might
// answer properly next time. The session has to come out of that exactly as it
// went in, so a short provider outage doesn't end every session that tried to
// refresh during it. The client is told SESSION_REFRESH_FAILED, which is an
// error rather than an expiry.
func TestATransientRefreshFailureLeavesTheSessionAlone(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"the provider is failing", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		}},
		{"the provider refuses for a reason that is not the grant", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broker, session := refreshOutcomeBroker(t, tc.handler)
			before := *session

			resp, err := broker.RefreshSession(session.ID, session.UserID)
			if err != nil {
				t.Fatalf("RefreshSession: %v", err)
			}
			if resp.Success || resp.ErrorCode != "SESSION_REFRESH_FAILED" {
				t.Fatalf("response = success %v, error_code %q; want SESSION_REFRESH_FAILED",
					resp.Success, resp.ErrorCode)
			}

			after := broker.getSession(session.ID)
			if after == nil {
				t.Fatal("a transient refresh failure ended the session")
			}
			if !after.ExpiresAt.Equal(before.ExpiresAt) || after.TokenID != before.TokenID ||
				after.TokenFingerprint != before.TokenFingerprint || !after.IsActive {
				t.Errorf("the session changed on a failed refresh:\nbefore %+v\nafter  %+v", before, *after)
			}
			if _, err := broker.tokenManager.GetToken(before.TokenID, before.UserID); err != nil {
				t.Errorf("the session's stored token is gone after a transient failure: %v", err)
			}
		})
	}
}

// TestARefreshWhoseProviderIsGoneIsNoProvider pins the third outcome: the session
// signed in through a provider the broker no longer has. Version 1 reuses
// NO_PROVIDER for it rather than the PROVIDER_NOT_FOUND this broker used to send.
func TestARefreshWhoseProviderIsGoneIsNoProvider(t *testing.T) {
	broker, session := refreshOutcomeBroker(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("the token endpoint was called for a provider that is not configured")
	})
	delete(broker.providers, "test-provider")

	resp, err := broker.RefreshSession(session.ID, session.UserID)
	if err != nil {
		t.Fatalf("RefreshSession: %v", err)
	}
	if resp.Success || resp.ErrorCode != "NO_PROVIDER" {
		t.Fatalf("response = success %v, error_code %q; want NO_PROVIDER", resp.Success, resp.ErrorCode)
	}
}
