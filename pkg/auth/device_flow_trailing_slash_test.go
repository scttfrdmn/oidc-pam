package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/scttfrdmn/oidc-pam/pkg/config"
)

func TestGetDeviceAuthorizationEndpointWithTrailingSlashIssuer(t *testing.T) {
	var discoveryPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "//") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/application/o/ssh-login/.well-known/openid-configuration" {
			discoveryPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"device_authorization_endpoint":"%s/application/o/device/"}`, "http://"+r.Host)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	provider := &OIDCProvider{
		Config: config.OIDCProvider{
			Name:   "authentik",
			Issuer: srv.URL + "/application/o/ssh-login/",
		},
		httpClient: srv.Client(),
	}

	got, err := provider.getDeviceAuthorizationEndpoint()
	if err != nil {
		t.Fatalf("getDeviceAuthorizationEndpoint failed: %v", err)
	}
	want := srv.URL + "/application/o/device/"
	if got != want {
		t.Fatalf("device endpoint = %q, want %q", got, want)
	}
	if discoveryPath != "/application/o/ssh-login/.well-known/openid-configuration" {
		t.Fatalf("discovery path = %q", discoveryPath)
	}
}

func TestGetDeviceAuthorizationEndpointFallbackWithTrailingSlashIssuer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	provider := &OIDCProvider{
		Config: config.OIDCProvider{
			Name:   "keycloak",
			Issuer: srv.URL + "/realms/myrealm/",
		},
		httpClient: srv.Client(),
	}

	got, err := provider.getDeviceAuthorizationEndpoint()
	if err != nil {
		t.Fatalf("getDeviceAuthorizationEndpoint failed: %v", err)
	}
	want := srv.URL + "/realms/myrealm/protocol/openid-connect/auth/device"
	if got != want {
		t.Fatalf("fallback endpoint = %q, want %q", got, want)
	}
}
