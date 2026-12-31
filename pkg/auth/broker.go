package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/scttfrdmn/oidc-pam/pkg/config"
	oidcmetrics "github.com/scttfrdmn/oidc-pam/pkg/metrics"
	"github.com/scttfrdmn/oidc-pam/pkg/security"
	sshpkg "github.com/scttfrdmn/oidc-pam/pkg/ssh"
)

// Broker manages authentication requests and OIDC provider interactions
type Broker struct {
	config                *config.Config
	providers             map[string]*OIDCProvider
	tokenManager          *TokenManager
	policyEngine          *PolicyEngine
	auditLogger           *security.AuditLogger
	sessions              map[string]*Session
	sessionMutex          sync.RWMutex
	keyManager            *sshpkg.KeyManager
	authorizedKeysManager *sshpkg.AuthorizedKeysManager
	stopChan              chan struct{}
	wg                    sync.WaitGroup
	metrics               *oidcmetrics.Metrics // nil when metrics are disabled
	version               string               // build version, set via SetVersion; reported by Status
	startedAt             time.Time            // when Start ran; zero until then. Reported by Status

	// pollIntervalUnit is how much real time one second of a provider's
	// polling interval is worth. Zero means time.Second, which is what
	// production always uses; tests shrink it so a flow that must survive
	// several authorization_pending polls finishes in milliseconds instead of
	// the ~15 s that RFC 8628's 5 s floor would otherwise cost.
	pollIntervalUnit time.Duration

	// lookupLocalUID resolves a local account name to its uid, reporting whether the
	// account exists. Nil means the real getpwnam-backed lookup; tests substitute a
	// fixed passwd table so that the privileged-account guard can be exercised
	// without depending on the uids of whatever host runs the suite (#159).
	lookupLocalUID func(name string) (int, bool, error)
}

// pollUnit is the real-time duration of one second of a device flow's polling
// interval. See the pollIntervalUnit field.
func (b *Broker) pollUnit() time.Duration {
	if b.pollIntervalUnit <= 0 {
		return time.Second
	}
	return b.pollIntervalUnit
}

// SetMetrics attaches a Metrics instance to the broker and its policy engine.
// Call this after NewBroker and before Start.
func (b *Broker) SetMetrics(m *oidcmetrics.Metrics) {
	b.metrics = m
	b.policyEngine.SetMetrics(m)
}

// Session represents an active authentication session
type Session struct {
	ID       string
	UserID   string
	Email    string
	Groups   []string
	Provider string
	// LoginType is the kind of login this session was opened for ("ssh",
	// "console", "gui", or "" when the client could not classify it), as the PAM
	// client reports it. It is a client's claim and decides nothing: the broker
	// formats the device-flow instructions by it, and `oidc-admin sessions` and
	// the audit trail report it.
	LoginType        string
	DeviceID         string
	CreatedAt        time.Time
	ExpiresAt        time.Time
	LastAccessed     time.Time
	SourceIP         string
	UserAgent        string
	TokenFingerprint string
	// TokenID identifies this session's entry in the TokenManager, which holds
	// the access/refresh/ID tokens encrypted with AES-256-GCM. The tokens
	// themselves are deliberately NOT fields on Session: Session is passed
	// around, logged and copied, and a refresh token in it is a long-lived
	// credential sitting in plaintext in the broker's heap.
	TokenID       string
	SSHKeyID      string
	SSHPublicKey  string
	IsActive      bool
	RiskScore     int
	DeviceTrusted bool

	// MaxDuration is the longest this session may live, from CreatedAt, as the
	// policy that admitted it required. Zero means the policies set no limit and
	// token_lifetime alone bounds the session.
	//
	// (#212) It is stored on the session rather than looked up again on refresh
	// because a refresh must be bounded by the policy that admitted the login, and
	// re-deriving it would silently extend every live session when an operator
	// relaxed max_session_duration.
	MaxDuration time.Duration

	// RequireDeviceTrust records that a matching policy required a trusted device,
	// so the check can be made once the identity — and with it the amr claim
	// DeviceTrusted comes from — is actually known. Policy is evaluated before the
	// device flow starts, when it is not.
	RequireDeviceTrust bool

	Metadata map[string]interface{}

	// cancel is closed when a session that has not completed its device flow is
	// removed from the store, which is how the goroutine polling for that
	// authorization learns to stop. It is nil once the flow has completed, and nil on
	// a session built by anything other than Authenticate — a nil channel simply
	// never fires in the poll loop's select.
	//
	// (#163) Without it, a pending session and its polling goroutine had independent
	// lifetimes: revoking, sweeping or displacing the session left the goroutine
	// holding a live device code and polling the provider for it until the code's own
	// expiry, up to 24 hours later. A cap on how many pending logins the host holds
	// means nothing if the work each one costs outlives the accounting.
	cancel chan struct{}

	// outcome is set on the record a login leaves behind when its device flow ended
	// without authorizing anything, and nil on every live session. See endSession.
	outcome *sessionOutcome
}

// terminalSessionGrace is how long a login that ended without being authorized
// stays queryable. The wire contract requires that one poll after a terminal
// outcome gets the outcome (oauth2-pam docs/wire-protocol.md, #179), and two
// minutes is the length the reference broker uses. Clients are told not to rely on
// the exact figure, only on there being one.
const terminalSessionGrace = 2 * time.Minute

// sessionOutcome is why a login ended, as check_session reports it. Both fields
// go on the wire, so they carry a code from the contract's vocabulary and a fixed
// message — never an error string from the provider or the filesystem, whose
// detail belongs in the broker's log and audit trail.
type sessionOutcome struct {
	errorCode    string
	errorMessage string
}

// The outcomes a device flow can end with. The denials are decisions about the
// identity, reported with status "denied": refused at the provider, mapped to a
// different account, refused by policy, or a mapping that was refused. Running
// out of time is "expired", and anything else is an internal failure whose detail
// stays off the wire.
//
// The codes are protocol version 1's (oauth2-pam#149). The audit trail keeps the
// finer reason (GROUP_DENIED against GROUP_NOT_ALLOWED, say, which point at
// different config keys) and the wire carries it only in a fixed message, never
// in anything the provider sent.
var (
	outcomeAccessDenied = sessionOutcome{"ACCESS_DENIED",
		"the sign-in was declined at the identity provider"}
	outcomeIdentityMismatch = sessionOutcome{"IDENTITY_MISMATCH",
		"the identity that signed in does not match the requested account"}
	outcomeGroupDenied = sessionOutcome{"POLICY_DENIED",
		"the identity is not in a group this login requires"}
	outcomeGroupNotAllowed = sessionOutcome{"POLICY_DENIED",
		"the identity is in none of the groups or roles this host allows"}
	outcomePrivilegedAccount = sessionOutcome{"MAPPING_REFUSED",
		"an identity provider login may not become a privileged local account"}
	outcomeUsernameClaimMissing = sessionOutcome{"MAPPING_REFUSED",
		"the identity provider did not send the claim this host maps accounts from"}
	outcomeDeviceNotTrusted = sessionOutcome{"DEVICE_NOT_TRUSTED",
		"this login requires a hardware-backed sign-in method"}
	outcomeExpired = sessionOutcome{"SESSION_EXPIRED",
		"the device code expired before the sign-in was completed"}
	outcomeFailed = sessionOutcome{"AUTHENTICATION_FAILED",
		"authentication could not be completed; the broker's log has the detail"}
)

// isEnded reports whether s is the record of a login that ended without being
// authorized, rather than a session.
func (s *Session) isEnded() bool {
	return s.outcome != nil
}

// AuthRequest represents an authentication request
type AuthRequest struct {
	UserID     string
	SourceIP   string
	UserAgent  string
	TargetHost string
	LoginType  string // "ssh", "console", "gui"
	DeviceID   string
	SessionID  string
	// Provider is the provider the client asked for by name, or empty for the
	// broker's choice. See selectProvider.
	Provider  string
	Timestamp time.Time
	Metadata  map[string]interface{}
}

// AuthResponse represents the response to an authentication request
type AuthResponse struct {
	Success          bool
	UserID           string
	Email            string
	Groups           []string
	SessionID        string
	DeviceCode       string
	DeviceURL        string
	QRCode           string
	ExpiresAt        time.Time
	SSHPublicKey     string
	RequiresDevice   bool
	RequiresApproval bool
	ErrorCode        string
	ErrorMessage     string
	RiskScore        int
	Metadata         map[string]interface{}
}

// NewBroker creates a new authentication broker
func NewBroker(cfg *config.Config) (*Broker, error) {
	// Validate configuration
	if cfg == nil {
		return nil, fmt.Errorf("configuration cannot be nil")
	}

	// Validate server configuration
	if cfg.Server.SocketPath == "" {
		return nil, fmt.Errorf("socket path cannot be empty")
	}

	// Validate OIDC configuration
	if len(cfg.OIDC.Providers) == 0 {
		return nil, fmt.Errorf("at least one OIDC provider must be configured")
	}

	// Validate security configuration. The key must be a base64-encoded 32-byte
	// value (as produced by GenerateKey); it is used directly as the AES-256 key
	// with no passphrase stretching.
	if cfg.Security.TokenEncryptionKey == "" {
		return nil, fmt.Errorf("token encryption key is required for security")
	}
	if err := security.ValidateKeyString(cfg.Security.TokenEncryptionKey); err != nil {
		return nil, fmt.Errorf("invalid token_encryption_key: %w", err)
	}

	// Validate OIDC provider security
	for _, provider := range cfg.OIDC.Providers {
		// Check for required openid scope
		hasOpenIDScope := false
		for _, scope := range provider.Scopes {
			if scope == "openid" {
				hasOpenIDScope = true
				break
			}
		}
		if !hasOpenIDScope {
			return nil, fmt.Errorf("provider '%s' must include 'openid' scope", provider.Name)
		}

		// Check for HTTPS requirement (except localhost for testing)
		if provider.Issuer != "" && !strings.HasPrefix(provider.Issuer, "https://") &&
			!strings.HasPrefix(provider.Issuer, "http://localhost") &&
			!strings.HasPrefix(provider.Issuer, "http://127.0.0.1") &&
			!strings.HasPrefix(provider.Issuer, "mock://") {
			return nil, fmt.Errorf("provider '%s' issuer must use HTTPS for security", provider.Name)
		}
	}

	// Create token manager
	tokenManager, err := NewTokenManager(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create token manager: %w", err)
	}

	// Create policy engine
	policyEngine, err := NewPolicyEngine(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create policy engine: %w", err)
	}

	// Create audit logger
	auditLogger, err := security.NewAuditLogger(cfg.Audit)
	if err != nil {
		return nil, fmt.Errorf("failed to create audit logger: %w", err)
	}

	// Initialize OIDC providers
	providers := make(map[string]*OIDCProvider)
	for _, providerConfig := range cfg.OIDC.Providers {
		provider, err := NewOIDCProvider(providerConfig, cfg.Security)
		if err != nil {
			return nil, fmt.Errorf("failed to create OIDC provider '%s': %w", providerConfig.Name, err)
		}
		providers[providerConfig.Name] = provider
	}

	keyManager := sshpkg.NewKeyManager("/var/lib/oidc-pam/ssh-keys")
	authorizedKeysManager := sshpkg.NewAuthorizedKeysManager(sshpkg.DefaultLockDir)

	// (#171) An SSH key must not outlive the session it was issued for. Both
	// managers defaulted to 24 hours and neither was ever told otherwise, so a site
	// that had deliberately configured token_lifetime: 1h still handed out keys good
	// for a day — and the sweep meant to remove them measured against the same
	// hardcoded 24 hours.
	if lifetime := cfg.Authentication.TokenLifetime; lifetime > 0 {
		keyManager.SetExpiration(lifetime)
		authorizedKeysManager.SetKeyLifetime(lifetime)
	}

	broker := &Broker{
		config:                cfg,
		providers:             providers,
		tokenManager:          tokenManager,
		policyEngine:          policyEngine,
		auditLogger:           auditLogger,
		sessions:              make(map[string]*Session),
		keyManager:            keyManager,
		authorizedKeysManager: authorizedKeysManager,
		stopChan:              make(chan struct{}),
	}

	return broker, nil
}

// Start starts the broker services
func (b *Broker) Start(ctx context.Context) error {
	log.Info().Msg("Starting authentication broker services")

	b.startedAt = time.Now()

	// Start token manager
	if err := b.tokenManager.Start(ctx); err != nil {
		return fmt.Errorf("failed to start token manager: %w", err)
	}

	// Start audit logger
	if err := b.auditLogger.Start(ctx); err != nil {
		return fmt.Errorf("failed to start audit logger: %w", err)
	}

	// Revoke the keys of the sessions this broker lost when it last stopped (#171).
	b.reconcileIssuedKeys()

	// Start session cleanup goroutine
	b.wg.Add(1)
	go b.sessionCleanup(ctx)

	log.Info().Msg("Authentication broker services started successfully")
	return nil
}

// reconcileIssuedKeys revokes every key left over from a previous run of the
// broker.
//
// Sessions live only in memory. A broker that stops — a restart, a crash, a
// package upgrade — therefore forgets every key it issued, while the
// authorized_keys entries stay exactly where they are and keep authenticating.
// Nothing removed them: revocation is driven from the session that no longer
// exists, and the expiry sweep only ran for users who happened to have another
// session expire afterwards, so a user who never logged in again kept a working
// credential indefinitely (#171).
//
// The broker's own key store is the record of what it issued, and it does survive
// a restart, so it is the list to work from. Anything in it at startup belongs to
// no live session by definition.
func (b *Broker) reconcileIssuedKeys() {
	if b.keyManager == nil || b.authorizedKeysManager == nil {
		return
	}

	infos, unreadable, err := b.keyManager.ListKeyInfo()
	if err != nil {
		log.Error().Err(err).Msg("Failed to list stored SSH keys at startup; orphaned keys may remain authorized")
		return
	}
	if len(infos) == 0 && unreadable == 0 {
		return
	}

	// One pass per account, not per key: RemoveOIDCKeys clears every broker-issued
	// entry the account has, so a user with several orphans is handled once.
	//
	// The store is grouped first and nothing is deleted from it yet, because the order
	// of these two operations decides what a crash or a failure in the middle leaves
	// behind (#228). This used to delete every stored record in one loop and only then
	// remove the authorized_keys entries in a second: the store is the *only* record
	// naming which accounts hold broker-issued keys, so if the process died in between —
	// or if RemoveOIDCKeys failed, which the branch below already anticipates — the
	// entries stayed in authorized_keys with nothing left that would ever revoke them.
	// The next startup's reconcile has an empty store and does nothing;
	// sweepExpiredAuthorizedKeys only reaches accounts with a session expiring now, and
	// these keys belong to no session at all. A user who never logs in again keeps a
	// working credential forever, which is #171 again by a different route.
	//
	// So the entry goes first and the record that lets us find it again is deleted only
	// once it is gone. The reverse order can leave a live credential nobody can find;
	// this order can at worst leave a record of a key already removed, which the next
	// startup retries harmlessly.
	keyIDs := make(map[string][]string, len(infos))
	unattributed := make([]string, 0)
	for _, info := range infos {
		if info.Username == "" {
			// No account to remove an entry from. Deleting the record loses nothing:
			// there is nothing it could be reconciled against.
			unattributed = append(unattributed, info.KeyID)
			continue
		}
		keyIDs[info.Username] = append(keyIDs[info.Username], info.KeyID)
	}

	removedTotal := 0
	for username, ids := range keyIDs {
		removed, remErr := b.authorizedKeysManager.RemoveOIDCKeys(username)
		if remErr != nil {
			// Audited, not just logged: an entry that could not be removed is a
			// credential still granting access to a session nobody is tracking.
			log.Error().Err(remErr).Str("user_id", username).
				Msg("Failed to remove orphaned authorized_keys entries at startup")
			if b.auditLogger != nil {
				b.auditLogger.LogAuthEvent(security.AuditEvent{
					EventType:    "ssh_key_revocation_incomplete",
					UserID:       username,
					Success:      false,
					ErrorCode:    "ORPHANED_KEYS_NOT_REMOVED",
					ErrorMessage: remErr.Error(),
					Timestamp:    time.Now(),
				})
			}
			if b.metrics != nil {
				b.metrics.RecordSSHKeyOp("revoke", "failure")
			}
			// The records stay, deliberately: they are what the next startup needs to
			// know this account still has entries to remove.
			continue
		}
		removedTotal += removed
		if removed > 0 && b.metrics != nil {
			b.metrics.RecordSSHKeyOp("revoke", "success")
		}
		b.deleteStoredKeys(ids)
	}
	b.deleteStoredKeys(unattributed)

	log.Info().
		Int("stored_keys", len(infos)).
		Int("unreadable_stored_keys", unreadable).
		Int("accounts", len(keyIDs)).
		Int("authorized_keys_entries_removed", removedTotal).
		Msg("Reconciled SSH keys left over from a previous broker run")
}

// deleteStoredKeys drops key records from the broker's own store. It is called only
// once the authorized_keys entries those records stand for are gone, so that a
// failure never leaves an entry behind with no record naming the account that holds
// it (#228). A record that outlives its entry is harmless; an entry that outlives its
// record cannot be found again.
func (b *Broker) deleteStoredKeys(keyIDs []string) {
	for _, keyID := range keyIDs {
		if err := b.keyManager.DeleteKey(keyID); err != nil {
			log.Warn().Err(err).Str("key_id", keyID).
				Msg("Failed to delete an orphaned stored SSH key at startup")
		}
	}
}

// DroppedAuditEvents returns the cumulative count of audit events dropped by
// the audit logger.  Used to back the oidc_audit_events_dropped_total metric.
func (b *Broker) DroppedAuditEvents() int64 {
	return b.auditLogger.DroppedEvents()
}

// Stop stops the broker services
func (b *Broker) Stop() error {
	log.Info().Msg("Stopping authentication broker services")

	// Signal stop
	close(b.stopChan)

	// Wait for goroutines to finish
	b.wg.Wait()

	// Stop token manager
	if err := b.tokenManager.Stop(); err != nil {
		log.Error().Err(err).Msg("Error stopping token manager")
	}

	// Stop audit logger
	if err := b.auditLogger.Stop(); err != nil {
		log.Error().Err(err).Msg("Error stopping audit logger")
	}

	log.Info().Msg("Authentication broker services stopped")
	return nil
}

// denialEvent is the audit record for a login this broker refused.
//
// (#218) Every branch of Authenticate that answers with a failure records one, and
// records the same error_code it puts on the wire. A refusal used to be reported to
// the client and then forgotten: a user with a valid IdP account but no group
// membership could be denied on every host on the network and leave nothing behind
// to count, because sshd's log does not know which OIDC identity was refused. It is
// also what an operator debugging a policy lockout reads instead of reproducing the
// denial with debug logging on.
//
// The caller adds whatever else it knows — provider, risk, the policy that decided
// — before logging it.
func (b *Broker) denialEvent(req *AuthRequest, errorCode, reason string) security.AuditEvent {
	return security.AuditEvent{
		EventType:    "authentication_denied",
		UserID:       req.UserID,
		SourceIP:     req.SourceIP,
		UserAgent:    req.UserAgent,
		TargetHost:   req.TargetHost,
		DeviceID:     req.DeviceID,
		Success:      false,
		ErrorCode:    errorCode,
		ErrorMessage: reason,
		Metadata:     map[string]interface{}{"login_type": req.LoginType},
		Timestamp:    time.Now(),
	}
}

// auditCrossUserAttempt records an attempt to check, refresh or revoke a session
// that belongs to somebody else.
//
// (#218) The three verbs already refuse this, and refused it silently: a caller
// probing session IDs against another account got FORBIDDEN and left no trace at
// all, so the one thing here that is unambiguously an attack — nobody reaches
// another user's session ID by accident — was the least visible thing the broker
// did. The record names both accounts, since "who asked" and "whose session" are
// the two halves an investigation needs.
func (b *Broker) auditCrossUserAttempt(verb, sessionID, requestedBy, owner string) {
	log.Warn().
		Str("verb", verb).
		Str("session_id", sessionID).
		Str("requested_by", requestedBy).
		Msg("Refusing a session operation requested by someone other than the session's owner")

	b.auditLogger.LogAuthEvent(security.AuditEvent{
		EventType:    "session_access_denied",
		UserID:       requestedBy,
		SessionID:    sessionID,
		Success:      false,
		ErrorCode:    "FORBIDDEN",
		ErrorMessage: "session does not belong to requesting user",
		Metadata: map[string]interface{}{
			"request_type":  verb,
			"session_owner": owner,
		},
		Timestamp: time.Now(),
	})
}

// Authenticate handles authentication requests
func (b *Broker) Authenticate(req *AuthRequest) (*AuthResponse, error) {
	// Validate field lengths to prevent log flooding and memory exhaustion.
	if len(req.UserID) > 256 || len(req.SourceIP) > 45 ||
		len(req.TargetHost) > 253 || len(req.LoginType) > 16 {
		// Audited by length rather than by value: this branch exists to stop a
		// client flooding the log with megabyte fields, so writing them into the
		// audit trail would hand it the same amplification through another file.
		b.auditLogger.LogAuthEvent(security.AuditEvent{
			EventType:    "authentication_denied",
			Success:      false,
			ErrorCode:    "INVALID_REQUEST",
			ErrorMessage: "request field exceeds maximum length",
			Metadata: map[string]interface{}{
				"user_id_len":     len(req.UserID),
				"source_ip_len":   len(req.SourceIP),
				"target_host_len": len(req.TargetHost),
				"login_type_len":  len(req.LoginType),
			},
			Timestamp: time.Now(),
		})
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "INVALID_REQUEST",
			ErrorMessage: "request field exceeds maximum length",
		}, nil
	}

	log.Debug().
		Str("user_id", req.UserID).
		Str("source_ip", req.SourceIP).
		Str("target_host", req.TargetHost).
		Str("login_type", req.LoginType).
		Msg("Processing authentication request")

	// Check for existing session — atomically return valid sessions or remove expired ones.
	// Pass req.UserID so the helper rejects sessions belonging to other users (prevents hijacking).
	if session, valid := b.getAndRemoveIfExpiredSession(req.SessionID, req.UserID); valid {
		return b.createSuccessResponse(session), nil
	}

	// (#163) A login for an account this host does not have is refused here, before
	// policy, before the provider is contacted and before it can take a slot in the
	// pending-flow pool.
	if response := b.denyIfNoLocalAccount(req); response != nil {
		return response, nil
	}

	// Check per-user session limit. Only established sessions count towards it: see
	// countActiveUserSessions, and admitPendingSession for the cap that bounds the
	// logins still waiting to become sessions (#163).
	maxSessions := b.config.Authentication.MaxConcurrentSessions
	if maxSessions > 0 && b.countActiveUserSessions(req.UserID) >= maxSessions {
		log.Warn().
			Str("user_id", req.UserID).
			Int("max_sessions", maxSessions).
			Msg("Maximum concurrent sessions reached for user")
		// A capacity refusal is still a login that did not happen, and one an
		// operator has to be able to tell apart from a policy denial — this is the
		// host being full, not a decision about the identity.
		event := b.denialEvent(req, "SESSION_LIMIT_REACHED", "maximum concurrent sessions reached for this user")
		event.Metadata["max_sessions"] = maxSessions
		b.auditLogger.LogAuthEvent(event)
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_LIMIT_REACHED",
			ErrorMessage: "Maximum concurrent sessions reached",
		}, nil
	}

	// Select the provider before evaluating policy: a provider-scoped time or
	// geographic restriction cannot be applied without knowing which provider will
	// serve the login (#213). The client may name the provider, but policy is always
	// evaluated against the one that is selected and serves the login, never against
	// a name taken separately from the request, so a client cannot be judged by one
	// provider's restrictions and served by another. Selection depends on nothing in
	// the policy result, so the order is free.
	provider := b.selectProvider(req.Provider)
	if provider == nil {
		if req.Provider != "" {
			// One client asked for a provider this broker will not serve logins
			// from. Version 1 refuses it rather than quietly substituting the
			// default (#287): the client asked for a particular identity provider,
			// and a device flow against a different one is not what it asked for.
			log.Warn().
				Str("user_id", req.UserID).
				Str("provider", req.Provider).
				Msg("Requested provider is not configured for login; refusing the authentication request")
			b.auditLogger.LogAuthEvent(b.denialEvent(req, "NO_PROVIDER",
				"the requested provider is not configured for login"))
		} else {
			// Every login on the host fails this way, so the operator needs it in
			// the trail alongside the refusals it looks nothing like: no provider is
			// enabled_for_login, which is a configuration fault and not anything the
			// user did.
			log.Error().
				Str("user_id", req.UserID).
				Msg("No provider is enabled for login; refusing every authentication request")
			b.auditLogger.LogAuthEvent(b.denialEvent(req, "NO_PROVIDER",
				"no provider is enabled_for_login"))
		}
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "NO_PROVIDER",
			ErrorMessage: "No suitable authentication provider found",
		}, nil
	}

	// Apply policy checks
	policyResult, err := b.policyEngine.EvaluateRequest(req, provider.Name)
	if err != nil {
		return nil, fmt.Errorf("policy evaluation failed: %w", err)
	}

	if !policyResult.Allowed {
		if b.metrics != nil {
			b.metrics.RecordAuth("", "policy_denied", "POLICY_DENIED")
		}
		// (#218) The record carries the code the client was given, the reason the
		// engine gave, and the risk the decision was made on. The client is told
		// only "Access denied by policy" — deliberately, since the reason names
		// configuration — so this event is the only place the answer to "why was
		// this login refused" exists.
		event := b.denialEvent(req, "POLICY_DENIED", policyResult.Reason)
		event.Provider = provider.Name
		event.RiskScore = policyResult.RiskScore
		event.RiskFactors = policyResult.RiskFactors
		event.PolicyViolations = []string{policyResult.Reason}
		b.auditLogger.LogAuthEvent(event)

		log.Warn().
			Str("user_id", req.UserID).
			Str("reason", policyResult.Reason).
			Msg("Authentication denied by policy")

		return &AuthResponse{
			Success:      false,
			ErrorCode:    "POLICY_DENIED",
			ErrorMessage: "Access denied by policy",
		}, nil
	}

	// (#169) A network requirement that was configured and then not applied is an
	// event in its own right, not a detail of a successful login: the operator
	// asked for unknown_source_ip: allow, and this is the record of what that
	// admitted. Without it, "require_private_network is on" and "this login was
	// never checked against it" are indistinguishable in the audit trail.
	if waived, ok := policyResult.Metadata[MetadataSourceIPUnknown].(bool); ok && waived {
		b.auditLogger.LogAuthEvent(security.AuditEvent{
			EventType:    "network_requirement_waived",
			UserID:       req.UserID,
			TargetHost:   req.TargetHost,
			Success:      true,
			RiskScore:    policyResult.RiskScore,
			RiskFactors:  policyResult.RiskFactors,
			ErrorMessage: "login reported no source_ip; network requirements waived by unknown_source_ip: allow",
			Metadata:     map[string]interface{}{"login_type": req.LoginType},
			Timestamp:    time.Now(),
		})
	}

	// Create the pending session — always generate the session ID server-side; never
	// trust the client-supplied value to prevent session fixation/hijacking.
	//
	// (#163) The session is built and admitted *before* the provider is called, which
	// is the other half of the accounting fix. It used to be inserted after the device
	// authorization round trip and the host-wide cap checked after that, so a request
	// that was about to be refused had already cost an authenticated POST to the
	// provider's device endpoint with the broker's own client credentials, and had
	// briefly occupied a session slot on the way out. Admission now decides first and
	// the provider is only asked on behalf of a login that has somewhere to live.
	sessionID, err := generateSessionID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate session ID: %w", err)
	}
	createdAt := time.Now()
	session := &Session{
		ID:        sessionID,
		UserID:    req.UserID,
		Provider:  provider.Name,
		LoginType: req.LoginType,
		DeviceID:  req.DeviceID,
		CreatedAt: createdAt,
		// A pending session's expiry is the deadline on the *unfinished* login, not the
		// session lifetime it will get if it completes: pendingAuthLifetime is minutes,
		// and the real expiry — token_lifetime bounded by the policy's
		// max_session_duration (#212) — is computed by sessionExpiry when the flow
		// completes and the session becomes one.
		ExpiresAt:    createdAt.Add(b.pendingAuthLifetime()),
		MaxDuration:  policyResult.MaxDuration,
		LastAccessed: createdAt,
		SourceIP:     req.SourceIP,
		UserAgent:    req.UserAgent,
		// TokenFingerprint stays unset until there is a token to fingerprint (#219):
		// pollDeviceAuthorization fills it in from the granted token. What it briefly
		// held instead was the device code — the live credential for this very flow —
		// in a field documented and copied everywhere else as a safe hash.
		IsActive:           false,
		RequireDeviceTrust: policyResult.Metadata[MetadataRequireDeviceTrust] == true,
		RiskScore:          policyResult.RiskScore,
		Metadata:           req.Metadata,
		cancel:             make(chan struct{}),
	}

	if admission := b.admitPendingSession(session, createdAt); !admission.admitted {
		log.Warn().
			Str("user_id", req.UserID).
			Str("source_ip", req.SourceIP).
			Str("error_code", admission.errorCode).
			Int("pending_for_source", admission.perSource).
			Int("pending_on_host", admission.hostTotal).
			Msg("Refusing a login: too many authentications are already awaiting device approval")
		// The record names both counts, because they are two different incidents: one
		// account and address holding its whole budget of unfinished logins, against a
		// host whose pending-flow pool is full. Without it there is nothing to alert on
		// when a flood of logins nobody is completing starts refusing real ones, which
		// is the condition these caps exist to survive (#163).
		event := b.denialEvent(req, admission.errorCode, admission.reason)
		event.SessionID = session.ID
		event.Provider = provider.Name
		event.Metadata["pending_for_source"] = admission.perSource
		event.Metadata["pending_on_host"] = admission.hostTotal
		event.Metadata["max_pending_auths_per_source"] = b.maxPendingAuthsPerSource()
		event.Metadata["max_pending_auths_on_host"] = maxPendingAuthsOnHost
		b.auditLogger.LogAuthEvent(event)
		return &AuthResponse{
			Success:      false,
			ErrorCode:    admission.errorCode,
			ErrorMessage: admission.reason,
		}, nil
	}

	// Initiate device flow
	deviceFlow, err := provider.StartDeviceFlow(req)
	if err != nil {
		// The slot goes back immediately. A provider that is down or rate-limiting the
		// broker answers every login this way, and a pool full of flows that never
		// started would refuse the logins that come after it recovers.
		b.removeSession(session.ID)

		b.auditLogger.LogAuthEvent(security.AuditEvent{
			EventType:    "device_flow_failed",
			UserID:       req.UserID,
			SourceIP:     req.SourceIP,
			TargetHost:   req.TargetHost,
			Success:      false,
			ErrorMessage: err.Error(),
			Timestamp:    time.Now(),
		})

		return &AuthResponse{
			Success:      false,
			ErrorCode:    "DEVICE_FLOW_FAILED",
			ErrorMessage: sanitizeErrorForClient(err),
		}, nil
	}

	// Generate QR code for device flow. The art is optional, so a URL too long to
	// draw, or one that fails to encode, costs the login its QR code and nothing
	// else.
	qrCode, err := GenerateQRCode(deviceFlow.DeviceURL)
	if err != nil {
		log.Warn().Err(err).Msg("Failed to generate QR code; sending the device flow without one")
		qrCode = ""
	}

	// Start polling for device authorization in background
	b.wg.Add(1)
	// policyResult.RequiredGroups is the union of the global
	// authentication.require_groups and every matching per-resource policy's
	// require_groups. It has to be carried into the goroutine: the group check
	// happens when the flow completes, long after this function has returned, and
	// re-evaluating policy there would evaluate it against a different clock.
	go b.pollDeviceAuthorization(session, provider, deviceFlow, policyResult.RequiredGroups)

	// The user is told when the code stops working, which is the earlier of the two
	// deadlines — the provider's expires_in and this broker's own pending-flow window.
	// Reporting the provider's alone promised a window the broker would not honour.
	expiresAt := deviceFlow.ExpiresAt
	if session.ExpiresAt.Before(expiresAt) {
		expiresAt = session.ExpiresAt
	}

	return &AuthResponse{
		Success:        true,
		SessionID:      session.ID,
		DeviceCode:     deviceFlow.UserCode,
		DeviceURL:      deviceFlow.DeviceURL,
		QRCode:         qrCode,
		ExpiresAt:      expiresAt,
		RequiresDevice: true,
		RiskScore:      policyResult.RiskScore,
		Metadata: map[string]interface{}{
			"provider":         provider.Name,
			"polling_interval": deviceFlow.PollingInterval,
		},
	}, nil
}

// CheckSession checks the status of an authentication session.
// userID must match the session owner — cross-user session access is rejected.
func (b *Broker) CheckSession(sessionID, userID string) (*AuthResponse, error) {
	session := b.getSession(sessionID)
	if session == nil {
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_NOT_FOUND",
			ErrorMessage: "Session not found",
		}, nil
	}

	if session.UserID != userID {
		b.auditCrossUserAttempt("check_session", sessionID, userID, session.UserID)
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "FORBIDDEN",
			ErrorMessage: "session does not belong to requesting user",
		}, nil
	}

	// A login that ended says how, for as long as its record lasts. This is after
	// the ownership check on purpose: why somebody else's login failed is not the
	// caller's business.
	if session.isEnded() {
		return &AuthResponse{
			Success:      false,
			SessionID:    sessionID,
			ErrorCode:    session.outcome.errorCode,
			ErrorMessage: session.outcome.errorMessage,
		}, nil
	}

	if !session.IsActive {
		return &AuthResponse{
			Success:        true,
			SessionID:      sessionID,
			RequiresDevice: true,
			ExpiresAt:      session.ExpiresAt,
			Metadata: map[string]interface{}{
				"status": "pending",
			},
		}, nil
	}

	// Check if session has expired
	if session.ExpiresAt.Before(time.Now()) {
		b.withdrawSession(session, "session_expired")
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_EXPIRED",
			ErrorMessage: "Session has expired",
		}, nil
	}

	// Clone before mutation to avoid a data race: getSession returns the raw
	// pointer stored in the map, so writing to it without a lock races with
	// any concurrent reader that also holds that pointer.
	//
	// The store is conditional. If the session was revoked or swept between the
	// checks above and here, replaceSession refuses the write rather than putting
	// a revoked session back into the map (#217).
	updated := *session
	updated.LastAccessed = time.Now()
	if !b.replaceSession(session, &updated) {
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_NOT_FOUND",
			ErrorMessage: "Session not found",
		}, nil
	}

	// The response is built from the clone, not from the pointer that was read.
	// Reading `session` here handed the caller a last_accessed from before this
	// check, and would read whatever a future in-place mutation happened to leave
	// there (#215).
	return b.createSuccessResponse(&updated), nil
}

// RefreshSession refreshes an authentication session.
// userID must match the session owner — cross-user session refreshes are rejected.
func (b *Broker) RefreshSession(sessionID, userID string) (*AuthResponse, error) {
	session := b.getSession(sessionID)
	if session == nil {
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_NOT_FOUND",
			ErrorMessage: "Session not found",
		}, nil
	}

	if session.UserID != userID {
		b.auditCrossUserAttempt("refresh_session", sessionID, userID, session.UserID)
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "FORBIDDEN",
			ErrorMessage: "session does not belong to requesting user",
		}, nil
	}

	// (#215) A session that was never authorized is not refreshable, and this is
	// checked before anything else that could answer with a success response.
	//
	// A device-flow session is stored with IsActive: false and an ExpiresAt one
	// token lifetime out, and is only flipped active when the flow completes. Every
	// check this function used to make was satisfied by such a session, so the
	// "close to expiry" branch below returned createSuccessResponse for a login
	// nobody had approved — a `success: true` for an identity that had not
	// authenticated. CheckSession has always reported these as pending; refresh
	// reported them as authorized.
	if !session.IsActive {
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_NOT_ACTIVE",
			ErrorMessage: "session has not completed authentication",
		}, nil
	}

	// An expired session is not refreshed back to life. Without this, ExpiresAt in
	// the past made time.Until negative, the early return below was skipped, and
	// the session was renewed — so expiry bounded nothing for a client that kept
	// calling, and neither did max_session_duration.
	if session.ExpiresAt.Before(time.Now()) {
		b.withdrawSession(session, "session_expired")
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_EXPIRED",
			ErrorMessage: "Session has expired",
		}, nil
	}

	// (#212) The session may not outlive the max_session_duration of the policy that
	// admitted it. Once that point is reached the session ends; the user
	// re-authenticates, which is the moment policy — group membership, network
	// requirements, risk — is evaluated again from scratch.
	if session.MaxDuration > 0 && !time.Now().Before(session.CreatedAt.Add(session.MaxDuration)) {
		b.withdrawSession(session, "session_expired")
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_EXPIRED",
			ErrorMessage: "Session has reached its maximum duration and must be re-authenticated",
		}, nil
	}

	// (#215) Re-evaluate policy before extending. Policy used to be evaluated only
	// when a login started, so removing a user from a required group, tightening an
	// IP whitelist or adding a deny policy had no effect on a live session for as
	// long as its client kept refreshing — and the SSH key's expiry-time= is derived
	// from the same ExpiresAt, so the credential was extended too.
	if response := b.denyIfPolicyNoLongerAllows(session); response != nil {
		return response, nil
	}

	// Check if session is close to expiry
	if time.Until(session.ExpiresAt) > b.config.Authentication.RefreshThreshold {
		return b.createSuccessResponse(session), nil
	}

	// Exchange the refresh token. Protocol version 1 allows this as a broker's
	// own policy, and splits its failures by whether the session is over (#306,
	// oauth2-pam#149). A provider that is no longer configured is an error. A
	// grant that is gone, because there is no refresh token or the provider
	// refused it outright, ends the session: it is expired, removed, and its key
	// and tokens withdrawn. Anything that might clear on its own (an unreachable
	// provider, a reply that doesn't decode, a token that couldn't be stored)
	// leaves the session exactly as it was, to run out the life it already has.
	// A short provider outage must not end every session that refreshed during
	// it.
	//
	// The exchange can only extend the session or end it. Nothing it returns
	// changes the user, the groups or anything else the login was decided on.
	provider := b.providers[session.Provider]
	if provider == nil {
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "NO_PROVIDER",
			ErrorMessage: "the provider this session signed in with is no longer configured",
		}, nil
	}

	grantGone := func(reason string) *AuthResponse {
		log.Warn().
			Str("session_id", sessionID).
			Str("reason", reason).
			Msg("Ending a session whose refresh grant is gone")
		b.auditLogger.LogAuthEvent(security.AuditEvent{
			EventType:    "token_refresh_failed",
			UserID:       session.UserID,
			SessionID:    sessionID,
			Provider:     session.Provider,
			Success:      false,
			ErrorCode:    "SESSION_EXPIRED",
			ErrorMessage: reason,
			Timestamp:    time.Now(),
		})
		b.withdrawSession(session, "session_expired")
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_EXPIRED",
			ErrorMessage: "the session can no longer be refreshed and must be re-authenticated",
		}
	}

	if session.TokenID == "" {
		return grantGone("the session has no stored token to refresh"), nil
	}

	// The refresh token lives encrypted in the token store; decrypt it only for
	// the duration of this call rather than keeping a copy on the session. The
	// account is named so the store refuses a token ID that does not belong to
	// this session's user (#233) rather than handing over whatever the ID points
	// at.
	storedToken, err := b.tokenManager.GetToken(session.TokenID, session.UserID)
	if err != nil {
		return grantGone("the session's stored token is no longer usable: " + err.Error()), nil
	}
	if storedToken.RefreshToken == "" {
		return grantGone("the provider issued no refresh token for this session"), nil
	}

	refreshCtx, refreshCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer refreshCancel()

	newToken, err := provider.RefreshToken(refreshCtx, storedToken.RefreshToken)
	if errors.Is(err, ErrInvalidGrant) {
		return grantGone("the provider refused the refresh token: " + err.Error()), nil
	}
	if err != nil {
		b.auditLogger.LogAuthEvent(security.AuditEvent{
			EventType:    "token_refresh_failed",
			UserID:       session.UserID,
			SessionID:    sessionID,
			Provider:     session.Provider,
			Success:      false,
			ErrorCode:    "SESSION_REFRESH_FAILED",
			ErrorMessage: err.Error(),
			Timestamp:    time.Now(),
		})

		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_REFRESH_FAILED",
			ErrorMessage: "the provider could not refresh the session; it is unchanged",
		}, nil
	}

	// Store the refreshed token and point the session at it. The previous entry
	// is revoked afterwards: a rotated refresh token is no longer usable, and
	// leaving it in the store would keep dead credential material in memory.
	newTokenID, err := b.tokenManager.StoreToken(newToken, session.UserID, sessionID)
	if err != nil {
		log.Error().
			Err(err).
			Str("session_id", sessionID).
			Msg("Failed to store refreshed token")
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_REFRESH_FAILED",
			ErrorMessage: "the refreshed token could not be stored; the session is unchanged",
		}, nil
	}

	previousTokenID := session.TokenID

	// Clone before mutation, and store conditionally. Writing through the stored
	// pointer raced every concurrent reader holding it, and an unconditional store
	// would resurrect a session revoked while the provider round-trip above was in
	// flight — the refresh takes up to 30 seconds, which is ample (#217).
	now := time.Now()
	updated := *session
	updated.TokenFingerprint = newToken.Fingerprint
	updated.TokenID = newTokenID
	updated.ExpiresAt = b.sessionExpiry(session.CreatedAt, now, session.MaxDuration)
	updated.LastAccessed = now

	if !b.replaceSession(session, &updated) {
		// The session went away or was replaced while the provider was being called.
		// The token that was just stored belongs to a session that no longer exists,
		// so it is revoked rather than left in the store as usable credential
		// material for a session nobody can reach.
		if err := b.tokenManager.RevokeToken(newTokenID); err != nil {
			log.Warn().
				Err(err).
				Str("session_id", sessionID).
				Msg("Could not revoke the token stored for a session that was revoked mid-refresh")
		}
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "SESSION_NOT_FOUND",
			ErrorMessage: "Session not found",
		}, nil
	}
	session = &updated

	if previousTokenID != "" && previousTokenID != newTokenID {
		if err := b.tokenManager.RevokeToken(previousTokenID); err != nil {
			log.Debug().
				Err(err).
				Str("session_id", sessionID).
				Msg("Could not revoke the pre-refresh token")
		}
	}

	b.auditLogger.LogAuthEvent(security.AuditEvent{
		EventType: "token_refreshed",
		UserID:    session.UserID,
		SessionID: sessionID,
		Success:   true,
		Timestamp: time.Now(),
	})

	return b.createSuccessResponse(session), nil
}

// denyIfPolicyNoLongerAllows re-runs policy against a live session and returns a
// denial response if the session would not be admitted today. It returns nil when
// the session may continue.
//
// (#215) Policy used to be evaluated exactly once, when a login started. Every
// control an operator can change afterwards — group membership, ip_whitelist,
// allowed_hours, a country list, a risk denial — therefore had no effect on a
// session already running, and a client that kept refreshing kept the session and
// its SSH key alive indefinitely. Revocation worked only by an operator finding and
// revoking the session by hand.
//
// The request is reconstructed from what the session recorded at login, because
// that is what the broker knows: the same account, source address, device and
// login type. What has changed since is the configuration, and that is the point.
func (b *Broker) denyIfPolicyNoLongerAllows(session *Session) *AuthResponse {
	if b.policyEngine == nil {
		// NewBroker always builds an engine, so this is unreachable in a running
		// broker. It is still a denial rather than a pass: "there is nothing to
		// check against" and "the checks passed" are different answers, and only
		// one of them is safe to give a caller asking to extend live access.
		log.Error().
			Str("session_id", session.ID).
			Msg("Refresh requested on a broker with no policy engine; refusing")
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "POLICY_DENIED",
			ErrorMessage: "Access denied by policy",
		}
	}

	req := &AuthRequest{
		UserID:    session.UserID,
		SourceIP:  session.SourceIP,
		UserAgent: session.UserAgent,
		LoginType: session.LoginType,
		DeviceID:  session.DeviceID,
		SessionID: session.ID,
		Timestamp: time.Now(),
		Metadata:  session.Metadata,
	}

	policyResult, err := b.policyEngine.EvaluateRequest(req, session.Provider)
	if err != nil {
		// A policy engine that cannot answer is not permission to continue.
		log.Error().
			Err(err).
			Str("session_id", session.ID).
			Msg("Could not re-evaluate policy for a session being refreshed; refusing the refresh")
		return &AuthResponse{
			Success:      false,
			ErrorCode:    "POLICY_DENIED",
			ErrorMessage: "Access denied by policy",
		}
	}

	denial := ""
	switch {
	case !policyResult.Allowed:
		denial = policyResult.Reason
	default:
		// Group membership is checked against the groups the identity had at login:
		// re-reading them would need a fresh token exchange, which is what the next
		// login does. A group *requirement* added since the login is enforced here
		// and now, which is the case an operator tightening access is relying on.
		if err := b.verifyRequiredGroups(policyResult.RequiredGroups, session.Groups); err != nil {
			denial = err.Error()
		}
	}
	if denial == "" {
		return nil
	}

	b.auditLogger.LogAuthEvent(security.AuditEvent{
		EventType:    "session_refresh_denied",
		UserID:       session.UserID,
		SessionID:    session.ID,
		SourceIP:     session.SourceIP,
		Success:      false,
		ErrorCode:    "POLICY_DENIED",
		ErrorMessage: denial,
		RiskScore:    policyResult.RiskScore,
		RiskFactors:  policyResult.RiskFactors,
		Timestamp:    time.Now(),
	})
	log.Warn().
		Str("user_id", session.UserID).
		Str("session_id", session.ID).
		Str("reason", denial).
		Msg("Refusing to refresh a session that policy no longer allows")

	// The session is dropped, not merely refused a renewal: policy says this
	// identity may not have this access, and leaving the session live until its own
	// expiry would leave the SSH key installed for that whole window.
	b.withdrawSession(session, "")

	return &AuthResponse{
		Success:      false,
		ErrorCode:    "POLICY_DENIED",
		ErrorMessage: "Access denied by policy",
	}
}

// ErrSessionNotFound and ErrSessionForbidden are why RevokeSession refused, for
// the IPC layer to answer with the codes the wire contract gives them:
// SESSION_NOT_FOUND and FORBIDDEN, the same answers check_session gives for the
// same two conditions (#231).
var (
	ErrSessionNotFound  = errors.New("session not found")
	ErrSessionForbidden = errors.New("session does not belong to requesting user")
)

// RevokeSession ends a session at its owner's request — the PAM module sends it
// when the login closes (#231) — and withdraws what the session was granted.
// userID must match the session owner; cross-user revocation is refused and
// audited.
func (b *Broker) RevokeSession(sessionID, userID string) error {
	session := b.getSession(sessionID)
	if session == nil {
		return ErrSessionNotFound
	}

	if session.UserID != userID {
		b.auditCrossUserAttempt("revoke_session", sessionID, userID, session.UserID)
		return ErrSessionForbidden
	}

	// withdrawSession takes the session out of the store before it touches the key,
	// so nothing can extend it while it is being withdrawn (#307). This used to
	// revoke the key first and remove the session last.
	b.withdrawSession(session, "session_revoked")

	return nil
}

// Helper methods

// getSession returns the stored session, or nil if there is none. The record of
// an ended login counts as none once its grace period is over, whether or not the
// sweep has got to it yet: the sweep runs every five minutes, and the grace period
// is not meant to be anything up to seven.
func (b *Broker) getSession(sessionID string) *Session {
	b.sessionMutex.RLock()
	defer b.sessionMutex.RUnlock()
	session := b.sessions[sessionID]
	if session != nil && session.isEnded() && !time.Now().Before(session.ExpiresAt) {
		return nil
	}
	return session
}

// endSession replaces a pending login that has just failed with the record of
// how it failed, so that the client still polling for it learns the outcome
// instead of SESSION_NOT_FOUND. The record lives for terminalSessionGrace and is
// then swept like any other expired session.
//
// (#179) Deleting the session outright was how every failure used to end, which
// turned every denial into "not found" — indistinguishable on the wire from a
// broker restart, and from a session that never existed.
//
// The record is built fresh rather than cloned. It carries who and where, which is
// what ownership checks and the session listing read, and nothing that could be
// mistaken for a credential: no token ID, no key, no identity the provider
// asserted.
//
// The store is conditional on the pointer, as in replaceSession. A login that was
// revoked or displaced while its flow ran is already gone, and is not brought back
// as a record of a failure.
func (b *Broker) endSession(session *Session, outcome sessionOutcome) {
	now := time.Now()
	ended := &Session{
		ID:           session.ID,
		UserID:       session.UserID,
		Provider:     session.Provider,
		LoginType:    session.LoginType,
		SourceIP:     session.SourceIP,
		CreatedAt:    session.CreatedAt,
		ExpiresAt:    now.Add(terminalSessionGrace),
		LastAccessed: now,
		outcome:      &outcome,
	}

	b.sessionMutex.Lock()
	defer b.sessionMutex.Unlock()
	if b.sessions[session.ID] != session {
		return
	}
	b.sessions[session.ID] = ended
	// The flow's own goroutine is the caller and is about to return, so closing
	// the channel tells nobody anything; it is closed anyway so that this path
	// releases a pending session exactly as removeSession does.
	stopPendingFlow(session)
}

// getAndRemoveIfExpiredSession atomically checks a session and removes it if it
// is expired or inactive. Returns (session, true) only if the session is valid,
// active, and owned by userID. Returns (nil, false) if the session doesn't
// exist, belongs to a different user, or was expired/inactive (and is removed).
func (b *Broker) getAndRemoveIfExpiredSession(sessionID, userID string) (*Session, bool) {
	b.sessionMutex.Lock()
	defer b.sessionMutex.Unlock()
	session, ok := b.sessions[sessionID]
	if !ok {
		return nil, false
	}
	// Reject sessions belonging to a different user (prevents cross-user session hijacking).
	if session.UserID != userID {
		return nil, false
	}
	if session.IsActive && session.ExpiresAt.After(time.Now()) {
		return session, true // valid — do not remove
	}
	delete(b.sessions, sessionID) // expired/inactive — remove atomically
	stopPendingFlow(session)      // an unfinished flow's goroutine goes with it (#163)
	return nil, false
}

func (b *Broker) setSession(session *Session) {
	b.sessionMutex.Lock()
	defer b.sessionMutex.Unlock()
	b.sessions[session.ID] = session
}

// replaceSession stores updated only if sessionID still maps to the exact session
// that was read, and reports whether it did.
//
// (#217) Pointer identity is the comparison, deliberately. Every path that
// invalidates a session either deletes it from the map — RevokeSession,
// removeSession, expireSessions — or replaces it with a fresh copy, because no
// path mutates a stored session in place any more. So "the pointer I read is still
// the pointer stored" is exactly "nothing has happened to this session since I
// read it", which is the condition a read-modify-write needs and which re-reading
// the fields cannot establish.
//
// The device-flow completion path is why this exists. It read the session when the
// login started, worked for up to the whole device-flow lifetime, and then wrote
// IsActive: true unconditionally — so a session an operator had revoked, or one the
// sweep had expired, came back as a fully active session, and the SSH key was
// installed for it. Last writer won, and the late writer was the one asserting
// authorization.
func (b *Broker) replaceSession(previous, updated *Session) bool {
	b.sessionMutex.Lock()
	defer b.sessionMutex.Unlock()
	if b.sessions[updated.ID] != previous {
		return false
	}
	b.sessions[updated.ID] = updated
	return true
}

// sessionExpiry is when a session created at createdAt and being (re)issued at now
// must expire.
//
// It is the earlier of one token lifetime from now and maxDuration from the
// session's creation. The second term is what makes max_session_duration a limit
// rather than a suggestion (#212): without it a client that keeps refreshing
// extends a session forever, so a 30-minute cap on a sudo policy bounded nothing,
// and neither did the removal of a user from a group — the session simply never
// reached an expiry at which the removal could take effect.
//
// A zero maxDuration means the policies set no limit.
func (b *Broker) sessionExpiry(createdAt, now time.Time, maxDuration time.Duration) time.Time {
	expiry := now.Add(b.config.Authentication.TokenLifetime)
	if maxDuration <= 0 {
		return expiry
	}
	if hardLimit := createdAt.Add(maxDuration); hardLimit.Before(expiry) {
		return hardLimit
	}
	return expiry
}

func (b *Broker) removeSession(sessionID string) bool {
	b.sessionMutex.Lock()
	defer b.sessionMutex.Unlock()
	session, ok := b.sessions[sessionID]
	if !ok {
		return false
	}
	if session.IsActive && b.metrics != nil {
		b.metrics.ActiveSessions.Dec()
	}
	delete(b.sessions, sessionID)
	stopPendingFlow(session)
	return true
}

// withdrawSession ends an authorized session and withdraws what it was granted:
// the session goes from the store first, so nothing can extend it in the
// meantime, and then its SSH key leaves authorized_keys and its tokens leave the
// token store. event, if not empty, is the audit event recorded for it; a caller
// that has already audited why the session ended passes "".
//
// (#307) removeSession alone was how CheckSession and RefreshSession ended an
// expired session, and how a refresh refused by policy ended a live one. Once out
// of the map, the session was out of reach of the expiry sweep too, so its key
// stayed until the broker restarted and its tokens until their own expiry. For a
// policy refusal that meant the user kept their SSH access until the key's
// expiry-time=: the session disappeared without the revocation its disappearing
// implied.
func (b *Broker) withdrawSession(session *Session, event string) {
	// Whoever removes the session withdraws it, once. Two requests that both found
	// it — a logout racing the expiry check, say — would otherwise both revoke the
	// key and both audit the session's end.
	if !b.removeSession(session.ID) {
		return
	}

	if session.SSHKeyID != "" {
		if err := b.revokeSSHKey(session); err != nil {
			log.Error().
				Err(err).
				Str("session_id", session.ID).
				Str("ssh_key_id", session.SSHKeyID).
				Msg("Failed to revoke SSH key for an ended session")
		}
	}

	if b.tokenManager != nil {
		if err := b.tokenManager.RevokeSessionTokens(session.ID); err != nil {
			log.Error().
				Err(err).
				Str("session_id", session.ID).
				Msg("Failed to revoke stored tokens for an ended session")
		}
	}

	if event != "" && b.auditLogger != nil {
		b.auditLogger.LogAuthEvent(security.AuditEvent{
			EventType: event,
			UserID:    session.UserID,
			SessionID: session.ID,
			SourceIP:  session.SourceIP,
			Provider:  session.Provider,
			Success:   true,
			Timestamp: time.Now(),
		})
	}
}

// stopPendingFlow releases the goroutine polling for a pending session's device
// authorization. Callers pass the value they have just deleted from the store, and
// only that value, so the channel is closed exactly once: a Session pointer is
// reachable under one key, and a key is deleted once (#163).
func stopPendingFlow(session *Session) {
	if session != nil && session.cancel != nil {
		close(session.cancel)
	}
}

// countActiveUserSessions returns the number of established sessions for the given
// user — logins that completed their device flow.
//
// (#163) It used to count pending ones too, and that is the whole of the reported
// denial of service. An authenticate request names the account it wants, and sshd
// runs the PAM stack for whatever username a client offers before anything about
// that client has been authenticated, so ten abandoned connection attempts against
// one account filled that account's max_concurrent_sessions with logins nobody had
// approved. The eleventh — the real one — was refused TOO_MANY_SESSIONS (now SESSION_LIMIT_REACHED) for as long
// as the device codes lived. The cap is a bound on how much access one identity may
// hold at once, so what belongs in it is access that was granted.
func (b *Broker) countActiveUserSessions(userID string) int {
	b.sessionMutex.RLock()
	defer b.sessionMutex.RUnlock()

	count := 0
	for _, session := range b.sessions {
		if session.UserID == userID && session.IsActive {
			count++
		}
	}
	return count
}

// Bounds on the logins that have started a device flow and not finished one. They
// are the accounting #163 is about: a pending login is work and memory the host has
// committed on behalf of a client that has not authenticated at all, and until it
// completes there is nothing about it that identifies anybody.
const (
	// maxPendingAuthsOnHost is the host-wide ceiling. It bounds the sessions, the
	// polling goroutines and the provider traffic that unfinished logins cost.
	//
	// Reaching it does not refuse the login that arrives next: see
	// admitPendingSession, which displaces a pending flow from whichever (account,
	// source) pair holds the most. A hard refusal here is the second half of #163 —
	// a hundred unfinished logins across ten invented usernames made every login on
	// the host answer RATE_LIMITED.
	maxPendingAuthsOnHost = 100

	// defaultMaxPendingAuthsPerSource is how many unfinished logins one account may
	// have in flight from one address. It is deliberately larger than one: a user
	// opening several terminals at once starts a device flow per login, and each one
	// holds its slot until the user approves it or the window closes.
	defaultMaxPendingAuthsPerSource = 5

	// hardMaxPendingAuthsPerSource is the ceiling on the configured value. A per-source
	// cap at or above the host-wide pool is not a cap: one pair could fill the pool on
	// its own, and the sharing rule that keeps the pool from becoming a lockout has
	// nothing left to redistribute.
	hardMaxPendingAuthsPerSource = 32

	// The window an unfinished login may hold its slot for, and the bounds on the
	// configured value. Fifteen minutes is already generous: the PAM module gives up
	// after 90 seconds, so anything still pending after that is a login nobody is
	// waiting for. The upper bound matters because the provider's own expires_in — the
	// clock this used to run on — may be up to 24 hours (maxDeviceCodeExpiry), and the
	// lower one because a window shorter than the walk to fetch a phone refuses
	// legitimate logins.
	defaultPendingAuthLifetime = 15 * time.Minute
	minPendingAuthLifetime     = time.Minute
	hardMaxPendingAuthLifetime = time.Hour
)

// maxPendingAuthsPerSource is the configured per-(account, source) cap, bounded at
// both ends.
//
// Zero means the default rather than "no limit", and an oversized value saturates
// instead of being honoured — the same fail-open clampToInt32 exists for in the IPC
// limiter, where an unbounded int narrowed to int32 turned a very large configured
// cap into no cap at all. This cap is what stops a client that has not authenticated
// from taking somebody else's login capacity, so it has no off switch.
func (b *Broker) maxPendingAuthsPerSource() int {
	configured := 0
	if b.config != nil {
		configured = b.config.Authentication.MaxPendingAuthsPerSource
	}
	switch {
	case configured <= 0:
		return defaultMaxPendingAuthsPerSource
	case configured > hardMaxPendingAuthsPerSource:
		return hardMaxPendingAuthsPerSource
	default:
		return configured
	}
}

// pendingAuthLifetime is how long an unfinished login may hold its slot, bounded at
// both ends for the reasons on the constants above.
func (b *Broker) pendingAuthLifetime() time.Duration {
	configured := time.Duration(0)
	if b.config != nil {
		configured = b.config.Authentication.PendingAuthLifetime
	}
	switch {
	case configured <= 0:
		return defaultPendingAuthLifetime
	case configured < minPendingAuthLifetime:
		return minPendingAuthLifetime
	case configured > hardMaxPendingAuthLifetime:
		return hardMaxPendingAuthLifetime
	default:
		return configured
	}
}

// pendingSourceKey identifies the budget an unfinished login is charged against: the
// account it names, together with the address it came from.
//
// (#163) The account on its own is what made the old accounting usable as a weapon.
// It is the one field of an authenticate request a remote client chooses freely —
// sshd runs the PAM stack for whatever username it is offered, before anything about
// the connection has been authenticated — so any cap keyed on it alone can be filled
// on somebody else's behalf. The source address is not chosen: it is where the TCP
// connection came from, and the PAM module fills it in from PAM_RHOST rather than
// from anything the client sends. Keyed on the pair, an attacker can exhaust the
// budget of (victim, attacker's own address) and nothing else, while the victim's own
// logins draw on a different budget.
//
// A login with no source address — the console, or a PAM_RHOST that is a hostname
// (#169) — shares one budget per account. Those cannot be produced remotely, which is
// what makes sharing acceptable here.
func pendingSourceKey(userID, sourceIP string) string {
	// NUL cannot appear in either half, so the two fields cannot be confused for one
	// another however they are spelled.
	return userID + "\x00" + sourceIP
}

// pendingAdmission is what admitPendingSession decided, and why.
type pendingAdmission struct {
	admitted  bool
	errorCode string
	reason    string
	perSource int    // unfinished logins already held by this (account, source) pair
	hostTotal int    // unfinished logins already held by the host
	displaced string // session ID dropped to make room, empty if none
}

// admitPendingSession stores a session for a login whose device flow has not started
// yet, if the (account, source) pair and the host have room for another one, and
// reports what it decided.
//
// Counting and inserting happen under one write lock because "there is room" is only
// true at the instant it is observed. The check and the insert used to sit either side
// of a device-authorization round trip, so every request that arrived during one
// passed the same check.
//
// An entry whose deadline has passed is not counted. It will go when its own polling
// goroutine reaches the same deadline, or at the next sweep, and until then a cap that
// counted it would refuse logins on behalf of one that is already over — the sweep
// runs every five minutes, so that is five minutes of refusals owed to nothing.
//
// When the host-wide pool is full the request is not refused outright: the oldest
// pending flow of whichever pair holds the most is displaced to make room, and only a
// pair that holds strictly more than the requester can be displaced. That is what
// stops the pool being the denial of service it exists to prevent. A client holding
// unfinished logins for a hundred different accounts cannot refuse the hundred-and-
// first login, because a pair holding none always displaces a pair holding several;
// and it cannot protect its own by hoarding, because holding the most is exactly what
// selects it. It is the argument the rate limiter's bucket eviction rests on
// (maxTrackedAccounts): spending the budget requires being the biggest holder of it,
// which is what makes you the one who pays.
func (b *Broker) admitPendingSession(session *Session, now time.Time) pendingAdmission {
	key := pendingSourceKey(session.UserID, session.SourceIP)
	perSourceCap := b.maxPendingAuthsPerSource()

	b.sessionMutex.Lock()
	defer b.sessionMutex.Unlock()

	counts := make(map[string]int)
	oldest := make(map[string]*Session)
	hostTotal := 0
	for _, s := range b.sessions {
		// The record of an ended login holds no flow, so it holds no slot either.
		// Counting it let every failure occupy a share of the pool for the length of
		// the grace period, which is a cap a client could fill by failing on purpose.
		if s.IsActive || s.isEnded() {
			continue
		}
		if !s.ExpiresAt.IsZero() && !s.ExpiresAt.After(now) {
			continue
		}
		k := pendingSourceKey(s.UserID, s.SourceIP)
		counts[k]++
		hostTotal++
		if prev, seen := oldest[k]; !seen || s.CreatedAt.Before(prev.CreatedAt) {
			oldest[k] = s
		}
	}

	mine := counts[key]
	if mine >= perSourceCap {
		return pendingAdmission{
			errorCode: "SOURCE_AUTH_LIMIT_REACHED",
			reason: "too many authentications from this address are already awaiting device " +
				"approval for this account; complete or abandon one and try again",
			perSource: mine,
			hostTotal: hostTotal,
		}
	}

	admission := pendingAdmission{admitted: true, perSource: mine, hostTotal: hostTotal}

	if hostTotal >= maxPendingAuthsOnHost {
		displaced := pendingToDisplace(counts, oldest, mine)
		if displaced == nil {
			// Nobody holds more than this requester does, so there is no share to
			// redistribute and the pool really is full of logins with as good a claim as
			// this one. Refusing is the only answer left, and it cannot be provoked by a
			// client holding pending flows under other keys.
			return pendingAdmission{
				errorCode: "AUTH_LIMIT_REACHED",
				reason:    "too many pending device authorization flows on this host; try again shortly",
				perSource: mine,
				hostTotal: hostTotal,
			}
		}
		delete(b.sessions, displaced.ID)
		stopPendingFlow(displaced)
		admission.displaced = displaced.ID
		log.Warn().
			Str("displaced_session_id", displaced.ID).
			Str("displaced_user_id", displaced.UserID).
			Str("displaced_source_ip", displaced.SourceIP).
			Int("pending_on_host", hostTotal).
			Msg("Pending device authorization pool is full; displaced the oldest flow of its " +
				"largest holder to admit another login")
	}

	b.sessions[session.ID] = session
	return admission
}

// pendingToDisplace picks the pending session to drop when the host-wide pool is
// full: the oldest one belonging to whichever (account, source) pair holds the most,
// and only if that pair holds strictly more than the requester's `mine`. It returns
// nil when no pair does, which is the caller's signal to refuse instead. Callers hold
// the session lock.
func pendingToDisplace(counts map[string]int, oldest map[string]*Session, mine int) *Session {
	var pick *Session
	pickCount := 0

	for key, count := range counts {
		if count <= mine {
			continue
		}
		candidate := oldest[key]
		if candidate == nil {
			continue
		}
		switch {
		case pick == nil, count > pickCount, count == pickCount && candidate.CreatedAt.Before(pick.CreatedAt):
			pick, pickCount = candidate, count
		}
	}

	return pick
}

// denyIfNoLocalAccount refuses a login for an account this host does not have, and
// returns nil when the login may proceed.
//
// (#163) Nothing checked that the requested account exists until the device flow had
// already completed, by which point the broker had spent an authenticated POST to the
// provider's device endpoint with its own client credentials and given the login a
// slot in the pending-flow pool. sshd runs its PAM stack for whatever username it is
// offered — deliberately, so that a valid and an invalid user cost the same time — so
// every ssh scanner on the internet was starting device authorizations against the
// site's identity provider from an unauthenticated connection, and could fill the
// host's pending pool with names that belong to nobody.
//
// Nothing is lost by refusing early: sshd needs a passwd entry for the account once
// the stack returns, and verifyIdentityBinding resolves the same account again when
// the flow completes, so such a login could never have succeeded. What changes is only
// what it costs to ask.
//
// A lookup that *fails* is not read as "no such account". That is not something this
// gate knows, and refusing every login on the host while NSS is briefly unavailable is
// the same denial of service by another route. The privileged-account guard on the
// completion path is the one that fails closed on an unreadable passwd file (#159);
// this one exists to make a doomed login cheap, not to decide anything.
//
// The cost is an enumeration oracle that did not exist before: a remote client can
// tell a real local account from an invented one by whether it is offered a device
// code. That is the deliberate trade — local usernames on a host that federates its
// logins are rarely secret, and are usually derivable from the addresses the IdP
// publishes, whereas an unauthenticated client spending a site's IdP quota is the
// issue being fixed. Operators who need the old behaviour set
// authentication.require_local_account: false.
func (b *Broker) denyIfNoLocalAccount(req *AuthRequest) *AuthResponse {
	if b.config == nil || !b.config.Authentication.RequireLocalAccount {
		return nil
	}

	lookup := b.lookupLocalUID
	if lookup == nil {
		lookup = lookupLocalUID
	}

	_, exists, err := lookup(req.UserID)
	switch {
	case err != nil:
		log.Warn().
			Err(err).
			Str("user_id", req.UserID).
			Msg("Could not determine whether the requested account exists locally; " +
				"continuing with the login, which the identity binding will decide")
		return nil
	case exists:
		return nil
	}

	log.Warn().
		Str("user_id", req.UserID).
		Str("source_ip", req.SourceIP).
		Msg("Refusing a login for an account this host does not have, before contacting the provider")

	b.auditLogger.LogAuthEvent(b.denialEvent(req, "NO_LOCAL_ACCOUNT",
		"no such local account on this host; refused before starting a device authorization"))

	// The message says no more than the policy denial's does. The client learns which
	// accounts exist from the presence of a device code either way, but the audit trail
	// is where the reason belongs.
	return &AuthResponse{
		Success:      false,
		ErrorCode:    "NO_LOCAL_ACCOUNT",
		ErrorMessage: "Access denied",
	}
}

func (b *Broker) createSuccessResponse(session *Session) *AuthResponse {
	return &AuthResponse{
		Success:      true,
		UserID:       session.UserID,
		Email:        session.Email,
		Groups:       session.Groups,
		SessionID:    session.ID,
		ExpiresAt:    session.ExpiresAt,
		SSHPublicKey: session.SSHPublicKey,
		RiskScore:    session.RiskScore,
		Metadata: map[string]interface{}{
			"provider":       session.Provider,
			"device_trusted": session.DeviceTrusted,
			"last_accessed":  session.LastAccessed,
		},
	}
}

// selectProvider returns the provider a new login should be sent to, or nil if
// there is none that can serve it.
//
// An empty name is the broker's choice: the first login provider in precedence
// order. A non-empty name selects that login provider, compared exactly, and nil if
// no provider by that name is eligible for login — not configured, or configured
// but not enabled_for_login, or verification_only. Version 1 requires refusing such
// a name rather than replacing it with the default (#287). Only a uid-0 peer can
// send a request at all, so the name comes from root-controlled configuration, and
// it can only select among providers the operator already enabled for login.
//
// Nothing else about the request influences the choice. This once ranged over a
// map, so with more than one login-enabled provider consecutive logins could be
// sent to different identity providers at random, and `priority` was parsed and
// never read (#125).
func (b *Broker) selectProvider(name string) *OIDCProvider {
	candidates := b.loginProviders()
	if name == "" {
		if len(candidates) == 0 {
			return nil
		}
		return candidates[0]
	}
	for _, provider := range candidates {
		if provider.Name == name {
			return provider
		}
	}
	return nil
}

// loginProviders returns every provider eligible to serve a login, in
// precedence order: by `priority` ascending, then by name.
//
// Priority 1 is the most preferred, matching the shipped configurations, where
// the primary provider is `priority: 1` and the failover provider is
// `priority: 2`. A provider that does not set `priority` at all sorts *after*
// every provider that does, so omitting the field cannot outrank an explicit
// declaration.
func (b *Broker) loginProviders() []*OIDCProvider {
	candidates := make([]*OIDCProvider, 0, len(b.providers))
	for _, provider := range b.providers {
		// verification_only means the provider may confirm an identity but must
		// not be the one a login is issued against, so it is not a candidate
		// even if enabled_for_login is also set. The two together are
		// contradictory config; this resolves it the safe way.
		if provider.Config.EnabledForLogin && !provider.Config.VerificationOnly {
			candidates = append(candidates, provider)
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		left, right := providerPriority(candidates[i]), providerPriority(candidates[j])
		if left != right {
			return left < right
		}
		// Ties broken by name so that the order is stable across restarts and
		// independent of Go's map iteration order.
		return candidates[i].Name < candidates[j].Name
	})

	return candidates
}

// providerPriority maps a provider's configured priority onto its sort key,
// translating "unset" (0, and any nonsensical negative value) to "last".
func providerPriority(provider *OIDCProvider) int {
	if provider.Config.Priority <= 0 {
		return math.MaxInt
	}
	return provider.Config.Priority
}

func (b *Broker) pollDeviceAuthorization(session *Session, provider *OIDCProvider, deviceFlow *DeviceFlow, requiredGroups []string) {
	defer b.wg.Done()

	// interval is not fixed: RFC 8628 §3.5 lets the provider ask for a slower
	// poll rate mid-flow with slow_down, and requires the client to comply.
	interval := deviceFlow.PollingInterval
	ticker := time.NewTicker(time.Duration(interval) * b.pollUnit())
	defer ticker.Stop()

	// (#163) The flow ends at the earlier of the code's own expiry and the deadline on
	// the slot its session holds. Running on the provider's expires_in alone let a
	// device code the provider had issued for 24 hours keep a pending session — and a
	// goroutine polling for it — alive for the whole of that time, on a lifetime the
	// broker had no say in.
	deadline := deviceFlow.ExpiresAt
	if !session.ExpiresAt.IsZero() && session.ExpiresAt.Before(deadline) {
		deadline = session.ExpiresAt
	}
	timeout := time.NewTimer(time.Until(deadline))
	defer timeout.Stop()

	for {
		select {
		case <-b.stopChan:
			return
		case <-session.cancel:
			// The session was removed while the flow was still running: revoked by an
			// operator, swept for expiry, or displaced to make room for another login.
			// Nothing can be done with an authorization for a session that no longer
			// exists, and a goroutine that keeps a device code warm after its slot is
			// gone is how a cap on pending flows stops being a cap. A nil channel — every
			// session not built by Authenticate — never selects here.
			log.Warn().
				Str("session_id", session.ID).
				Str("user_id", session.UserID).
				Msg("Abandoning device authorization for a session that was revoked, expired or displaced")
			if b.metrics != nil {
				b.metrics.RecordAuth(provider.Name, "failure", "SESSION_GONE")
			}
			// The same record, with the same code, that the completion path writes when
			// it finds the session gone (#217). Reaching it here rather than there is the
			// only difference the cancellation makes: an operator's revocation still
			// leaves a record saying the login it interrupted was refused, and now
			// nothing was minted in the meantime for that record to have to withdraw.
			b.auditLogger.LogAuthEvent(security.AuditEvent{
				EventType: "authentication_denied",
				UserID:    session.UserID,
				SessionID: session.ID,
				SourceIP:  session.SourceIP,
				Provider:  provider.Name,
				Success:   false,
				ErrorCode: "SESSION_GONE",
				ErrorMessage: "the session was revoked, expired or displaced before device " +
					"authorization completed; polling was abandoned",
				Timestamp: time.Now(),
			})
			return
		case <-timeout.C:
			// Device flow expired
			b.endSession(session, outcomeExpired)
			return
		case <-ticker.C:
			// Poll for authorization using a per-attempt context with timeout.
			pollCtx, pollCancel := context.WithTimeout(context.Background(), 30*time.Second)
			token, err := provider.PollDeviceAuthorization(pollCtx, deviceFlow.DeviceCode, deviceFlow.Nonce)
			pollCancel()
			if err != nil {
				// The user has not finished at the IdP yet. This is the normal
				// answer to every poll before the last one, so it must not end the
				// flow — only the deadline above does. (#150: this used to be a
				// string comparison against an error that never matched, so the
				// first pending poll deleted the session, roughly five seconds
				// after the verification URL was displayed.)
				if errors.Is(err, ErrAuthorizationPending) {
					continue
				}

				// The provider is asking to be polled less often, and RFC 8628 §3.5
				// requires compliance rather than a retry at the old rate.
				if errors.Is(err, ErrSlowDown) {
					if interval < maxPollingInterval {
						interval = min(interval+slowDownIncrement, maxPollingInterval)
						ticker.Reset(time.Duration(interval) * b.pollUnit())
					}
					log.Debug().
						Str("session_id", session.ID).
						Int("polling_interval", interval).
						Msg("Provider asked to slow down device authorization polling")
					continue
				}

				// Other errors mean failure. Use a bounded error-code enum for the
				// metric label (never the raw error string) to avoid Prometheus
				// cardinality explosion and leaking transient infra detail.
				if b.metrics != nil {
					b.metrics.RecordAuth(provider.Name, "failure", classifyPollError(err))
				}
				b.auditLogger.LogAuthEvent(security.AuditEvent{
					EventType: "device_authorization_failed",
					UserID:    session.UserID,
					SessionID: session.ID,
					Provider:  provider.Name,
					Success:   false,
					// The same bounded code the metric is labelled with, so the audit
					// trail can be filtered and correlated with the metric instead of
					// only carrying a free-text message.
					ErrorCode:    classifyPollError(err),
					ErrorMessage: err.Error(),
					Timestamp:    time.Now(),
				})
				b.endSession(session, pollFailureOutcome(err))
				return
			}

			// Authorization successful
			userInfo, err := provider.GetUserInfo(token)
			if err != nil {
				log.Error().
					Err(err).
					Str("session_id", session.ID).
					Msg("Failed to get user info")
				if b.metrics != nil {
					b.metrics.RecordAuth(provider.Name, "failure", "USER_INFO_FAILED")
				}
				b.endSession(session, outcomeFailed)
				return
			}

			// SECURITY (C-1): bind the authenticated OIDC identity to the local
			// username this login was requested for. Without this, any IdP user
			// could authenticate as any local account (including root). Fail
			// closed on any mismatch or misconfiguration.
			if err := b.verifyIdentityBinding(provider, userInfo, session.UserID); err != nil {
				// (#159) A privileged-account refusal is not a mismatch: the identity
				// matched, and the local account is simply not one an OIDC login may
				// become. Audited separately so an operator is not sent looking for a
				// claim problem that is not there.
				errCode := "IDENTITY_MISMATCH"
				message := "Rejected authentication: OIDC identity does not match requested local user"
				switch {
				case errors.Is(err, ErrPrivilegedAccount):
					errCode = "PRIVILEGED_ACCOUNT_DENIED"
					message = "Rejected authentication: refusing to bind an OIDC identity to a privileged local account"
				case errors.Is(err, ErrUsernameClaimMissing):
					// (#164) Also not a mismatch: there was nothing to compare. The claim the
					// operator configured never arrived, so every login through this provider
					// is failing for the same reason and the fix is in the provider or the
					// config, not in this user's identity.
					errCode = "USERNAME_CLAIM_MISSING"
					message = "Rejected authentication: the configured username_claim is absent from the token, so the identity could not be bound"
				}
				log.Warn().
					Err(err).
					Str("session_id", session.ID).
					Str("requested_user", session.UserID).
					Str("oidc_subject", userInfo.Subject).
					Str("error_code", errCode).
					Msg(message)
				if b.metrics != nil {
					b.metrics.RecordAuth(provider.Name, "failure", errCode)
				}
				b.auditLogger.LogAuthEvent(security.AuditEvent{
					EventType:    "authentication_denied",
					UserID:       session.UserID,
					Email:        userInfo.Email,
					SessionID:    session.ID,
					Success:      false,
					ErrorCode:    errCode,
					ErrorMessage: err.Error(),
					Timestamp:    time.Now(),
				})
				b.endSession(session, identityOutcome(errCode))
				return
			}

			// SECURITY (H-1): enforce required group membership. RequiredGroups
			// was previously collected by the policy engine but never checked.
			//
			// (#158) Enforce the list the policy engine resolved, not
			// config.Authentication.RequireGroups. Reading the global key directly
			// meant require_groups written under authentication.policies.<name> —
			// the form QUICK-START.md and DEPLOYMENT.md both tell operators to use —
			// was collected into PolicyResult.RequiredGroups and then never read by
			// anything, so the documented config enforced no groups at all.
			//
			// (#166) The provider's allowed_groups/allowed_roles are decided here too,
			// so there is one group-authorization decision on the login path rather
			// than a second, weaker one buried in claim extraction.
			if err := b.verifyGroupAuthorization(provider.Config.UserMapping, requiredGroups, userInfo); err != nil {
				// The two refusals point at different config keys and at opposite
				// mistakes — "missing a mandatory group" against "in none of the
				// permitted ones" — so they are audited apart (#166).
				errCode := "GROUP_DENIED"
				message := "Rejected authentication: required group membership not satisfied"
				if errors.Is(err, ErrGroupNotAllowed) {
					errCode = "GROUP_NOT_ALLOWED"
					message = "Rejected authentication: identity is in none of the allowed groups or roles"
				}
				log.Warn().
					Err(err).
					Str("session_id", session.ID).
					Str("requested_user", session.UserID).
					Str("error_code", errCode).
					Msg(message)
				if b.metrics != nil {
					b.metrics.RecordAuth(provider.Name, "failure", errCode)
				}
				b.auditLogger.LogAuthEvent(security.AuditEvent{
					EventType:    "authentication_denied",
					UserID:       session.UserID,
					Email:        userInfo.Email,
					Groups:       userInfo.Groups,
					SessionID:    session.ID,
					Success:      false,
					ErrorCode:    errCode,
					ErrorMessage: err.Error(),
					Timestamp:    time.Now(),
				})
				b.endSession(session, identityOutcome(errCode))
				return
			}

			// (#212) require_device_trust, enforced. A matching policy asked for a
			// trusted device; DeviceTrusted is set from the token's amr claim
			// containing a hardware-key or FIDO method, and this is the first point in
			// the login where that claim exists. The setting used to write a metadata
			// key nothing read, so `require_device_trust: true` — present in every
			// shipped provider configuration — admitted any device.
			if session.RequireDeviceTrust && !userInfo.DeviceTrusted {
				log.Warn().
					Str("session_id", session.ID).
					Str("requested_user", session.UserID).
					Msg("Rejected authentication: a matching policy requires a trusted device and this " +
						"identity did not authenticate with a hardware-backed method")
				if b.metrics != nil {
					b.metrics.RecordAuth(provider.Name, "failure", "DEVICE_NOT_TRUSTED")
				}
				b.auditLogger.LogAuthEvent(security.AuditEvent{
					EventType: "authentication_denied",
					UserID:    session.UserID,
					Email:     userInfo.Email,
					Groups:    userInfo.Groups,
					SessionID: session.ID,
					Provider:  provider.Name,
					Success:   false,
					ErrorCode: "DEVICE_NOT_TRUSTED",
					ErrorMessage: "require_device_trust is set for this host and the token's amr claim " +
						"reports no hardware-backed or FIDO authentication method",
					Timestamp: time.Now(),
				})
				b.endSession(session, identityOutcome("DEVICE_NOT_TRUSTED"))
				return
			}

			// Hand the tokens to the token manager, which encrypts them with
			// AES-256-GCM, and keep only its ID on the session. The session must
			// never carry the refresh token itself: it is a long-lived credential,
			// and Session is copied, passed around and reachable from a heap dump.
			tokenID, err := b.tokenManager.StoreToken(token, session.UserID, session.ID)
			if err != nil {
				log.Error().
					Err(err).
					Str("session_id", session.ID).
					Msg("Rejected authentication: could not store tokens securely")
				if b.metrics != nil {
					b.metrics.RecordAuth(provider.Name, "failure", "TOKEN_STORE_FAILED")
				}
				b.auditLogger.LogAuthEvent(security.AuditEvent{
					EventType:    "authentication_denied",
					UserID:       session.UserID,
					Email:        userInfo.Email,
					SessionID:    session.ID,
					Success:      false,
					ErrorCode:    "TOKEN_STORE_FAILED",
					ErrorMessage: err.Error(),
					Timestamp:    time.Now(),
				})
				b.endSession(session, outcomeFailed)
				return
			}

			// Clone before mutation: getSession returns the raw pointer stored in
			// the map; writing to it without a lock races with concurrent readers.
			updated := *session
			updated.Email = userInfo.Email
			updated.Groups = userInfo.Groups
			updated.TokenFingerprint = token.Fingerprint
			updated.TokenID = tokenID
			updated.IsActive = true
			updated.DeviceTrusted = userInfo.DeviceTrusted

			// (#163) The session stops being a pending flow here, so its expiry stops
			// being the pending window's deadline — minutes — and becomes the session
			// lifetime: one token_lifetime from now, still bounded by the
			// max_session_duration of the policy that admitted the login (#212).
			// LastAccessed moves with it, because a session whose idle clock started
			// before the user had approved anything can be swept the moment it opens.
			completedAt := time.Now()
			updated.ExpiresAt = b.sessionExpiry(session.CreatedAt, completedAt, session.MaxDuration)
			updated.LastAccessed = completedAt

			// There is no pending flow left to cancel, and the channel must not be
			// reachable from two stored sessions at once — see stopPendingFlow.
			updated.cancel = nil

			// Generate SSH key if needed
			if updated.SSHKeyID == "" {
				sshKey, err := b.generateSSHKey(&updated)
				if err != nil {
					log.Error().
						Err(err).
						Str("session_id", updated.ID).
						Msg("Failed to generate SSH key")
					// Audit it too. A login whose key could not be provisioned is
					// authenticated but cannot actually be used, and #152 stayed
					// hidden for eleven releases precisely because this failure
					// only ever reached the broker's own log.
					b.auditLogger.LogAuthEvent(security.AuditEvent{
						EventType:    "ssh_key_provisioning_failed",
						UserID:       updated.UserID,
						Email:        updated.Email,
						Groups:       updated.Groups,
						SessionID:    updated.ID,
						Provider:     provider.Name,
						Success:      false,
						ErrorCode:    "SSH_KEY_PROVISIONING_FAILED",
						ErrorMessage: err.Error(),
						Timestamp:    time.Now(),
					})
					if b.metrics != nil {
						b.metrics.RecordAuth(provider.Name, "failure", "SSH_KEY_PROVISIONING_FAILED")
					}
					// (#171) The login is denied, not completed. It used to be
					// completed: the session was activated and reported as a
					// successful authentication with no key installed anywhere, so
					// the user was told they were authenticated and then could not
					// log in — and, worse, the *reason* they could not was that the
					// broker had written the key to a directory that was not their
					// home, or had failed to at all. Ending the session makes the next
					// poll report AUTHENTICATION_FAILED, and the cause is in the audit
					// record above rather than on the wire.
					b.endSession(session, outcomeFailed)
					return
				}
				updated.SSHKeyID = sshKey.ID
				updated.SSHPublicKey = sshKey.PublicKey
			}

			// (#217) Store only if this session is still the session that was read.
			// The device flow can run for its whole lifetime before reaching here, and
			// during that time the session can be revoked by an operator or swept for
			// expiry — after which writing IsActive: true unconditionally brought it
			// back as a fully active session, with an SSH key installed for it, and
			// the operator who revoked it had no way to know.
			if !b.replaceSession(session, &updated) {
				log.Warn().
					Str("session_id", updated.ID).
					Str("user_id", updated.UserID).
					Msg("Device authorization completed for a session that was revoked or expired " +
						"in the meantime; refusing to activate it")
				if b.metrics != nil {
					b.metrics.RecordAuth(provider.Name, "failure", "SESSION_GONE")
				}
				// Undo what completing the flow just created. The SSH key was installed
				// in the account's authorized_keys a few lines above, so leaving it would
				// leave a usable credential for a session that will never exist — the
				// exact shape of #171.
				if updated.SSHKeyID != "" {
					if err := b.revokeSSHKey(&updated); err != nil {
						log.Error().
							Err(err).
							Str("session_id", updated.ID).
							Str("ssh_key_id", updated.SSHKeyID).
							Msg("Failed to revoke the SSH key issued to a session that was revoked mid-flow")
					}
				}
				if err := b.tokenManager.RevokeSessionTokens(updated.ID); err != nil {
					log.Error().
						Err(err).
						Str("session_id", updated.ID).
						Msg("Failed to revoke tokens stored for a session that was revoked mid-flow")
				}
				b.auditLogger.LogAuthEvent(security.AuditEvent{
					EventType: "authentication_denied",
					UserID:    updated.UserID,
					Email:     updated.Email,
					Groups:    updated.Groups,
					SessionID: updated.ID,
					Provider:  provider.Name,
					Success:   false,
					ErrorCode: "SESSION_GONE",
					ErrorMessage: "the session was revoked or expired before device authorization " +
						"completed; the issued key and tokens were withdrawn",
					Timestamp: time.Now(),
				})
				return
			}

			if b.metrics != nil {
				b.metrics.RecordAuth(provider.Name, "success", "")
				b.metrics.ActiveSessions.Inc()
			}

			// Record the login location so future logins from the same
			// /24 subnet or country are not flagged as unusual.
			b.policyEngine.RecordLocation(updated.UserID, updated.SourceIP)

			// Audit log.
			//
			// Read from `updated`, not `session`: the identity this flow resolved was
			// written to the clone above, and `session` is still the pre-mutation
			// original with an empty Email and nil Groups. Auditing it recorded every
			// successful login without the identity it authenticated (#153) — while
			// the denial paths, which build their events from `userInfo` directly,
			// carried it correctly.
			// (#169) source_ip is on the event because it is where the login that was
			// admitted came from, and until it was populated by the clients this
			// record could only ever have carried an empty one — so it carried
			// nothing, while every denial path recorded it.
			b.auditLogger.LogAuthEvent(security.AuditEvent{
				EventType: "authentication_successful",
				UserID:    updated.UserID,
				Email:     updated.Email,
				Groups:    updated.Groups,
				SessionID: updated.ID,
				Provider:  provider.Name,
				SourceIP:  updated.SourceIP,
				Success:   true,
				Timestamp: time.Now(),
			})

			return
		}
	}
}

func (b *Broker) sessionCleanup(ctx context.Context) {
	defer b.wg.Done()

	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-b.stopChan:
			return
		case <-ticker.C:
			b.expireSessions(time.Now())
		}
	}
}

// expireSessions removes every session that has passed its expiry or idle
// timeout as of now, and tears down what each one owned. Separate from the
// ticker loop so it can be tested directly.
func (b *Broker) expireSessions(now time.Time) {
	// Atomically collect and remove expired sessions under a single write lock
	// to avoid TOCTOU race between identifying and removing sessions.
	var expiredSessions []*Session
	idleTimeout := b.config.Authentication.IdleTimeout
	b.sessionMutex.Lock()
	for id, session := range b.sessions {
		idleExpired := idleTimeout > 0 && now.Sub(session.LastAccessed) > idleTimeout
		if session.ExpiresAt.Before(now) || idleExpired {
			expiredSessions = append(expiredSessions, session)
			delete(b.sessions, id)
			// A login that never completed has a goroutine still polling for it; the
			// sweep is the backstop for the ones whose own deadline timer did not fire
			// first (#163).
			stopPendingFlow(session)
		}
	}
	b.sessionMutex.Unlock()

	if b.metrics != nil {
		for _, session := range expiredSessions {
			if session.IsActive {
				b.metrics.ActiveSessions.Dec()
			}
		}
	}

	// Perform SSH key revocation and audit logging outside the lock.
	// Sessions are already removed from the map, so no TOCTOU risk.
	for _, session := range expiredSessions {
		if session.SSHKeyID != "" {
			if err := b.revokeSSHKey(session); err != nil {
				log.Error().
					Err(err).
					Str("session_id", session.ID).
					Str("ssh_key_id", session.SSHKeyID).
					Msg("Failed to revoke SSH key for expired session")
			}
		}

		// An expired session's tokens are dead credential material; the token
		// store's own sweep would only catch them once the tokens themselves
		// expire, which can be later than the session.
		if b.tokenManager != nil {
			if err := b.tokenManager.RevokeSessionTokens(session.ID); err != nil {
				log.Error().
					Err(err).
					Str("session_id", session.ID).
					Msg("Failed to revoke stored tokens for expired session")
			}
		}

		if b.auditLogger != nil {
			b.auditLogger.LogAuthEvent(security.AuditEvent{
				EventType: "session_expired",
				UserID:    session.UserID,
				SessionID: session.ID,
				Success:   true,
				Timestamp: now,
			})
		}
	}

	b.sweepExpiredAuthorizedKeys(expiredSessions)

	if len(expiredSessions) > 0 {
		log.Info().
			Int("count", len(expiredSessions)).
			Msg("Cleaned up expired sessions")
	}
}

// sweepExpiredAuthorizedKeys removes stale `@oidc-pam-<timestamp>` lines from
// the authorized_keys of every user who just had a session expire.
//
// revokeSSHKey above already removes the key belonging to each expired session,
// so in the ordinary case this finds nothing. What it is for is the keys that no
// session can account for: sessions live only in the broker's memory, so if the
// broker is restarted or killed, every key issued before the restart is orphaned
// in authorized_keys with nothing left to revoke it. Each orphan is a working
// credential for whoever holds the matching private key, and until now the
// sweep that was written to remove them was never called from anywhere.
//
// One pass per user, not per session, and errors are logged rather than
// returned: this is best-effort maintenance, and the caller has other sessions
// to finish tearing down.
//
// Note that this only reaches users who have a session expiring now. A user
// whose keys were all orphaned by a restart, and who has not logged in since,
// is not swept — bounding the sweep to known users avoids walking every home
// directory on the host from the broker.
func (b *Broker) sweepExpiredAuthorizedKeys(expiredSessions []*Session) {
	if b.authorizedKeysManager == nil || len(expiredSessions) == 0 {
		return
	}

	swept := make(map[string]struct{}, len(expiredSessions))
	for _, session := range expiredSessions {
		if session.UserID == "" {
			continue
		}
		if _, done := swept[session.UserID]; done {
			continue
		}
		swept[session.UserID] = struct{}{}

		if err := b.authorizedKeysManager.RemoveExpiredKeys(session.UserID); err != nil {
			log.Warn().
				Err(err).
				Str("user_id", session.UserID).
				Msg("Failed to sweep expired keys from authorized_keys")
		}
	}
}

func (b *Broker) generateSSHKey(session *Session) (*SSHKey, error) {
	if b.keyManager == nil || b.authorizedKeysManager == nil {
		return nil, fmt.Errorf("SSH key manager not initialized")
	}

	// Generate an RSA key pair with the username as the comment prefix
	sshKey, err := b.keyManager.GenerateKey(session.UserID)
	if err != nil {
		if b.metrics != nil {
			b.metrics.RecordSSHKeyOp("generate", "failure")
		}
		return nil, fmt.Errorf("failed to generate SSH key pair: %w", err)
	}

	// Persist the key pair on disk, keyed by session ID so multiple
	// concurrent sessions for the same user don't overwrite each other.
	if err := b.keyManager.SaveKey(session.ID, sshKey); err != nil {
		if b.metrics != nil {
			b.metrics.RecordSSHKeyOp("generate", "failure")
		}
		return nil, fmt.Errorf("failed to save SSH key: %w", err)
	}

	// Install the public key in the user's authorized_keys, carrying the expiry sshd
	// will enforce on it (#171), alongside the entries the account's other live
	// sessions are using (#227).
	if err := b.authorizedKeysManager.AddPublicKey(session.UserID, sshKey.PublicKey, sshKey.ExpiresAt); err != nil {
		// Best-effort cleanup: remove the stored key if we couldn't authorize it
		_ = b.keyManager.DeleteKey(session.ID)
		if b.metrics != nil {
			b.metrics.RecordSSHKeyOp("generate", "failure")
		}
		return nil, fmt.Errorf("failed to add public key to authorized_keys: %w", err)
	}

	log.Info().
		Str("session_id", session.ID).
		Str("user_id", session.UserID).
		Time("expires_at", sshKey.ExpiresAt).
		Msg("SSH key generated and authorized")

	if b.metrics != nil {
		b.metrics.RecordSSHKeyOp("generate", "success")
	}

	return &SSHKey{
		ID:        session.ID,
		PublicKey: string(sshKey.PublicKey),
		ExpiresAt: sshKey.ExpiresAt,
	}, nil
}

func (b *Broker) revokeSSHKey(session *Session) error {
	if b.keyManager == nil || b.authorizedKeysManager == nil {
		return nil
	}

	// Load the stored key to obtain the public key bytes needed for removal
	sshKey, err := b.keyManager.LoadKey(session.SSHKeyID)
	if err != nil {
		// Key may have already been deleted; treat as success
		log.Debug().
			Err(err).
			Str("session_id", session.ID).
			Str("ssh_key_id", session.SSHKeyID).
			Msg("SSH key not found during revocation (may already be deleted)")
		return nil
	}

	// Remove from authorized_keys (best effort — do not abort on failure)
	removed, err := b.authorizedKeysManager.RemovePublicKey(session.UserID, sshKey.PublicKey)
	if err != nil {
		log.Warn().
			Err(err).
			Str("session_id", session.ID).
			Str("user_id", session.UserID).
			Msg("Failed to remove public key from authorized_keys during revocation")
	}

	// Delete the key files from disk
	if err := b.keyManager.DeleteKey(session.SSHKeyID); err != nil {
		if b.metrics != nil {
			b.metrics.RecordSSHKeyOp("revoke", "failure")
		}
		return fmt.Errorf("failed to delete SSH key files: %w", err)
	}

	// The authorized_keys line is what grants the access, so only its removal is a
	// revocation. A no-match means the credential is still authorized, and #165 was
	// exactly this outcome being reported as "SSH key revoked" with a success metric:
	// the audit trail asserted a revocation that had not happened, for a line that
	// (having been fused with a comment) could no longer be removed by anything.
	// Still best effort — the session is gone either way — but audited as the failure
	// it is, so an operator can find the host and the file.
	//
	// (#171) "Nothing matched" has a second, innocent cause: something removed the
	// entry before this revocation reached it — the expiry sweep, a restart's
	// reconcile, or a revocation that already ran. (#227 removed the commonest of them:
	// a later login for the same user no longer takes the earlier session's entry.) Ask
	// whether the key material still authorizes anything before raising the alarm, so
	// that the alarm keeps meaning what it says — the key was already gone, which is
	// the outcome revocation wanted.
	if !removed {
		if authorized, checkErr := b.authorizedKeysManager.KeyIsAuthorized(session.UserID, sshKey.PublicKey); checkErr == nil && !authorized {
			log.Info().
				Str("session_id", session.ID).
				Str("user_id", session.UserID).
				Str("ssh_key_id", session.SSHKeyID).
				Msg("SSH key was already absent from authorized_keys at revocation")

			if b.auditLogger != nil {
				b.auditLogger.LogAuthEvent(security.AuditEvent{
					EventType: "ssh_key_revoked",
					UserID:    session.UserID,
					Email:     session.Email,
					SessionID: session.ID,
					Success:   true,
					Timestamp: time.Now(),
				})
			}
			if b.metrics != nil {
				b.metrics.RecordSSHKeyOp("revoke", "success")
			}
			return nil
		}

		log.Warn().
			Str("session_id", session.ID).
			Str("user_id", session.UserID).
			Str("ssh_key_id", session.SSHKeyID).
			Msg("SSH key files deleted but no matching authorized_keys entry was removed")

		if b.auditLogger != nil {
			b.auditLogger.LogAuthEvent(security.AuditEvent{
				EventType:    "ssh_key_revocation_incomplete",
				UserID:       session.UserID,
				Email:        session.Email,
				SessionID:    session.ID,
				Success:      false,
				ErrorCode:    "AUTHORIZED_KEYS_ENTRY_NOT_REMOVED",
				ErrorMessage: "no authorized_keys line matched the revoked key; it may still authorize access",
				Timestamp:    time.Now(),
			})
		}
		if b.metrics != nil {
			b.metrics.RecordSSHKeyOp("revoke", "failure")
		}

		return nil
	}

	log.Info().
		Str("session_id", session.ID).
		Str("ssh_key_id", session.SSHKeyID).
		Msg("SSH key revoked")

	if b.auditLogger != nil {
		b.auditLogger.LogAuthEvent(security.AuditEvent{
			EventType: "ssh_key_revoked",
			UserID:    session.UserID,
			Email:     session.Email,
			SessionID: session.ID,
			Success:   true,
			Timestamp: time.Now(),
		})
	}
	if b.metrics != nil {
		b.metrics.RecordSSHKeyOp("revoke", "success")
	}

	return nil
}

// generateSessionID returns a cryptographically random 64-character hex session ID.
// It returns an error rather than degrading to a predictable fallback — a crypto/rand
// failure indicates a serious system problem that must not be silently ignored.
func generateSessionID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate session ID: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// sanitizeErrorForClient logs the full internal error and returns a generic
// message safe to surface to PAM / end users (avoids leaking OIDC internals).
func sanitizeErrorForClient(err error) string {
	log.Debug().Err(err).Msg("internal auth error")
	msg := err.Error()
	switch {
	case strings.Contains(msg, "authorization_pending"):
		return "authorization pending"
	case strings.Contains(msg, "slow_down"):
		return "authorization pending"
	case strings.Contains(msg, "access_denied"):
		return "access denied by identity provider"
	case strings.Contains(msg, "expired_token"):
		return "device code expired"
	default:
		return "authentication failed"
	}
}

// verifyIdentityBinding ensures the authenticated OIDC identity actually maps
// to the local username the login was requested for (requestedUser). This is
// the authn->authz boundary: it prevents an IdP user from logging in as an
// arbitrary local account. It fails closed — any misconfiguration or mismatch
// returns an error rather than allowing the login.
//
// The expected local username is resolved from the configured username_claim, and
// from no other claim (#164). Comparison is case-insensitive, and on the local-part
// only where the provider has opted in (#159).
func (b *Broker) verifyIdentityBinding(provider *OIDCProvider, userInfo *UserInfo, requestedUser string) error {
	if userInfo == nil {
		return fmt.Errorf("no user info available")
	}
	requested := strings.TrimSpace(strings.ToLower(requestedUser))
	if requested == "" {
		return fmt.Errorf("requested username is empty")
	}

	claimName := strings.TrimSpace(provider.Config.UserMapping.UsernameClaim)
	if claimName == "" {
		// Fail closed: without an explicit mapping we will not guess which
		// claim authorizes a local login.
		return fmt.Errorf("username_claim is not configured for provider %q; refusing to bind identity", provider.Config.Name)
	}

	mapped, err := claimToUsername(userInfo, claimName)
	if err != nil {
		return fmt.Errorf("provider %q: %w", provider.Config.Name, err)
	}
	mapped = strings.TrimSpace(strings.ToLower(mapped))
	if mapped == "" {
		return fmt.Errorf("username_claim %q produced an empty username", claimName)
	}

	// No OIDC identity binds to a privileged account, however well it matches.
	// Checked before the claim comparison so that it holds even when the claim is an
	// exact match and the domain is pinned.
	if err := b.verifyLocalAccountIsBindable(requested); err != nil {
		return err
	}

	// The whole claim value must equal the requested account.
	if mapped == requested {
		return nil
	}

	// (#159) The local part of an email-shaped claim binds only when the operator
	// has asked for it *and* pinned the domains it may come from. This used to be
	// unconditional, which meant anyone able to choose the local part of their
	// address — a B2B guest from another tenant, a second verified domain,
	// self-service alias editing — chose which local account they logged in as, by
	// setting it to e.g. "root@their.tld".
	local, domain, isEmail := strings.Cut(mapped, "@")
	mapping := provider.Config.UserMapping
	if isEmail && local == requested {
		switch {
		case !mapping.StripEmailDomain:
			return fmt.Errorf("authenticated identity %q (claim %q) does not match requested local user %q; "+
				"its local part does, but binding on the local part is off by default because it lets the "+
				"identity provider choose the local account. To allow it, set "+
				"username_claim_strip_domain: true and allowed_email_domains: [%q] on provider %q",
				mapped, claimName, requested, domain, provider.Config.Name)
		case len(mapping.AllowedEmailDomains) == 0:
			return fmt.Errorf("provider %q sets username_claim_strip_domain but no allowed_email_domains; "+
				"refusing to bind %q to local user %q, since an unpinned domain lets any federated or guest "+
				"identity claim any local account", provider.Config.Name, mapped, requested)
		case !domainIsAllowed(domain, mapping.AllowedEmailDomains):
			return fmt.Errorf("authenticated identity %q is from domain %q, which is not in "+
				"allowed_email_domains for provider %q; refusing to bind it to local user %q",
				mapped, domain, provider.Config.Name, requested)
		default:
			return nil
		}
	}

	return fmt.Errorf("authenticated identity %q (claim %q) does not match requested local user %q", mapped, claimName, requested)
}

// domainIsAllowed reports whether domain is pinned in allowed. Comparison is exact
// and case-insensitive: no wildcards, because a wildcard on an email domain
// re-opens exactly what allowed_email_domains exists to close (a subdomain an
// attacker can get a verified address under).
func domainIsAllowed(domain string, allowed []string) bool {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return false
	}
	for _, a := range allowed {
		if domain == strings.TrimSpace(strings.ToLower(a)) {
			return true
		}
	}
	return false
}

// ErrPrivilegedAccount is returned when an OIDC identity is refused because the
// local account it would bind to is privileged, rather than because the identity
// did not match. The two are audited under different error codes: the identity in
// the privileged case matched perfectly, and reporting it as a mismatch would send
// an operator looking for a claim problem that is not there.
var ErrPrivilegedAccount = errors.New("local account is privileged")

// PrivilegedUIDThreshold is the uid below which a local account is treated as
// privileged and is not bindable by an OIDC identity unless explicitly allowed.
// 1000 is the first non-system uid on every distribution this project targets
// (Debian/Ubuntu, RHEL/Fedora, SUSE, Arch).
const PrivilegedUIDThreshold = 1000

// verifyLocalAccountIsBindable refuses to bind an OIDC identity to a privileged
// local account: uid 0, or any uid below PrivilegedUIDThreshold, unless the account
// is named in authentication.allow_privileged_accounts.
//
// (#159) This is the check that holds when the others are misconfigured. Identity
// binding depends on username_claim being set correctly, on the provider not letting
// the user edit that claim, and on allowed_email_domains being pinned — three things
// the operator can get wrong. Whether "root" is a legitimate destination for a
// federated login does not depend on any of them.
//
// An account that does not exist locally is not refused here: there is no privilege
// to escalate to, and the login cannot succeed anyway. "root" is refused by name
// even if the lookup fails, since that is the case worth being sure about.
func (b *Broker) verifyLocalAccountIsBindable(requested string) error {
	if b.config != nil {
		for _, allowed := range b.config.Authentication.AllowPrivilegedAccounts {
			if strings.EqualFold(strings.TrimSpace(allowed), requested) {
				log.Warn().
					Str("local_user", requested).
					Msg("Binding an OIDC identity to a privileged local account, permitted by authentication.allow_privileged_accounts")
				return nil
			}
		}
	}

	if requested == "root" {
		return fmt.Errorf("refusing to bind an OIDC identity to local user %q: it is uid 0. "+
			"Log in as an unprivileged account and escalate, or add it to "+
			"authentication.allow_privileged_accounts to override: %w", requested, ErrPrivilegedAccount)
	}

	lookup := b.lookupLocalUID
	if lookup == nil {
		lookup = lookupLocalUID
	}
	uid, exists, err := lookup(requested)
	if err != nil {
		// Neither "it exists and is privileged" nor "it does not exist": we could not
		// tell. Do not silently allow a check we did not perform.
		return fmt.Errorf("could not determine whether local user %q is privileged: %w", requested, err)
	}
	if !exists {
		// Logged because "no such account here" and "account exists and is
		// unprivileged" reach the same conclusion by different routes, and the first
		// one means the guard did not really run. If the broker's passwd view differs
		// from the authenticating host's — a container, a chroot, an sssd domain the
		// broker cannot see — every account looks unprivileged.
		log.Debug().
			Str("local_user", requested).
			Msg("Requested account does not exist in the broker's passwd view; privileged-account guard has nothing to check")
		return nil
	}
	if uid < PrivilegedUIDThreshold {
		return fmt.Errorf("refusing to bind an OIDC identity to local user %q: it is a system account "+
			"(uid %d < %d). Add it to authentication.allow_privileged_accounts to override: %w",
			requested, uid, PrivilegedUIDThreshold, ErrPrivilegedAccount)
	}
	return nil
}

// lookupLocalUID resolves a local account name to its numeric uid. The second
// return value is false when there is no such account, which is not an error.
func lookupLocalUID(name string) (int, bool, error) {
	u, err := user.Lookup(name)
	if err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return 0, false, nil
		}
		return 0, false, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, false, fmt.Errorf("local user %q has a non-numeric uid %q: %w", name, u.Uid, err)
	}
	return uid, true, nil
}

// ErrUsernameClaimMissing is returned when the configured username_claim is not
// in the token's claims at all. Distinguished from a mismatch because nothing about
// the identity was wrong: the claim the operator named was never delivered, which is
// a configuration or provider problem and is audited as one.
var ErrUsernameClaimMissing = errors.New("configured username_claim is absent from the token claims")

// claimToUsername extracts the string value of the configured claim. The claim the
// operator named is the only claim consulted.
//
// (#164) There used to be a fallback here: an absent "preferred_username" or "sub"
// substituted userInfo.Subject, and an absent "email" substituted userInfo.Email. So
// if an IdP stopped returning preferred_username — a scope change, a claim-mapper
// edit, a tenant migration — the authorization decision moved silently to `sub`, an
// identifier the operator never chose and never audited, and for the many IdPs whose
// `sub` is an email or a username it was then matched against local account names. A
// `sub`-based deployment is expressible as username_claim: sub, which reaches
// Claims["sub"] directly (extractUserInfoFromClaims always populates it).
func claimToUsername(userInfo *UserInfo, claimName string) (string, error) {
	v, ok := userInfo.Claims[claimName]
	if !ok {
		return "", fmt.Errorf("username_claim %q is absent from the token claims for this identity; "+
			"check the provider's scopes and claim mapping, or set username_claim to a claim it does "+
			"return: %w", claimName, ErrUsernameClaimMissing)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("username_claim %q is not a string", claimName)
	}
	return s, nil
}

// classifyPollError maps a device-authorization polling error to a small, fixed
// set of metric label values. Raw error strings must never be used as metric
// labels (unbounded cardinality + info leak).
// pollFailureOutcome is what a client polling a login is told when the provider
// answered the device-code poll with a failure. Only two failures are things the
// user can act on — they declined, or they ran out of time — and the rest are the
// broker's problem, reported as one code with the detail left in the audit record.
//
// It matches the sentinels, not classifyPollError's codes: that classifier labels
// metrics, and files both of these under TOKEN_ERROR because it tests for the
// "token error" prefix first.
func pollFailureOutcome(err error) sessionOutcome {
	switch {
	case errors.Is(err, ErrAccessDenied):
		return outcomeAccessDenied
	case errors.Is(err, ErrExpiredToken):
		return outcomeExpired
	default:
		return outcomeFailed
	}
}

// identityOutcome is what a client polling a login is told when the identity that
// signed in was refused. code is the audit code the identity and group checks
// recorded the refusal under; the answer is the protocol's code for the same
// refusal, with the audit code's reason as a fixed message.
func identityOutcome(code string) sessionOutcome {
	switch code {
	case "IDENTITY_MISMATCH":
		return outcomeIdentityMismatch
	case "GROUP_DENIED":
		return outcomeGroupDenied
	case "GROUP_NOT_ALLOWED":
		return outcomeGroupNotAllowed
	case "PRIVILEGED_ACCOUNT_DENIED":
		return outcomePrivilegedAccount
	case "USERNAME_CLAIM_MISSING":
		return outcomeUsernameClaimMissing
	case "DEVICE_NOT_TRUSTED":
		return outcomeDeviceNotTrusted
	default:
		return outcomeFailed
	}
}

func classifyPollError(err error) string {
	if err == nil {
		return "OK"
	}
	msg := strings.ToLower(err.Error())
	switch {
	// A grant carrying no id_token at all (#167). Its own code, because nothing
	// was wrong with an ID token — there was none to check — and the operator's
	// next move is a provider scope or claim-mapping change, not an
	// investigation of this user. Matched on the underscore spelling, and first,
	// so that the wording of a message that has to explain what could not be
	// verified cannot land it in one of the cases below.
	case strings.Contains(msg, "no id_token"):
		return "ID_TOKEN_MISSING"
	case strings.Contains(msg, "nonce"):
		return "NONCE_INVALID"
	case strings.Contains(msg, "verify id token"), strings.Contains(msg, "claim validation"):
		return "ID_TOKEN_INVALID"
	case strings.Contains(msg, "token error"):
		return "TOKEN_ERROR"
	case strings.Contains(msg, "access_denied"):
		return "ACCESS_DENIED"
	case strings.Contains(msg, "expired"):
		return "EXPIRED"
	case strings.Contains(msg, "decode"):
		return "DECODE_ERROR"
	case strings.Contains(msg, "failed to poll"), strings.Contains(msg, "connection"), strings.Contains(msg, "timeout"):
		return "NETWORK_ERROR"
	default:
		return "POLL_FAILED"
	}
}

// ErrGroupNotAllowed marks a refusal by a provider's allowed_groups or
// allowed_roles, as opposed to one by require_groups. The caller audits the two
// with different error codes because they send an operator to different config
// keys (#166).
var ErrGroupNotAllowed = errors.New("identity is in none of the allowed groups or roles")

// verifyGroupAuthorization is the single point at which a login is accepted or
// refused on group membership. Two independently configured lists meet here, and
// they are not the same gate:
//
//   - required — authentication.require_groups plus the require_groups of every
//     matching per-resource policy, as resolved by the policy engine — is a
//     conjunction: the user must be in all of them.
//   - mapping.AllowedGroups / AllowedRoles, set per provider under user_mapping,
//     is a disjunction: the user must be in at least one.
//
// In both cases an empty list means no restriction, and a non-empty list the
// identity satisfies nothing in means the login is refused. They cannot be folded
// into one list — "all of these" and "at least one of these" are different
// questions, and an operator who writes both means both — so they are enforced
// side by side rather than in two places. #166 was exactly the cost of the second
// arrangement: allowed_groups was applied during claim extraction, where the only
// thing it could do was shrink the group list, so a user in none of the allowed
// groups logged in with no groups at all.
//
// The one asymmetry left is case: require_groups compares exactly, the allowlists
// case-insensitively. Each keeps the comparison it already had, so this fix changes
// no operator's matching, only what a non-match does.
func (b *Broker) verifyGroupAuthorization(mapping config.UserMapping, required []string, userInfo *UserInfo) error {
	if err := b.verifyRequiredGroups(required, userInfo.Groups); err != nil {
		return err
	}
	if err := verifyGroupAllowlist("group", mapping.AllowedGroups, userInfo.Groups); err != nil {
		return err
	}
	return verifyGroupAllowlist("role", mapping.AllowedRoles, userInfo.Roles)
}

// verifyGroupAllowlist refuses an identity that holds none of the allowed names.
// An empty allowlist permits everything: that is the shipped default, and every
// deployment that has never heard of the key depends on it.
//
// Matching is case-insensitive, which is what the old projection did. Only the
// consequence of a non-match changes here; changing the comparison rule at the
// same time would be a second, silent behaviour change for anyone who did set the
// key.
func verifyGroupAllowlist(kind string, allowed, have []string) error {
	if len(allowed) == 0 {
		return nil
	}
	permitted := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		permitted[strings.ToLower(a)] = struct{}{}
	}
	for _, h := range have {
		if _, ok := permitted[strings.ToLower(h)]; ok {
			return nil
		}
	}
	return fmt.Errorf("%w: user is in none of the allowed %ss: %s",
		ErrGroupNotAllowed, kind, strings.Join(allowed, ", "))
}

// verifyRequiredGroups enforces that the authenticated user is a member of every
// group in required. Returns nil when no groups are required. Comparison is exact
// and case-sensitive (group names are provider-defined identifiers).
//
// required is supplied by the caller rather than read from config here, because the
// effective list is the union of the global authentication.require_groups and the
// require_groups of every matching per-resource policy — a union only the policy
// engine can compute. See PolicyEngine.applyGlobalPolicies and
// applyResourcePolicies.
func (b *Broker) verifyRequiredGroups(required, userGroups []string) error {
	if len(required) == 0 {
		return nil
	}
	have := make(map[string]struct{}, len(userGroups))
	for _, g := range userGroups {
		have[g] = struct{}{}
	}
	var missing []string
	for _, r := range required {
		if _, ok := have[r]; !ok {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("user is not a member of required group(s): %s", strings.Join(missing, ", "))
	}
	return nil
}

// SSHKey represents an SSH key
type SSHKey struct {
	ID        string
	PublicKey string
	ExpiresAt time.Time
}
