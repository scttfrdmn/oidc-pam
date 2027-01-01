package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/scttfrdmn/oidc-pam/pkg/auth"
)

// Server handles IPC communication with PAM modules
type Server struct {
	socketPath  string
	socketMode  os.FileMode
	socketGroup string
	broker      *auth.Broker
	rateLimiter *RateLimiter
	listener    net.Listener
	stopChan    chan struct{}
	wg          sync.WaitGroup
	stopOnce    sync.Once
	connSem     chan struct{} // bounds concurrent in-flight connections (L-4)

	// peerVerifier, when non-nil, replaces the platform peer-credential check. See
	// verifyPeer: it exists so this package's socket-level tests can run as an
	// ordinary user, and is nil in every Server the constructor builds (#189).
	peerVerifier func(conn net.Conn) (uid uint32, err error)
}

// maxConcurrentConnections caps the number of simultaneously handled IPC
// connections so a peer cannot exhaust goroutines/FDs by opening many at once.
const maxConcurrentConnections = 128

// acceptBackoffMin and acceptBackoffMax bound the pause between retries after a
// failed accept(2). See nextAcceptBackoff.
const (
	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = 1 * time.Second
)

// Request represents a request from PAM module
type Request struct {
	// ProtocolVersion is the wire contract version the client speaks. Absent or 0
	// means 1; see requestProtocolVersionSupported.
	ProtocolVersion int    `json:"protocol_version"`
	Type            string `json:"type"`
	UserID          string `json:"user_id"`
	SourceIP        string `json:"source_ip"`
	UserAgent       string `json:"user_agent"`
	TargetHost      string `json:"target_host"`
	LoginType       string `json:"login_type"`
	DeviceID        string `json:"device_id"`
	SessionID       string `json:"session_id"`
	// Provider names the configured provider an authenticate request is to be
	// served by; empty means the broker's own choice. A name that is not configured
	// for login is refused with NO_PROVIDER rather than replaced by the default, as
	// version 1 requires (#287).
	Provider string `json:"provider"`
	// Metadata is a string-to-string map, as version 1 defines it: free-form audit
	// context that decides nothing. A value of any other JSON type fails to decode,
	// which is INVALID_REQUEST.
	Metadata map[string]string `json:"metadata"`
}

// Response represents a response to PAM module.
//
// Every field here costs part of maxResponseSize, so nothing goes in twice. The
// QR art travels once, in QRCode, and Instructions is text without it, as version
// 1 defines them (#179). It used to be the other way round — the art inside
// Instructions, after a period of being in both, which put an ordinary
// device-flow response ~20 bytes under the module's then 8 KiB buffer (#162).
// QRCode is optional on a perfectly good pending reply: it is empty when the
// broker drew none or dropped it for size, and a client renders it only if it is
// there.
//
// Status is the authoritative field, and ProtocolVersion is on every reply; both
// are set by finalizeResponse, which also derives Success from Status (#146).
// RequiresDevice and RequiresApproval are legacy hints from before status existed,
// still sent for older readers, and must never decide a grant.
type Response struct {
	ProtocolVersion  int               `json:"protocol_version"`
	Status           string            `json:"status"`
	Success          bool              `json:"success"`
	UserID           string            `json:"user_id"`
	Email            string            `json:"email"`
	Groups           []string          `json:"groups"`
	SessionID        string            `json:"session_id"`
	DeviceCode       string            `json:"device_code"`
	DeviceURL        string            `json:"device_url"`
	QRCode           string            `json:"qr_code"`
	ExpiresAt        time.Time         `json:"expires_at"`
	SSHPublicKey     string            `json:"ssh_public_key"`
	RequiresDevice   bool              `json:"requires_device"`
	RequiresApproval bool              `json:"requires_approval"`
	ErrorCode        string            `json:"error_code"`
	ErrorMessage     string            `json:"error_message"`
	Instructions     string            `json:"instructions"`
	RiskScore        int               `json:"risk_score"`
	Metadata         map[string]string `json:"metadata"`
}

// NewServer creates a new IPC server. maxRequestsPerMinute and
// maxConcurrentAuths configure per-account rate limiting and the global
// concurrent auth cap respectively. Values <= 0 disable that limit.
func NewServer(socketPath string, broker *auth.Broker, socketMode os.FileMode, socketGroup string, maxRequestsPerMinute, maxConcurrentAuths int) (*Server, error) {
	return &Server{
		socketPath:  socketPath,
		socketMode:  socketMode,
		socketGroup: socketGroup,
		broker:      broker,
		rateLimiter: NewRateLimiter(maxRequestsPerMinute, maxConcurrentAuths),
		stopChan:    make(chan struct{}),
		connSem:     make(chan struct{}, maxConcurrentConnections),
	}, nil
}

// Start starts the IPC server
func (s *Server) Start(ctx context.Context) error {
	// Create socket directory if it doesn't exist
	socketDir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(socketDir, 0750); err != nil {
		return fmt.Errorf("failed to create socket directory: %w", err)
	}

	// Refuse to serve under a directory another account can write to. MkdirAll
	// above is a no-op when the directory already exists, so an installer that
	// created it 0755 and chowned it to an unprivileged account leaves that mode
	// and owner in place — and write permission on the directory is enough to
	// unlink this socket and bind an impostor at the same path (#200).
	if err := verifySocketDirTrusted(socketDir); err != nil {
		return fmt.Errorf("refusing to listen on %s: %w", s.socketPath, err)
	}

	// Remove existing socket file
	if err := os.RemoveAll(s.socketPath); err != nil {
		return fmt.Errorf("failed to remove existing socket: %w", err)
	}

	// Set umask to 0117 before creating the socket so it is created with
	// permissions 0660 (owner+group rw) from the start, closing the window
	// between creation and the os.Chmod call below.
	oldMask := syscall.Umask(0117)
	listener, err := net.Listen("unix", s.socketPath)
	syscall.Umask(oldMask)
	if err != nil {
		return fmt.Errorf("failed to create Unix socket listener: %w", err)
	}

	s.listener = listener

	// Set socket permissions. Fail closed: if we cannot enforce the intended
	// mode we must not keep serving on a socket with unknown permissions.
	if err := os.Chmod(s.socketPath, s.socketMode); err != nil {
		_ = listener.Close()
		return fmt.Errorf("failed to set socket permissions on %s: %w", s.socketPath, err)
	}

	// Set socket group ownership if configured
	if s.socketGroup != "" {
		grp, err := user.LookupGroup(s.socketGroup)
		if err != nil {
			return fmt.Errorf("failed to look up socket group %q: %w", s.socketGroup, err)
		}
		gid, err := strconv.Atoi(grp.Gid)
		if err != nil {
			return fmt.Errorf("failed to parse group ID for %q: %w", s.socketGroup, err)
		}
		if err := os.Chown(s.socketPath, -1, gid); err != nil {
			return fmt.Errorf("failed to set socket group ownership: %w", err)
		}
	}

	log.Info().
		Str("socket_path", s.socketPath).
		Msg("IPC server started")

	// Start accepting connections
	s.wg.Add(1)
	go s.acceptConnections(ctx)

	return nil
}

// Stop stops the IPC server
func (s *Server) Stop() error {
	var stopErr error
	s.stopOnce.Do(func() {
		log.Info().Msg("Stopping IPC server")

		// Signal stop
		close(s.stopChan)

		// Close listener
		if s.listener != nil {
			_ = s.listener.Close()
		}

		// Wait for goroutines to finish
		s.wg.Wait()

		// Stop rate limiter cleanup goroutine
		if s.rateLimiter != nil {
			s.rateLimiter.Stop()
		}

		// Remove socket file
		if err := os.RemoveAll(s.socketPath); err != nil {
			log.Warn().
				Err(err).
				Str("socket_path", s.socketPath).
				Msg("Failed to remove socket file")
		}

		log.Info().Msg("IPC server stopped")
	})
	return stopErr
}

// acceptConnections accepts and handles IPC connections
func (s *Server) acceptConnections(ctx context.Context) {
	defer s.wg.Done()

	backoff := time.Duration(0)

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopChan:
			return
		default:
			// Set accept timeout
			if conn, ok := s.listener.(*net.UnixListener); ok {
				_ = conn.SetDeadline(time.Now().Add(1 * time.Second))
			}

			conn, err := s.listener.Accept()
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					backoff = 0
					continue
				}

				// A deliberate shutdown is the only reason to stop accepting.
				select {
				case <-ctx.Done():
					return
				case <-s.stopChan:
					return
				default:
				}
				if errors.Is(err, net.ErrClosed) {
					return
				}

				// Everything else is transient and must not take the broker's
				// socket out of service. accept(2) fails with EMFILE/ENFILE when
				// the descriptor table is full, ECONNABORTED when the peer goes
				// away between the SYN and the accept, and EINTR on a signal —
				// none of which say anything about the listener. This loop used to
				// return here, so the first such error left a process that systemd
				// still saw as healthy, with Restart=always never firing, that
				// accepted no connection again for the rest of its life: on a host
				// wired with configs/pam/ssh, every login denied until an operator
				// noticed and restarted it by hand (#216).
				backoff = nextAcceptBackoff(backoff)
				event := log.Error()
				if isTransientAcceptError(err) {
					event = log.Warn()
				}
				event.
					Err(err).
					Dur("retry_in", backoff).
					Msg("Failed to accept connection; retrying")

				select {
				case <-time.After(backoff):
				case <-ctx.Done():
					return
				case <-s.stopChan:
					return
				}
				continue
			}
			backoff = 0

			// Bound concurrent connections (L-4): if at capacity, reject rather
			// than spawning an unbounded number of handler goroutines.
			select {
			case s.connSem <- struct{}{}:
			default:
				log.Warn().Msg("Connection rejected: at maximum concurrent connections")
				// This write happens on the accept loop itself, not in a handler, so
				// it gets a deadline of its own: a peer that connects, fills the
				// socket buffer and never reads must not be able to park the loop
				// that every other login depends on (#216).
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				s.sendErrorResponse(conn, "SERVER_BUSY", clientErrorMessage("SERVER_BUSY"))
				_ = conn.Close()
				continue
			}

			// Handle connection in goroutine
			s.wg.Add(1)
			go s.handleConnection(conn)
		}
	}
}

// nextAcceptBackoff returns how long to pause after a failed accept(2).
//
// The pause exists so that a failure which is transient but not instantly cleared
// — a full descriptor table, most obviously — is retried without spinning a core
// and without filling the journal. It is capped so the broker never stays deaf for
// longer than a second once the condition clears.
func nextAcceptBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		return acceptBackoffMin
	}
	if next := current * 2; next < acceptBackoffMax {
		return next
	}
	return acceptBackoffMax
}

// isTransientAcceptError reports whether err is one of the accept(2) failures with
// a known, self-clearing cause. It only chooses the log level: every error other
// than a closed listener is retried either way, because a broker that has stopped
// accepting connections is indistinguishable from a broker that is down, except
// that nothing restarts it.
func isTransientAcceptError(err error) bool {
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EINTR) ||
		errors.Is(err, syscall.EAGAIN)
}

// verifyPeer identifies the process on the other end of conn and rejects any peer
// the broker must not serve. It returns the peer's uid, which is what malformed
// requests are charged against.
//
// The indirection through s.peerVerifier is a test seam, and it is here because of
// what its absence cost. verifyPeerCredentials is a Linux-only kernel lookup that
// requires the peer to be uid 0, so every test that speaks to the socket had to skip
// unless the suite was running as root on Linux — which CI is not. The one test that
// asserted the socket rate-limits a flood therefore skipped on every run the project
// has ever made, was green because it was absent, and hid an ordering that meant no
// malformed request was ever counted (#189).
//
// The field is unexported and left nil by NewServer, so no production path can
// substitute the check: a Server that was never told otherwise fails closed through
// verifyPeerCredentials, which on a non-Linux host refuses every connection.
func (s *Server) verifyPeer(conn net.Conn) (uint32, error) {
	if s.peerVerifier != nil {
		return s.peerVerifier(conn)
	}
	return verifyPeerCredentials(conn)
}

// rejectMalformed answers a request that no handler will ever see — one that would
// not decode, or that validateRequest refused — and charges it against the sending
// peer's malformed-request budget. Once that budget is spent the peer is told
// RATE_LIMITED instead, and its next well-formed request is unaffected.
//
// The budget is consulted after the request has been recognised as malformed rather
// than before it is read, and that ordering is deliberate: at the earlier point a
// valid request is indistinguishable from a malformed one, and every peer shares
// this bucket (every peer's uid is 0), so gating the read on it would let a flood of
// garbage refuse real logins — the failure #160 removed, reintroduced from the other
// side. What it does bound is how long a peer can keep being answered, and it puts a
// flood in the journal where an operator can see it, instead of leaving malformed
// requests uncounted forever (#189).
func (s *Server) rejectMalformed(conn net.Conn, peerUID uint32, errorCode, errorMessage string) {
	if s.rateLimiter.Allow(ClassMalformed, strconv.FormatUint(uint64(peerUID), 10)) {
		s.sendErrorResponse(conn, errorCode, errorMessage)
		return
	}

	log.Warn().
		Uint32("peer_uid", peerUID).
		Msg("Malformed-request budget exhausted for peer; refusing further malformed requests")
	s.sendErrorResponse(conn, "RATE_LIMITED", clientErrorMessage("RATE_LIMITED"))
}

// refusalReadTimeout bounds how long refusePeer waits for the request it
// discards. A real client sends its request as soon as it has connected, so this
// is only ever reached by a peer that sends nothing, which still gets its reply.
const refusalReadTimeout = time.Second

// refusePeer answers a peer the broker will not serve with PEER_REFUSED, once it
// has read and discarded the peer's request.
//
// The read is what gets the reply delivered. Closing a Unix socket with a request
// still unread resets the connection on Linux. A client that reads the reply at
// once, as pam_oidc does, still gets it. One that stops at the reset, as nc
// does, saw a bare close and could not tell "the broker refused me" from "the
// broker crashed": in a container, nc got the reply once in ten tries (#154).
// Protocol v1 allows either a reply or a close here; this makes the reply the
// one that arrives. The read is bounded by maxRequestSize and by
// refusalReadTimeout, and nothing in what it reads is acted on.
func (s *Server) refusePeer(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(refusalReadTimeout))
	var discarded struct{}
	_ = json.NewDecoder(io.LimitReader(conn, maxRequestSize)).Decode(&discarded)
	s.sendErrorResponse(conn, "PEER_REFUSED", "Connection rejected")
}

// handleConnection handles a single IPC connection
func (s *Server) handleConnection(conn net.Conn) {
	defer s.wg.Done()
	defer func() { <-s.connSem }() // release the concurrency slot (L-4)
	defer func() { _ = conn.Close() }()

	// Set the connection timeout before anything reads from or writes to conn, so
	// that no path through this function — including the rejection below, which
	// writes to a peer that may never read — can block a handler goroutine
	// indefinitely. This deadline is only as good as the descriptor's O_NONBLOCK
	// flag: see the comment on withSocketFD for how a peer-credential lookup used
	// to clear it and void every deadline on the connection (#216).
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	// The one peer check: the peer must be root, because PAM modules run as root.
	// It is unconditional. A second check used to follow it when require_peer_auth
	// was set, repeating the same uid test, and could never fire because this one
	// had already refused every peer it would have; require_peer_auth: false relaxed
	// nothing either (#154). The key is still read so existing files load, and
	// cmd/broker warns when it is false.
	peerUID, err := s.verifyPeer(conn)
	if err != nil {
		log.Warn().Err(err).Msg("Rejected IPC connection from non-root peer")
		s.refusePeer(conn)
		return
	}

	// Rate limiting for requests that reach a handler happens in handleRequest, once
	// the request has been decoded and validated: those limits are keyed on the
	// account a request names, which is not known before then. It used to happen
	// here, keyed on the peer uid — a value that can only ever be 0, so the whole
	// host shared one bucket (#160).
	//
	// Requests that reach no handler are charged here instead, to the peer that sent
	// them: see rejectMalformed. They used to be charged to nothing at all, so a
	// local peer could hold the broker in accept, read, decode and validate as fast
	// as it could write, and the only limit that exists to bound that work never saw
	// one of them (#189).

	log.Debug().
		Str("remote_addr", conn.RemoteAddr().String()).
		Msg("New IPC connection")

	// Read request with size limit to prevent memory exhaustion
	limitedReader := io.LimitReader(conn, maxRequestSize)
	decoder := json.NewDecoder(limitedReader)
	var request Request
	if err := decoder.Decode(&request); err != nil {
		log.Error().
			Err(err).
			Msg("Failed to decode IPC request")
		s.rejectMalformed(conn, peerUID, "INVALID_REQUEST", "Failed to decode request")
		return
	}

	// A version this broker does not implement is refused before anything else
	// reads the request, and does no work: its fields may not mean what this
	// broker would take them to mean. It is charged like a malformed request,
	// since no handler sees it either.
	if !requestProtocolVersionSupported(request.ProtocolVersion) {
		log.Warn().
			Int("protocol_version", request.ProtocolVersion).
			Int("supported", ProtocolVersion).
			Msg("Refusing IPC request for an unsupported protocol version")
		s.rejectMalformed(conn, peerUID, "UNSUPPORTED_PROTOCOL", clientErrorMessage("UNSUPPORTED_PROTOCOL"))
		return
	}

	// Validate request fields
	if err := validateRequest(&request); err != nil {
		log.Warn().
			Err(err).
			Str("request_type", request.Type).
			Msg("Invalid IPC request")
		s.rejectMalformed(conn, peerUID, "INVALID_REQUEST", clientErrorMessage("INVALID_REQUEST"))
		return
	}

	// Handle request
	response := s.handleRequest(&request)

	// Send response
	s.writeResponse(conn, response)

	log.Debug().
		Str("request_type", request.Type).
		Str("user_id", request.UserID).
		Bool("success", responseSucceeded(response)).
		Msg("IPC request handled")
}

// responseSucceeded reports whether a handler's response carries a result rather
// than a failure, so the connection handler can log the outcome without knowing
// which shape it is sending.
func responseSucceeded(response any) bool {
	switch r := response.(type) {
	case *Response:
		return r.Success
	case interface{ Err() error }: // the adminapi responses
		return r.Err() == nil
	default:
		return true
	}
}

// handleRequest handles different types of requests.
//
// It returns `any` rather than *Response because the administrative requests
// (`status`, `sessions_list`, `keys_list`) answer with their own shapes, defined
// in internal/adminapi: a session listing does not fit into the fields of an
// authentication response.
func (s *Server) handleRequest(request *Request) any {
	if class, limited := rateClassFor(request.Type); limited {
		if !s.rateLimiter.Allow(class, request.UserID) {
			log.Warn().
				Str("request_type", request.Type).
				Str("user_id", request.UserID).
				Msg("Rate limit exceeded for account")
			return &Response{
				Success:      false,
				ErrorCode:    "RATE_LIMITED",
				ErrorMessage: clientErrorMessage("RATE_LIMITED"),
			}
		}
	}

	switch request.Type {
	case "authenticate":
		if !s.rateLimiter.AcquireAuth() {
			log.Warn().Msg("Concurrent auth limit reached")
			return &Response{
				Success:      false,
				ErrorCode:    "SERVER_BUSY",
				ErrorMessage: clientErrorMessage("SERVER_BUSY"),
			}
		}
		defer s.rateLimiter.ReleaseAuth()
		return s.handleAuthenticate(request)
	case "check_session":
		return s.handleCheckSession(request)
	case "refresh_session":
		return s.handleRefreshSession(request)
	case "revoke_session":
		return s.handleRevokeSession(request)
	case "status":
		return s.handleStatus()
	case "sessions_list":
		return s.handleSessionsList()
	case "keys_list":
		return s.handleKeysList()
	default:
		log.Warn().
			Str("request_type", request.Type).
			Msg("Unknown request type")
		return &Response{
			Success:      false,
			ErrorCode:    "INVALID_REQUEST_TYPE",
			ErrorMessage: clientErrorMessage("INVALID_REQUEST_TYPE"),
		}
	}
}

// rateClassFor maps a request type to the budget it is charged against, and
// reports whether it is charged at all.
//
// The administrative reads (status, sessions_list, keys_list) are not: they name no
// account, so every one of them would share a single bucket, which is the shape of
// the bug this replaced. They are already bounded by being root-only on a
// local socket, and an operator running `oidc-admin` in a loop is not a threat
// model — whereas an operator whose `oidc-admin status` is refused while they are
// diagnosing an incident is a real cost.
func rateClassFor(requestType string) (RateClass, bool) {
	switch requestType {
	case "authenticate":
		return ClassAuthenticate, true
	case "check_session", "refresh_session", "revoke_session":
		return ClassSession, true
	default:
		return "", false
	}
}

// handleAuthenticate handles authentication requests
func (s *Server) handleAuthenticate(request *Request) *Response {
	// Convert to auth request
	authRequest := &auth.AuthRequest{
		UserID:     request.UserID,
		SourceIP:   request.SourceIP,
		UserAgent:  request.UserAgent,
		TargetHost: request.TargetHost,
		LoginType:  request.LoginType,
		DeviceID:   request.DeviceID,
		SessionID:  request.SessionID,
		Provider:   request.Provider,
		Timestamp:  time.Now(),
		Metadata:   requestMetadata(request.Metadata),
	}

	// Call broker
	authResponse, err := s.broker.Authenticate(authRequest)
	if err != nil {
		log.Error().
			Err(err).
			Str("user_id", request.UserID).
			Msg("Authentication failed")

		return &Response{
			Success:      false,
			ErrorCode:    "AUTHENTICATION_FAILED",
			ErrorMessage: clientErrorMessage("AUTHENTICATION_FAILED"),
		}
	}

	// Convert response
	response := &Response{
		Status:           authStatus(authResponse),
		Success:          authResponse.Success,
		UserID:           authResponse.UserID,
		Email:            authResponse.Email,
		Groups:           authResponse.Groups,
		SessionID:        authResponse.SessionID,
		DeviceCode:       authResponse.DeviceCode,
		DeviceURL:        authResponse.DeviceURL,
		ExpiresAt:        authResponse.ExpiresAt,
		SSHPublicKey:     authResponse.SSHPublicKey,
		RequiresDevice:   authResponse.RequiresDevice,
		RequiresApproval: authResponse.RequiresApproval,
		ErrorCode:        authResponse.ErrorCode,
		ErrorMessage:     authResponse.ErrorMessage,
		RiskScore:        authResponse.RiskScore,
		Metadata:         replyMetadata(authResponse.Metadata),
	}

	// Add formatted instructions based on login type
	if authResponse.RequiresDevice {
		s.setDeviceInstructions(response, request.LoginType, authResponse.QRCode)
	}

	return response
}

// handleCheckSession handles session check requests
func (s *Server) handleCheckSession(request *Request) *Response {
	authResponse, err := s.broker.CheckSession(request.SessionID, request.UserID)
	if err != nil {
		log.Error().
			Err(err).
			Str("session_id", request.SessionID).
			Msg("Session check failed")

		return &Response{
			Success:      false,
			ErrorCode:    "SESSION_CHECK_FAILED",
			ErrorMessage: clientErrorMessage("SESSION_CHECK_FAILED"),
		}
	}

	return &Response{
		Status:           authStatus(authResponse),
		Success:          authResponse.Success,
		UserID:           authResponse.UserID,
		Email:            authResponse.Email,
		Groups:           authResponse.Groups,
		SessionID:        authResponse.SessionID,
		ExpiresAt:        authResponse.ExpiresAt,
		SSHPublicKey:     authResponse.SSHPublicKey,
		RequiresDevice:   authResponse.RequiresDevice,
		RequiresApproval: authResponse.RequiresApproval,
		ErrorCode:        authResponse.ErrorCode,
		ErrorMessage:     authResponse.ErrorMessage,
		RiskScore:        authResponse.RiskScore,
		Metadata:         replyMetadata(authResponse.Metadata),
	}
}

// handleRefreshSession handles session refresh requests
func (s *Server) handleRefreshSession(request *Request) *Response {
	authResponse, err := s.broker.RefreshSession(request.SessionID, request.UserID)
	if err != nil {
		log.Error().
			Err(err).
			Str("session_id", request.SessionID).
			Msg("Session refresh failed")

		return &Response{
			Success:      false,
			ErrorCode:    "SESSION_REFRESH_FAILED",
			ErrorMessage: clientErrorMessage("SESSION_REFRESH_FAILED"),
		}
	}

	return &Response{
		Status:       authStatus(authResponse),
		Success:      authResponse.Success,
		UserID:       authResponse.UserID,
		Email:        authResponse.Email,
		Groups:       authResponse.Groups,
		SessionID:    authResponse.SessionID,
		ExpiresAt:    authResponse.ExpiresAt,
		SSHPublicKey: authResponse.SSHPublicKey,
		ErrorCode:    authResponse.ErrorCode,
		ErrorMessage: authResponse.ErrorMessage,
		RiskScore:    authResponse.RiskScore,
		Metadata:     replyMetadata(authResponse.Metadata),
	}
}

// handleRevokeSession ends a session at its owner's request. A session that is
// not there is SESSION_NOT_FOUND and another account's is FORBIDDEN, the answers
// check_session gives for the same two conditions; this answered both with
// SESSION_REVOCATION_FAILED, which the wire contract keeps for a handler that
// failed. The PAM module revokes at session close and reads SESSION_NOT_FOUND as
// "nothing left to retire" (#231).
func (s *Server) handleRevokeSession(request *Request) *Response {
	err := s.broker.RevokeSession(request.SessionID, request.UserID)
	if err == nil {
		return &Response{
			Status: StatusRevoked,
		}
	}

	log.Warn().
		Err(err).
		Str("session_id", request.SessionID).
		Msg("Session revocation refused")

	switch {
	case errors.Is(err, auth.ErrSessionNotFound):
		return &Response{
			Success:      false,
			ErrorCode:    "SESSION_NOT_FOUND",
			ErrorMessage: clientErrorMessage("SESSION_NOT_FOUND"),
		}
	case errors.Is(err, auth.ErrSessionForbidden):
		return &Response{
			Success:      false,
			ErrorCode:    "FORBIDDEN",
			ErrorMessage: clientErrorMessage("FORBIDDEN"),
		}
	default:
		return &Response{
			Success:      false,
			ErrorCode:    "SESSION_REVOCATION_FAILED",
			ErrorMessage: clientErrorMessage("SESSION_REVOCATION_FAILED"),
		}
	}
}

// formatInstructions formats instructions based on login type
func (s *Server) formatInstructions(loginType, deviceURL, deviceCode string) string {
	switch loginType {
	case "console":
		return auth.FormatConsoleInstructions(deviceURL, deviceCode)
	case "gui":
		return auth.FormatGUIInstructions(deviceURL, deviceCode)
	default: // ssh
		return auth.FormatDeviceInstructions(deviceURL, deviceCode)
	}
}

// sendErrorResponse sends an error response
func (s *Server) sendErrorResponse(conn net.Conn, errorCode, errorMessage string) {
	s.writeResponse(conn, &Response{
		Success:      false,
		ErrorCode:    errorCode,
		ErrorMessage: errorMessage,
	})
}
