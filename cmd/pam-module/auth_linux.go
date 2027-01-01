//go:build linux

package main

// The package's #cgo CFLAGS/LDFLAGS live in bridge_linux.go.
//
// Every unsafe.Pointer in this file and its siblings carries a `#nosec G103`
// annotation. G103 asks that uses of unsafe be audited, which is the right default
// — so rather than excluding the rule for the repository, each site says which of
// the two shapes it is:
//
//   - C.free(unsafe.Pointer(p)) — releasing a C.CString this function allocated.
//     There is no other way to spell it; C.CString returns *C.char and C.free takes
//     void*.
//   - (**C.char)(unsafe.Pointer(&slice[0])) — handing C the address of Go memory.
//     These obey cgo's pointer-passing rules: the slice outlives the call, the C
//     side does not retain the pointer past it, and the element type is a C type,
//     so nothing here can be moved or collected while C holds it.
//
// None of this is shipped. Since #198 the module PAM loads is compiled from C
// alone; these wrappers exist so `go test` can drive that C, because cgo is not
// permitted in _test.go files.

/*
#include <stdlib.h>
#include "cgo_bridge.h"

// A conversation function that records every message it is asked to show, so a
// test can see exactly what the user would. Messages are stored back to back, each
// NUL terminated; one that does not fit is dropped and counted in
// captured_overflow, so a test cannot mistake a full buffer for a short prompt.
static char captured[65536];
static size_t captured_len;
static int captured_overflow;
// The msg_style of each captured message, in order, so a test can tell a prompt
// from an informational message.
static int captured_styles[256];
static size_t captured_count;

static int capture_conv(int n, const struct pam_message **msg, struct pam_response **resp, void *appdata) {
    (void)appdata;
    for (int i = 0; i < n; i++) {
        size_t len = strlen(msg[i]->msg) + 1;
        if (len > sizeof(captured) - captured_len || captured_count == sizeof(captured_styles) / sizeof(captured_styles[0])) {
            captured_overflow++;
            continue;
        }
        memcpy(captured + captured_len, msg[i]->msg, len);
        captured_len += len;
        captured_styles[captured_count++] = msg[i]->msg_style;
    }
    *resp = calloc((size_t)n, sizeof(struct pam_response));
    return *resp == NULL ? PAM_BUF_ERR : PAM_SUCCESS;
}

// pam_start with the capturing conversation, after clearing the record. cgo cannot
// name a C static from Go, so the conversation and the record are reached only
// through this and captured_messages.
static int pam_start_capturing(const char *service, const char *user, pam_handle_t **handle) {
    static const struct pam_conv capturing_conv = { capture_conv, NULL };

    captured_len = 0;
    captured_overflow = 0;
    captured_count = 0;
    return pam_start(service, user, &capturing_conv, handle);
}

static int captured_style(size_t i) {
    return i < captured_count ? captured_styles[i] : -1;
}

// A conversation that records informational messages as capture_conv does and
// fails every prompt, as sshd's password-method conversation fails an echo-on one.
static int refusing_conv(int n, const struct pam_message **msg, struct pam_response **resp, void *appdata) {
    for (int i = 0; i < n; i++) {
        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF || msg[i]->msg_style == PAM_PROMPT_ECHO_ON) {
            return PAM_CONV_ERR;
        }
    }
    return capture_conv(n, msg, resp, appdata);
}

static int pam_start_refusing_prompts(const char *service, const char *user, pam_handle_t **handle) {
    static const struct pam_conv conv = { refusing_conv, NULL };

    captured_len = 0;
    captured_overflow = 0;
    captured_count = 0;
    return pam_start(service, user, &conv, handle);
}

static const char *captured_messages(size_t *len, int *dropped) {
    *len = captured_len;
    *dropped = captured_overflow;
    return captured;
}
*/
import "C"

import (
	"unsafe"

	"github.com/scttfrdmn/oidc-pam/pkg/pam"
)

// performAuthentication runs the C module's auth phase — the same code path
// pam_sm_authenticate takes — against the broker listening on socketPath, and
// returns the PAM result code it produced.
//
// The PAM handle is NULL, so no conversation messages are shown; everything else
// (the initial authenticate request, the device-flow polling loop, and the
// terminal-state mapping) behaves exactly as it does under a real PAM stack.
// This wrapper lives in a normal .go file because cgo is not permitted in
// _test.go files.
func performAuthentication(socketPath, username, service, rhost, tty string, timeoutSeconds int) pam.PAMResultCode {
	cSocketPath := C.CString(socketPath)
	cUsername := C.CString(username)
	cService := C.CString(service)
	cRhost := C.CString(rhost)
	cTTY := C.CString(tty)
	defer func() {
		C.free(unsafe.Pointer(cSocketPath)) // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cUsername))   // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cService))    // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cRhost))      // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cTTY))        // #nosec G103 -- cgo: freeing a C.CString allocation
	}()

	return pam.PAMResultCode(C.perform_authentication(nil, cSocketPath, cUsername, cService, cRhost, cTTY,
		C.int(timeoutSeconds)))
}

// pamHandle is a real pam_handle_t from pam_start. perform_authentication
// tolerates a NULL handle and then shows the user nothing, so a NULL one cannot
// exercise anything the PAM conversation touches; these tests need a handle whose
// items the module actually reads.
type pamHandle struct {
	h *C.pam_handle_t
}

// startPAMHandleWithoutConversation returns a handle whose PAM_CONV item holds no
// conversation function — what a service that never set one presents to the module
// (#168).
//
// libpam will not store a NULL conv *pointer* (pam_set_item refuses it), so a conv
// struct with a NULL function is the reachable shape of "no conversation", and it
// is the one that used to be called through. display_message guards both.
func startPAMHandleWithoutConversation(service, user string) (*pamHandle, pam.PAMResultCode) {
	cService := C.CString(service)
	cUser := C.CString(user)
	defer func() {
		C.free(unsafe.Pointer(cService)) // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cUser))    // #nosec G103 -- cgo: freeing a C.CString allocation
	}()

	var conv C.struct_pam_conv // zero value: no conversation function, no appdata
	var handle *C.pam_handle_t

	rc := pam.PAMResultCode(C.pam_start(cService, cUser, &conv, &handle))
	if rc != pam.PAMSuccess {
		return nil, rc
	}
	return &pamHandle{h: handle}, rc
}

// startPAMHandleCapturingMessages returns a handle whose conversation records
// every message the module shows; read them back with capturedMessages. The
// record is process-wide, so a test using it must not run in parallel with
// another that does.
func startPAMHandleCapturingMessages(service, user string) (*pamHandle, pam.PAMResultCode) {
	cService := C.CString(service)
	cUser := C.CString(user)
	defer func() {
		C.free(unsafe.Pointer(cService)) // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cUser))    // #nosec G103 -- cgo: freeing a C.CString allocation
	}()

	var handle *C.pam_handle_t
	rc := pam.PAMResultCode(C.pam_start_capturing(cService, cUser, &handle))
	if rc != pam.PAMSuccess {
		return nil, rc
	}
	return &pamHandle{h: handle}, rc
}

// startPAMHandleRefusingPrompts returns a handle whose conversation shows
// informational messages and fails every prompt.
func startPAMHandleRefusingPrompts(service, user string) (*pamHandle, pam.PAMResultCode) {
	cService := C.CString(service)
	cUser := C.CString(user)
	defer func() {
		C.free(unsafe.Pointer(cService)) // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cUser))    // #nosec G103 -- cgo: freeing a C.CString allocation
	}()

	var handle *C.pam_handle_t
	rc := pam.PAMResultCode(C.pam_start_refusing_prompts(cService, cUser, &handle))
	if rc != pam.PAMSuccess {
		return nil, rc
	}
	return &pamHandle{h: handle}, rc
}

// capturedMessages returns the messages shown through a handle from
// startPAMHandleCapturingMessages, in order, and how many were dropped because
// the record was full.
func capturedMessages() (messages []string, dropped int) {
	var size C.size_t
	var overflow C.int
	start := C.captured_messages(&size, &overflow)
	raw := C.GoBytes(unsafe.Pointer(start), C.int(size)) // #nosec G103 -- cgo: copying a C buffer into Go memory
	for len(raw) > 0 {
		end := 0
		for raw[end] != 0 {
			end++
		}
		messages = append(messages, string(raw[:end]))
		raw = raw[end+1:]
	}
	return messages, int(overflow)
}

// capturedStyles returns the msg_style of each message capturedMessages returns,
// in the same order.
func capturedStyles(n int) []int {
	styles := make([]int, n)
	for i := range styles {
		styles[i] = int(C.captured_style(C.size_t(i)))
	}
	return styles
}

// The conversation message styles, named from the headers.
const (
	pamTextInfo      = int(C.PAM_TEXT_INFO)
	pamPromptEchoOff = int(C.PAM_PROMPT_ECHO_OFF)
)

// pamConvErr is PAM_CONV_ERR, named from the headers.
const pamConvErr = pam.PAMResultCode(C.PAM_CONV_ERR)

// conversationAvailable exposes the module's check for a usable conversation.
func conversationAvailable(p *pamHandle) bool {
	return C.conversation_available(p.h) != 0
}

func (p *pamHandle) close() {
	C.pam_end(p.h, C.PAM_SUCCESS)
}

// smAuthenticate drives pam_sm_authenticate itself, so the module's argument
// parsing is part of what is exercised rather than being bypassed the way
// performAuthentication bypasses it.
func smAuthenticate(p *pamHandle, args []string) pam.PAMResultCode {
	argv, argc, free := cArgv(args)
	defer free()
	return pam.PAMResultCode(C.pam_sm_authenticate(p.h, 0, argc, argv))
}

// debugLoggingEnabled reports whether the module is currently logging at
// LOG_DEBUG. The module writes to syslog, which a test cannot read, so this is how
// a test observes that the `debug` argument of one invocation does not carry into
// the next (#168).
func debugLoggingEnabled() bool {
	return C.debug_logging_enabled() != 0
}

// classifyLoginTypeC exposes the C module's login-type classification so a Go
// test can assert it agrees with GetLoginType. The two must match: the login type
// decides how the broker formats the instructions and whether the module draws the
// QR art, and the C module and the Go client would otherwise describe the same
// login differently.
func classifyLoginTypeC(service, tty string) string {
	cService := C.CString(service)
	cTTY := C.CString(tty)
	defer func() {
		C.free(unsafe.Pointer(cService)) // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cTTY))     // #nosec G103 -- cgo: freeing a C.CString allocation
	}()

	return C.GoString(C.classify_login_type(cService, cTTY))
}

// acctMgmtVerdict exposes the C module's account-phase verdict to Go tests.
func acctMgmtVerdict() pam.PAMResultCode {
	return pam.PAMResultCode(C.acct_mgmt_verdict())
}

// brokerPending is the C module's BROKER_PENDING: classifyBrokerResponse's answer
// for a device flow that has been started but not finished, which is neither a
// grant nor a denial. Named from the header rather than written as -1 so the two
// cannot drift.
const brokerPending = int(C.BROKER_PENDING)

// classifyBrokerResponse runs the C module's decision over the exact bytes a broker
// would put on the wire — parse, then classify_response — and returns the PAM result
// code it reached, or brokerPending.
//
// This is the module's whole verdict on a reply, and until now nothing called it:
// both classify_response and map_error_code (now map_refusal) were static, the Go tests here drove them
// only indirectly through a fake broker that a real one resembles, and e2e cannot
// construct a malformed reply at all. A decision nothing tests is a decision that can
// be deleted without a single suite noticing (#197).
//
// The login is always for "testuser", the account every fixture names; see
// classifyBrokerResponseFor for a reply judged against another account.
func classifyBrokerResponse(response string) int {
	return classifyBrokerResponseFor(response, "testuser")
}

// classifyBrokerResponseFor is classifyBrokerResponse for a login as username: a
// grant is honoured only when the reply's user_id is that account.
func classifyBrokerResponseFor(response, username string) int {
	cResponse := C.CString(response)
	cUsername := C.CString(username)
	defer func() {
		C.free(unsafe.Pointer(cResponse)) // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cUsername)) // #nosec G103 -- cgo: freeing a C.CString allocation
	}()

	return int(C.classify_response_text(cResponse, cUsername))
}

// mapBrokerRefusal runs the C module's refusal -> PAM result mapping, the second
// half of the same decision: which kind of failure a refusal becomes.
//
// A nil argument is the NULL the module is handed whenever status or error_code is
// absent or is not a JSON string — the case a Go string cannot express, and one
// that has to stay a failure (#197).
func mapBrokerRefusal(status, code *string) pam.PAMResultCode {
	cString := func(s *string) *C.char {
		if s == nil {
			return nil
		}
		return C.CString(*s)
	}
	cStatus, cCode := cString(status), cString(code)
	defer func() {
		C.free(unsafe.Pointer(cStatus)) // #nosec G103 -- cgo: freeing a C.CString allocation (free(NULL) is a no-op)
		C.free(unsafe.Pointer(cCode))   // #nosec G103 -- cgo: freeing a C.CString allocation (free(NULL) is a no-op)
	}()

	return pam.PAMResultCode(C.map_refusal(cStatus, cCode))
}

// logSafe runs the C module's log_safe over s with a dstlen-byte buffer and
// returns what a log line would carry. A nil s is the NULL the module passes for
// an absent field. dstlen must be at least 1.
func logSafe(s *string, dstlen int) string {
	var cs *C.char
	if s != nil {
		cs = C.CString(*s)
		defer C.free(unsafe.Pointer(cs)) // #nosec G103 -- cgo: freeing a C.CString allocation
	}
	buf := (*C.char)(C.malloc(C.size_t(dstlen)))
	defer C.free(unsafe.Pointer(buf)) // #nosec G103 -- cgo: freeing a C.malloc allocation
	return C.GoString(C.log_safe(cs, buf, C.size_t(dstlen)))
}

// The PAM result codes and setcred flags the session phase uses (#231), named
// from the headers so they cannot drift. pkg/pam spells out only the codes the
// broker client returns.
const (
	pamSessionErr   = pam.PAMResultCode(C.PAM_SESSION_ERR)
	pamCredUnavail  = pam.PAMResultCode(C.PAM_CRED_UNAVAIL)
	pamCredExpired  = pam.PAMResultCode(C.PAM_CRED_EXPIRED)
	pamCredErr      = pam.PAMResultCode(C.PAM_CRED_ERR)
	pamEstablish    = int(C.PAM_ESTABLISH_CRED)
	pamDeleteCred   = int(C.PAM_DELETE_CRED)
	pamReinitialize = int(C.PAM_REINITIALIZE_CRED)
	pamRefreshCred  = int(C.PAM_REFRESH_CRED)
	pamSilent       = int(C.PAM_SILENT)
)

// cArgv copies args into C strings for a pam_sm_* call; call the returned
// function to free them.
func cArgv(args []string) (**C.char, C.int, func()) {
	argv := make([]*C.char, len(args))
	for i, a := range args {
		argv[i] = C.CString(a)
	}
	free := func() {
		for _, arg := range argv {
			C.free(unsafe.Pointer(arg)) // #nosec G103 -- cgo: freeing a C.CString allocation
		}
	}
	var argvPtr **C.char
	if len(argv) > 0 {
		argvPtr = (**C.char)(unsafe.Pointer(&argv[0])) // #nosec G103 -- cgo: passing the address of Go-allocated memory to C
	}
	return argvPtr, C.int(len(args)), free
}

// smSetcred, smOpenSession and smCloseSession drive the module's later phases
// directly, as smAuthenticate drives the auth phase.
func smSetcred(p *pamHandle, flags int, args []string) pam.PAMResultCode {
	argv, argc, free := cArgv(args)
	defer free()
	return pam.PAMResultCode(C.pam_sm_setcred(p.h, C.int(flags), argc, argv))
}

func smOpenSession(p *pamHandle, args []string) pam.PAMResultCode {
	argv, argc, free := cArgv(args)
	defer free()
	return pam.PAMResultCode(C.pam_sm_open_session(p.h, 0, argc, argv))
}

func smCloseSession(p *pamHandle, args []string) pam.PAMResultCode {
	argv, argc, free := cArgv(args)
	defer free()
	return pam.PAMResultCode(C.pam_sm_close_session(p.h, 0, argc, argv))
}

// getenv reads a variable from the handle's PAM environment — the one sshd
// copies into the user's shell.
func (p *pamHandle) getenv(name string) (string, bool) {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName)) // #nosec G103 -- cgo: freeing a C.CString allocation
	v := C.pam_getenv(p.h, cName)
	if v == nil {
		return "", false
	}
	return C.GoString(v), true
}

// putenv sets ("NAME=value") or deletes ("NAME") a PAM environment variable.
func (p *pamHandle) putenv(nameValue string) pam.PAMResultCode {
	cNameValue := C.CString(nameValue)
	defer C.free(unsafe.Pointer(cNameValue)) // #nosec G103 -- cgo: freeing a C.CString allocation
	return pam.PAMResultCode(C.pam_putenv(p.h, cNameValue))
}

// revokeBrokerSession runs the module's revocation request and its reading of
// the reply.
func revokeBrokerSession(socketPath, sessionID, username string) pam.PAMResultCode {
	cSocketPath := C.CString(socketPath)
	cSessionID := C.CString(sessionID)
	cUsername := C.CString(username)
	defer func() {
		C.free(unsafe.Pointer(cSocketPath)) // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cSessionID))  // #nosec G103 -- cgo: freeing a C.CString allocation
		C.free(unsafe.Pointer(cUsername))   // #nosec G103 -- cgo: freeing a C.CString allocation
	}()
	return pam.PAMResultCode(C.revoke_broker_session(cSocketPath, cSessionID, cUsername))
}
