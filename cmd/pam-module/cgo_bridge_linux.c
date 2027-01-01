// _FORTIFY_SOURCE has to be defined before the first system header is included,
// which is why it is here and not a -D in the build. It is a floor, not an
// assignment: a distribution whose compiler already asks for a higher level (3,
// on current Ubuntu) keeps it, and stating it on the command line instead would
// quietly downgrade that and warn about the redefinition. It needs -O to do
// anything, which scripts/build-pam-module.sh and cgo both supply.
#ifndef _FORTIFY_SOURCE
#define _FORTIFY_SOURCE 2
#endif

#include "cgo_bridge.h"
#include <stdarg.h>
#include <stdio.h>
#include <time.h>
#include <poll.h>
#include <json-c/json.h>

// Total time budget for reading a complete broker response, in milliseconds.
//
// Total across every poll() and recv() of one read, not per poll — see
// receive_auth_response_within, where a per-poll reading of this number meant a
// read could last days (#196). It is well inside sshd's default LoginGraceTime of
// 120 s, which is the deadline that matters: past that sshd tears the pre-auth
// child down itself and the user is left with a dropped connection and no reason
// for it.
#define RESPONSE_READ_TIMEOUT_MS 30000

// The read budget for a broker reply at session close (#231). Short, because
// nothing waits on the answer except a disconnect: sshd closes the session as the
// connection goes away, and a stalled broker must not hold that up for the 30 s an
// authentication can afford. The key still expires on its own if the revocation
// does not arrive.
#define TEARDOWN_READ_TIMEOUT_MS 5000

// Where the auth phase leaves the broker session for the session phase; see
// record_session. The PAM data item is the one the module trusts. The PAM
// environment variable is only the courier sshd needs, and is deleted as soon as
// a later phase has taken the value from it.
#define SESSION_DATA_NAME "pam_oidc_session_id"
#define SESSION_ENV_NAME "PAM_OIDC_SESSION_ID"

// The most of one untrusted string a log line carries; see log_safe. A field is a
// status, a code, an account or a session ID, and a message is error_message.
#define LOG_FIELD_LEN 256
#define LOG_MESSAGE_LEN 512
#define LOG_REQUEST_LEN 4096

// log_safe into a buffer that lives as long as the enclosing block, so a log call
// can escape its arguments in place: log_pam_message(..., "%s", SAFE(username)).
#define SAFE_LEN(s, n) log_safe((s), (char[n]){0}, (n))
#define SAFE(s) SAFE_LEN((s), LOG_FIELD_LEN)

// Whether this invocation logs at LOG_DEBUG, taken from the module arguments by
// parse_arguments.
//
// It has to be a global because log_pam_message is one, but it must not carry
// state from one invocation to the next: pam_sm_authenticate runs inside sshd,
// which serves many logins from one process and may run more than one service's
// stack there. Setting the flag and never clearing it meant a single `debug` on
// any stack turned on debug logging for every later authentication in that
// process, including those of services that did not ask for it (#168).
// parse_arguments now assigns this on every entry into the module, so an
// invocation gets exactly what its own arguments asked for.
static int debug_enabled = 0;

// The compiled-in default must fit in pam_oidc_options.socket_path, which is
// itself sized to the platform's sockaddr_un.sun_path.
_Static_assert(sizeof(SOCKET_PATH) <= MAX_SOCKET_PATH,
               "default SOCKET_PATH does not fit in pam_oidc_options.socket_path");

// Helper function to log messages
void log_pam_message(int priority, const char *format, ...) {
    if (!debug_enabled && priority == LOG_DEBUG) {
        return;
    }
    
    va_list args;
    va_start(args, format);
    
    openlog(PAM_MODULE_NAME, LOG_PID, LOG_AUTHPRIV);
    vsyslog(priority, format, args);
    closelog();
    
    va_end(args);
}

// Copy src into dst for a log line, replacing anything that could forge a line or
// reach a terminal as an escape sequence with '?': C0 controls, DEL, C1 controls
// (U+0080-U+009F), U+2028, U+2029, and any byte that is not part of well-formed
// UTF-8. That is the set the broker strips from reply fields
// (security.DisallowedTerminalRune), plus malformed bytes, because a lone 0x9B is
// CSI to a terminal reading Latin-1 even though it is not UTF-8. The output is cut
// at a character boundary to fit dstlen. NULL becomes "(none)".
//
// The strings logged here come from the broker's reply or from the client (the
// PAM username, rhost and tty), and none of them is the module's to trust:
// syslog and journald keep them raw, and an administrator reads them in a
// terminal (#230, oauth2-pam#49).
const char *log_safe(const char *src, char *dst, size_t dstlen) {
    size_t in = 0, out = 0;
    const unsigned char *s = (const unsigned char *)src;

    if (dst == NULL || dstlen == 0) {
        return "";
    }
    if (src == NULL) {
        src = "(none)";
        s = (const unsigned char *)src;
    }

    while (s[in] != '\0') {
        unsigned char b = s[in];
        size_t len = 1, i;
        int safe = 1;

        if (b < 0x80) {
            safe = b >= 0x20 && b != 0x7f;
        } else if (b >= 0xc2 && b <= 0xdf) {
            len = 2;
        } else if (b >= 0xe0 && b <= 0xef) {
            len = 3;
        } else if (b >= 0xf0 && b <= 0xf4) {
            len = 4;
        } else {
            safe = 0; // a continuation byte, or a lead byte UTF-8 never uses
        }
        for (i = 1; safe && i < len; i++) {
            if ((s[in + i] & 0xc0) != 0x80) {
                safe = 0; // truncated sequence, including one cut by the NUL
            }
        }
        if (!safe) {
            len = 1; // malformed: replace this byte and look again at the next
        } else if ((len == 2 && b == 0xc2 && s[in + 1] <= 0x9f) ||
                   (len == 3 && b == 0xe2 && s[in + 1] == 0x80 &&
                    (s[in + 2] == 0xa8 || s[in + 2] == 0xa9))) {
            safe = 0; // C1, or U+2028/U+2029: well formed, so the whole character goes
        }

        if (out + (safe ? len : 1) >= dstlen) {
            break;
        }
        if (safe) {
            memcpy(dst + out, s + in, len);
            out += len;
        } else {
            dst[out++] = '?';
        }
        in += len;
    }
    dst[out] = '\0';
    return dst;
}

// Whether debug logging is in force right now. This is a separate function so a
// Go test can watch the flag across two invocations — the module writes to syslog,
// which a test cannot read. See TestDebugFlagDoesNotOutliveItsInvocation.
int debug_logging_enabled(void) {
    return debug_enabled;
}

// Connect to the OIDC authentication broker
int connect_to_broker(const char *socket_path) {
    int sock;
    struct sockaddr_un addr;
    size_t path_len;

    log_pam_message(LOG_DEBUG, "Connecting to broker at %s", socket_path);

    // Refuse rather than silently truncate: a truncated path would connect to
    // the wrong socket, or to none at all with a confusing error.
    path_len = strlen(socket_path);
    if (path_len == 0 || path_len >= sizeof(addr.sun_path)) {
        log_pam_message(LOG_ERR, "Invalid broker socket path length: %zu", path_len);
        return -1;
    }

    sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock == -1) {
        log_pam_message(LOG_ERR, "Failed to create socket: %s", strerror(errno));
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, socket_path, path_len + 1);

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == -1) {
        log_pam_message(LOG_ERR, "Failed to connect to broker: %s", strerror(errno));
        close(sock);
        return -1;
    }
    
    log_pam_message(LOG_DEBUG, "Successfully connected to broker");
    return sock;
}

// Get user information from PAM handle.
//
// An item the service never set comes back as PAM_SUCCESS with a NULL pointer, so
// every one of these needs the substitute applied on NULL as well as on failure.
// Testing only the return value left *rhost or *tty NULL, and the next thing that
// happens to them is json_object_new_string(), i.e. strlen(NULL) — a crash of the
// auth child, which under sshd is the login. PAM_RHOST is unset for every local
// service (su, sudo, login, cron), and PAM_TTY for anything that is not on a
// terminal (#168).
int get_user_info(pam_handle_t *pamh, const char **username, const char **service, const char **rhost, const char **tty) {
    int retval;

    // Get username
    retval = pam_get_user(pamh, username, NULL);
    if (retval != PAM_SUCCESS) {
        log_pam_message(LOG_ERR, "Failed to get username: %s", pam_strerror(pamh, retval));
        return retval;
    }
    if (*username == NULL) {
        log_pam_message(LOG_ERR, "PAM returned no username");
        return PAM_USER_UNKNOWN;
    }

    // Get service name
    retval = pam_get_item(pamh, PAM_SERVICE, (const void**)service);
    if (retval != PAM_SUCCESS) {
        log_pam_message(LOG_WARNING, "Failed to get service name: %s", pam_strerror(pamh, retval));
    }
    if (retval != PAM_SUCCESS || *service == NULL) {
        *service = "unknown";
    }

    // Get remote host
    retval = pam_get_item(pamh, PAM_RHOST, (const void**)rhost);
    if (retval != PAM_SUCCESS || *rhost == NULL) {
        *rhost = "localhost";
    }

    // Get TTY
    retval = pam_get_item(pamh, PAM_TTY, (const void**)tty);
    if (retval != PAM_SUCCESS || *tty == NULL) {
        *tty = "unknown";
    }

    log_pam_message(LOG_DEBUG, "User info - username: %s, service: %s, rhost: %s, tty: %s",
                    SAFE(*username), SAFE(*service), SAFE(*rhost), SAFE(*tty));
    
    return PAM_SUCCESS;
}

// Classify the login as one of the three login types protocol version 1 defines,
// or "" when it is none of them. The broker uses it to format the device-flow
// instructions and records it in the audit trail; an empty one is omitted from the
// request, which the broker treats as ssh. It used to be "unknown", which version 1
// refuses (#179). This must agree with GetLoginType in pkg/pam, so that the two
// clients describe the same login the same way; see
// TestLoginTypeClassificationMatchesGo.
const char *classify_login_type(const char *service, const char *tty) {
    if (service == NULL) {
        service = "";
    }
    if (tty == NULL) {
        tty = "";
    }

    if (strcmp(service, "sshd") == 0) {
        return "ssh";
    }
    if (strcmp(service, "gdm") == 0 || strcmp(service, "lightdm") == 0 ||
        strcmp(service, "sddm") == 0) {
        return "gui";
    }
    if (strncmp(tty, "tty", 3) == 0) {
        return "console";
    }
    return "";
}

// Derive the request's source_ip from PAM_RHOST: where the login is coming from.
//
// (#169) Returns NULL unless rhost really is an address. source_ip carries an
// address or nothing, and sshd hands PAM a resolved hostname when UseDNS is on;
// passing that through would be worse than omitting it, because the broker's
// network policies and IP allowlists would then evaluate a string that is not a
// location and nothing downstream re-resolves it. The unabridged rhost still goes
// out in metadata.rhost, which is audit context and decides nothing.
static const char *source_ip_from_rhost(const char *rhost) {
    char addr[MAX_SOURCE_IP_LEN + 1];
    struct in_addr v4;
    struct in6_addr v6;
    char *zone;
    size_t len;

    if (rhost == NULL) {
        return NULL;
    }
    len = strlen(rhost);
    if (len == 0 || len > MAX_SOURCE_IP_LEN) {
        return NULL;
    }

    // A zone ("fe80::1%eth0") names an interface on the sending host, which
    // inet_pton will not parse, so it is validated without and sent with.
    memcpy(addr, rhost, len);
    addr[len] = '\0';
    zone = strchr(addr, '%');
    if (zone != NULL) {
        *zone = '\0';
    }

    if (inet_pton(AF_INET, addr, &v4) == 1 || inet_pton(AF_INET6, addr, &v6) == 1) {
        return rhost;
    }
    return NULL;
}

// The request's target_host: the host being logged *into*, which is this one.
//
// (#169) Returns NULL rather than a guess when the name cannot be had or does not
// fit, since a wrong target_host selects the wrong per-resource policy.
static const char *this_host(char *buf, size_t size) {
    if (gethostname(buf, size) != 0) {
        return NULL; // includes ENAMETOOLONG: a truncated hostname is a wrong one
    }
    buf[size - 1] = '\0'; // POSIX does not promise termination on truncation
    if (buf[0] == '\0') {
        return NULL;
    }
    return buf;
}

// Send authentication request to broker
int send_auth_request(int sock, const char *username, const char *service, const char *rhost, const char *tty) {
    json_object *request = json_object_new_object();
    json_object *type = json_object_new_string("authenticate");
    json_object *user_id = json_object_new_string(username);
    json_object *metadata = json_object_new_object();
    json_object *service_obj = json_object_new_string(service);
    json_object *tty_obj = json_object_new_string(tty);

    const char *login_type_str = classify_login_type(service, tty);
    const char *source_ip = source_ip_from_rhost(rhost);
    char host_buf[MAX_TARGET_HOST_LEN + 1];
    const char *target_host = this_host(host_buf, sizeof(host_buf));
    char pid_buf[24];

    // Add metadata
    json_object_object_add(metadata, "service", service_obj);
    json_object_object_add(metadata, "tty", tty_obj);
    // metadata is a string-to-string map in version 1 (#179), so the pid goes as
    // decimal text; a number here is a request the broker refuses to decode.
    snprintf(pid_buf, sizeof(pid_buf), "%ld", (long)getpid());
    json_object_object_add(metadata, "pid", json_object_new_string(pid_buf));
    if (rhost != NULL && rhost[0] != '\0') {
        json_object_object_add(metadata, "rhost", json_object_new_string(rhost));
    }

    // Build request. Each value is added exactly once and owned by the tree, so
    // a single json_object_put(request) frees everything (L-11: previously the
    // login_type object was allocated but never attached, leaking each call).
    json_object_object_add(request, "protocol_version", json_object_new_int(PROTOCOL_VERSION));
    json_object_object_add(request, "type", type);
    json_object_object_add(request, "user_id", user_id);
    if (login_type_str[0] != '\0') {
        json_object_object_add(request, "login_type", json_object_new_string(login_type_str));
    }
    // (#169) Both fields are omitted rather than sent empty when unknown: absent
    // and empty mean the same thing to the broker, and an omitted field is the one
    // the wire protocol describes. This used to send rhost as target_host and no
    // source_ip at all, which inverted the two ends of the connection.
    if (source_ip != NULL) {
        json_object_object_add(request, "source_ip", json_object_new_string(source_ip));
    }
    if (target_host != NULL) {
        json_object_object_add(request, "target_host", json_object_new_string(target_host));
    }
    json_object_object_add(request, "metadata", metadata);

    // Convert to string
    const char *request_str = json_object_to_json_string(request);
    size_t request_len = strlen(request_str);
    
    log_pam_message(LOG_DEBUG, "Sending auth request: %s", SAFE_LEN(request_str, LOG_REQUEST_LEN));
    
    // Send request — retry until all bytes are sent
    ssize_t total_sent = 0;
    while (total_sent < (ssize_t)request_len) {
        ssize_t sent = send(sock, request_str + total_sent, request_len - total_sent, 0);
        if (sent == -1) {
            log_pam_message(LOG_ERR, "Failed to send request: %s", strerror(errno));
            json_object_put(request);
            return -1;
        }
        total_sent += sent;
    }
    
    json_object_put(request);
    return 0;
}

// Send a session-status request to the broker.
//
// user_id is required as well as session_id: Broker.CheckSession rejects a
// session whose owner does not match the requesting user with FORBIDDEN, so
// omitting it would make every poll fail.
// Send one of the session verbs. check_session and revoke_session carry the same
// two fields: the session the broker handed out, and the account it belongs to.
static int send_session_request(int sock, const char *type, const char *session_id, const char *username) {
    json_object *request = json_object_new_object();

    json_object_object_add(request, "protocol_version", json_object_new_int(PROTOCOL_VERSION));
    json_object_object_add(request, "type", json_object_new_string(type));
    json_object_object_add(request, "session_id", json_object_new_string(session_id));
    json_object_object_add(request, "user_id", json_object_new_string(username));

    const char *request_str = json_object_to_json_string(request);
    size_t request_len = strlen(request_str);

    log_pam_message(LOG_DEBUG, "Sending %s request: %s", type, SAFE_LEN(request_str, LOG_REQUEST_LEN));

    ssize_t total_sent = 0;
    while (total_sent < (ssize_t)request_len) {
        ssize_t sent = send(sock, request_str + total_sent, request_len - total_sent, 0);
        if (sent == -1) {
            log_pam_message(LOG_ERR, "Failed to send %s request: %s", type, strerror(errno));
            json_object_put(request);
            return -1;
        }
        total_sent += sent;
    }

    json_object_put(request);
    return 0;
}

int send_check_session_request(int sock, const char *session_id, const char *username) {
    return send_session_request(sock, "check_session", session_id, username);
}

// Milliseconds on a monotonic clock. The same clock as monotonic_seconds() below,
// and for the same reason — a wall-clock adjustment mid-login must not extend or
// collapse a budget — in the unit poll() takes, so that the last poll of a read
// gets whatever sub-second remainder is left rather than having it rounded down to
// a non-blocking poll.
static long long monotonic_millis(void) {
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        // Should not happen; degrade to the realtime clock rather than reading with
        // no deadline at all. long long, because seconds-since-epoch expressed in
        // milliseconds does not fit a 32-bit long.
        return (long long)time(NULL) * 1000LL;
    }
    return (long long)ts.tv_sec * 1000LL + (long long)ts.tv_nsec / 1000000LL;
}

// Receive authentication response from broker, with total_timeout_ms as the time
// budget for the whole read.
//
// The broker writes a single newline-delimited JSON object (json.Encoder.Encode
// appends '\n'). A single recv() can return only the first TCP segment, which
// truncates large responses and breaks JSON parsing. Loop on recv() until the
// newline delimiter is seen, the buffer is full, or the connection closes,
// bounded by a total read timeout so a stalled/hostile broker cannot hang the
// PAM stack.
//
// The deadline is taken once, before the loop, and every poll() gets only what is
// left of it. Handing the full budget to each poll() is what #196 was: the timeout
// was per-poll, so a peer that sent one byte just inside each window reset the
// clock, and the real bound was one window per byte of the buffer —
// MAX_RESPONSE_SIZE-1 = 16 383 windows of 30 s, about 5.7 days — with a login held
// open and an sshd pre-auth child pinned for all of it. Bounding the byte count
// (#162) bounds how many windows there are, not how long they last, and the comment
// above promised a total bound that the code did not have.
//
// The number this has to be measured against is sshd's LoginGraceTime, which
// defaults to 120 s. Past that sshd kills the pre-auth child itself, so a module
// that is still waiting produces the worst possible outcome for the user: the
// connection drops with nothing said about why, and nothing in auth.log naming the
// broker. A 30 s bound per read (RESPONSE_READ_TIMEOUT_MS) keeps the module inside
// that: DEFAULT_AUTH_TIMEOUT (90 s) of device-flow polling plus at most one final
// read is 120 s — at the limit rather than past it — and it keeps the module, not
// sshd, the one that decides a stalled broker is a denial. Raising `timeout=` above
// DEFAULT_AUTH_TIMEOUT needs a matching LoginGraceTime, as cgo_bridge.h says where
// that timeout is defined.
//
// The budget is a parameter so a test can drive the bound with a short one rather
// than waiting out the shipped 30 s; the module itself always reads through
// receive_auth_response, which supplies the real RESPONSE_READ_TIMEOUT_MS (#196).
int receive_auth_response_within(int sock, char *response, size_t response_size, int total_timeout_ms) {
    if (response_size == 0) {
        return RECV_ERROR;
    }

    size_t total = 0;
    const size_t cap = response_size - 1; // reserve space for NUL
    const long long deadline = monotonic_millis() + (total_timeout_ms > 0 ? total_timeout_ms : 0);

    while (total < cap) {
        struct pollfd pfd;
        long long remaining_ms = deadline - monotonic_millis();

        // The budget is gone. This is also the EINTR path's bound: a signal used to
        // send the loop back to a fresh full window (#196).
        if (remaining_ms <= 0) {
            log_pam_message(LOG_ERR,
                            "Broker response read budget of %dms exhausted after %zu bytes; "
                            "giving up rather than outliving sshd's LoginGraceTime",
                            total_timeout_ms, total);
            return RECV_ERROR;
        }

        pfd.fd = sock;
        pfd.events = POLLIN;

        int pr = poll(&pfd, 1, (int)remaining_ms);
        if (pr == 0) {
            log_pam_message(LOG_ERR,
                            "Timed out waiting for broker response (%dms budget, %zu bytes read)",
                            total_timeout_ms, total);
            return RECV_ERROR;
        }
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_pam_message(LOG_ERR, "poll() failed waiting for response: %s", strerror(errno));
            return RECV_ERROR;
        }

        ssize_t received = recv(sock, response + total, cap - total, 0);
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_pam_message(LOG_ERR, "Failed to receive response: %s", strerror(errno));
            return RECV_ERROR;
        }
        if (received == 0) {
            // Connection closed by broker. Accept whatever we have if it forms a
            // complete line; otherwise treat as an error.
            break;
        }

        total += (size_t)received;
        response[total] = '\0';

        // Stop as soon as we have a complete newline-delimited message.
        if (memchr(response, '\n', total) != NULL) {
            break;
        }
    }

    if (total == 0) {
        log_pam_message(LOG_ERR, "Connection closed by broker before any response");
        return RECV_ERROR;
    }

    response[total] = '\0';

    // A full buffer with no end of message in it is the beginning of a response,
    // not a response. Returning success here is what made #162 silent: the caller
    // handed the truncated JSON to json_tokener_parse, which failed, and every
    // login on the host was refused with nothing to go on but "Failed to parse
    // broker response". The broker is responsible for not sending more than
    // MAX_RESPONSE_SIZE; this is what happens when it does anyway.
    if (total >= cap && memchr(response, '\n', total) == NULL) {
        log_pam_message(LOG_ERR,
                        "Broker response does not fit this module's %zu-byte buffer "
                        "(%zu bytes read with no end of message)",
                        response_size, total);
        return RECV_RESPONSE_TOO_LARGE;
    }

    // The size, never the body. A response carries the live device code, the
    // user's email and groups, and whatever else the broker<->module contract
    // grows next; this module cannot know what is in one. syslog is not the place
    // for it — LOG_AUTHPRIV is retained, shipped off the host and readable by
    // everyone who can read auth.log, and `debug` is turned on by an operator
    // debugging a login, not by the user whose response it is (#168).
    log_pam_message(LOG_DEBUG, "Received %zu-byte broker response", total);

    return RECV_OK;
}

// Receive a broker response under the module's own read budget. This is the only
// entry point the module itself uses; RESPONSE_READ_TIMEOUT_MS is the total, not a
// per-poll allowance (#196).
int receive_auth_response(int sock, char *response, size_t response_size) {
    return receive_auth_response_within(sock, response, response_size, RESPONSE_READ_TIMEOUT_MS);
}

// Display message to user
int display_message(pam_handle_t *pamh, const char *message) {
    struct pam_message msg;
    const struct pam_message *msgp = &msg;
    struct pam_response *resp = NULL;
    struct pam_conv *conv;
    int retval;
    
    retval = pam_get_item(pamh, PAM_CONV, (const void**)&conv);
    if (retval != PAM_SUCCESS) {
        log_pam_message(LOG_ERR, "Failed to get conversation function: %s", pam_strerror(pamh, retval));
        return retval;
    }

    // PAM_SUCCESS does not promise a usable conversation. A service that set none,
    // or set one with a NULL function, hands back exactly this — and calling
    // through it killed the auth child mid-login, which under sshd is the login
    // itself (#168). Nothing can be shown to this user, which is not a reason to
    // crash: the caller carries on and the login can still be completed from the
    // device code the user already has, or it times out and is refused.
    if (conv == NULL || conv->conv == NULL) {
        log_pam_message(LOG_WARNING, "No PAM conversation function available; not showing message to user");
        return PAM_CONV_ERR;
    }

    msg.msg_style = PAM_TEXT_INFO;
    msg.msg = message;

    retval = conv->conv(1, &msgp, &resp, conv->appdata_ptr);
    if (retval != PAM_SUCCESS) {
        log_pam_message(LOG_ERR, "Failed to display message: %s", pam_strerror(pamh, retval));
        return retval;
    }
    
    if (resp) {
        if (resp->resp) {
            free(resp->resp);
        }
        free(resp);
    }
    
    return PAM_SUCCESS;
}

// Parse module arguments
// Parse the module arguments from /etc/pam.d/<service> into opts, which is
// always fully initialized to the defaults first.
//
// These arguments come from a root-owned PAM configuration file and are
// therefore trusted, unlike oidc-pam-helper's argv, which may come from an
// unprivileged caller (see L-6). Recognized arguments:
//
//   debug             Log at LOG_DEBUG to syslog, for this invocation only.
//   socket=<path>     Absolute path to the broker's Unix socket. Defaults to
//                     SOCKET_PATH, which matches the broker's own default for
//                     server.socket_path.
//   timeout=<seconds> How long to wait for the user to complete the device
//                     authorization flow. Clamped to
//                     [MIN_AUTH_TIMEOUT, MAX_AUTH_TIMEOUT]; this is the only
//                     place that bound is applied, so perform_authentication
//                     can be driven with a short budget from tests.
//
// Anything else is ignored with a warning, so a typo or a stale argument shows
// up in the log instead of silently doing nothing.
void parse_arguments(int argc, const char **argv, pam_oidc_options *opts) {
    int i;

    // Defaults first, so a caller can rely on opts being complete even when
    // argc is 0 or an argument is rejected below.
    memset(opts, 0, sizeof(*opts));
    memcpy(opts->socket_path, SOCKET_PATH, sizeof(SOCKET_PATH));
    opts->timeout_s = DEFAULT_AUTH_TIMEOUT;

    // Debug is settled before anything else is parsed: this assignment is what
    // stops a previous invocation's `debug` from still being in force (#168), and
    // doing it in its own pass means the messages logged below obey this
    // invocation's arguments whatever order they arrive in.
    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "debug") == 0) {
            opts->debug = 1;
        }
    }
    debug_enabled = opts->debug;
    if (opts->debug) {
        log_pam_message(LOG_DEBUG, "Debug mode enabled");
    }

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "debug") == 0) {
            continue; // handled above
        } else if (strncmp(argv[i], "socket=", 7) == 0) {
            const char *path = argv[i] + 7;
            size_t len = strlen(path);

            if (path[0] != '/') {
                log_pam_message(LOG_ERR, "Ignoring socket= argument: path must be absolute (got '%s'); using %s",
                                path, opts->socket_path);
            } else if (len >= sizeof(opts->socket_path)) {
                log_pam_message(LOG_ERR, "Ignoring socket= argument: path is %zu bytes, limit is %zu; using %s",
                                len, sizeof(opts->socket_path) - 1, opts->socket_path);
            } else {
                memcpy(opts->socket_path, path, len + 1);
                log_pam_message(LOG_DEBUG, "Using broker socket: %s", opts->socket_path);
            }
        } else if (strncmp(argv[i], "timeout=", 8) == 0) {
            const char *value = argv[i] + 8;
            char *end = NULL;
            long seconds;

            errno = 0;
            seconds = strtol(value, &end, 10);
            if (errno != 0 || end == value || *end != '\0') {
                log_pam_message(LOG_ERR, "Ignoring timeout= argument: '%s' is not a number; using %d",
                                value, opts->timeout_s);
            } else if (seconds < MIN_AUTH_TIMEOUT || seconds > MAX_AUTH_TIMEOUT) {
                log_pam_message(LOG_ERR, "Ignoring timeout=%ld: outside [%d, %d]; using %d",
                                seconds, MIN_AUTH_TIMEOUT, MAX_AUTH_TIMEOUT, opts->timeout_s);
            } else {
                opts->timeout_s = (int)seconds;
                log_pam_message(LOG_DEBUG, "Device authorization timeout: %d seconds", opts->timeout_s);
            }
        } else if (strncmp(argv[i], "config=", 7) == 0) {
            // Accepted for compatibility with configs shipped before v0.4.3.
            // This module reads no configuration file of its own; everything
            // comes from the broker over the socket.
            log_pam_message(LOG_WARNING, "Ignoring config=%s: pam_oidc reads no configuration file", argv[i] + 7);
        } else {
            log_pam_message(LOG_WARNING, "Ignoring unrecognized module argument: %s", argv[i]);
        }
    }
}

// BROKER_PENDING — the sentinel for a device flow that has been started but not yet
// completed — lives in cgo_bridge.h so that a test can name the same value the
// decision returns rather than restating -1 (#197).

// Read a string field, or NULL if it is absent, JSON null, or not a JSON string.
// The result points into obj and is only valid while obj is alive.
//
// The type is checked for the same reason it is checked on `success` (#201):
// json_object_get_string does not read a string, it *renders* whatever it is
// given, so `"session_id":{"a":1}` came back as the literal text `{ "a": 1 }` and
// `"error_code":404` as `"404"`. A value of the wrong type is not a value the
// broker's contract can express, and inventing one from it — then sending it back
// as the session to poll — is worse than reporting that the field is missing.
// json_object_is_type answers false for the NULL that json_object_object_get_ex
// hands back for a JSON null, so that case needs no separate test.
static const char *json_get_string(json_object *obj, const char *key) {
    json_object *field = NULL;

    if (!json_object_object_get_ex(obj, key, &field) ||
        !json_object_is_type(field, json_type_string)) {
        return NULL;
    }
    return json_object_get_string(field);
}

// Read the poll interval the broker asked for, clamped into a sane range. An
// absent, non-numeric or out-of-range value falls back to DEFAULT_POLL_INTERVAL
// rather than being trusted.
static int response_poll_interval(json_object *obj) {
    json_object *metadata = NULL, *field = NULL;
    int interval;

    if (!json_object_object_get_ex(obj, "metadata", &metadata) || metadata == NULL) {
        return DEFAULT_POLL_INTERVAL;
    }
    if (!json_object_object_get_ex(metadata, "polling_interval", &field)) {
        return DEFAULT_POLL_INTERVAL;
    }
    // Version 1 sends it as a string, because reply metadata is a string map
    // (#179); a broker before that sent a JSON number, which is still accepted.
    // The string is parsed here rather than by json_object_get_int, which renders
    // whatever it is given — it answers 1 for `true` — and accepts "30abc" as 30. A
    // string must be decimal digits and nothing else. json_object_is_type answers
    // false for the NULL a JSON null produces, so that case needs no separate test.
    if (json_object_is_type(field, json_type_string)) {
        const char *text = json_object_get_string(field);
        char *end = NULL;
        long parsed;

        if (text == NULL || text[0] < '0' || text[0] > '9') {
            return DEFAULT_POLL_INTERVAL;
        }
        errno = 0;
        parsed = strtol(text, &end, 10);
        if (errno != 0 || end == text || *end != '\0') {
            return DEFAULT_POLL_INTERVAL;
        }
        interval = parsed > MAX_POLL_INTERVAL ? MAX_POLL_INTERVAL : (int)parsed;
    } else if (json_object_is_type(field, json_type_int) || json_object_is_type(field, json_type_double)) {
        interval = json_object_get_int(field);
    } else {
        return DEFAULT_POLL_INTERVAL;
    }

    if (interval < MIN_POLL_INTERVAL) {
        return MIN_POLL_INTERVAL;
    }
    if (interval > MAX_POLL_INTERVAL) {
        return MAX_POLL_INTERVAL;
    }
    return interval;
}

// Map a broker refusal onto a PAM result. This mirrors refusalToPAMResult in
// pkg/pam/pam.go; keep the two in step.
//
// status decides first, because it is what says whether anybody decided anything
// (protocol version 1, #179):
//
//   - "denied" and "expired" are answers about this login. They are PAM_AUTH_ERR,
//     except a policy refusal, which is PAM_PERM_DENIED so that auth.log can tell an
//     administrator's rule from the user's own mistake.
//   - "error" is the broker failing to decide. Capacity and overload —
//     SESSION_LIMIT_REACHED, AUTH_LIMIT_REACHED, SOURCE_AUTH_LIMIT_REACHED,
//     SERVER_BUSY — and every code this module does not know are
//     PAM_AUTHINFO_UNAVAIL: the service could not answer. Reporting them as
//     PAM_AUTH_ERR told sshd, and pam_faillock, that the user had failed to
//     authenticate, so a load spike locked accounts out (#230). An unknown code
//     from a newer broker is the same case: it must fail, and it must not read as
//     "denied". RATE_LIMITED is PAM_MAXTRIES; FORBIDDEN, a session verb aimed at
//     somebody else's session, is PAM_AUTH_ERR; NO_PROVIDER is a configuration
//     refusal and stays PAM_PERM_DENIED.
//   - Anything else — no status, or one this module does not know — is PAM_AUTH_ERR.
//     The contract requires an unrecognised status to fail closed.
//
// Every answer is a failure. Nothing here can produce PAM_SUCCESS.
//
// Not static, and declared in cgo_bridge.h, only so that it is linkable from a
// test: this is one of the two functions that turn a broker reply into a PAM
// result, and neither had a test of any kind, which means `return PAM_SUCCESS`
// here was green in every suite in this repository (#197). Either argument is NULL
// whenever its field is absent or is not a JSON string.
int map_refusal(const char *status, const char *error_code) {
    if (status == NULL) {
        return PAM_AUTH_ERR;
    }
    if (strcmp(status, "denied") == 0) {
        if (error_code != NULL && strcmp(error_code, "POLICY_DENIED") == 0) {
            return PAM_PERM_DENIED;
        }
        return PAM_AUTH_ERR;
    }
    if (strcmp(status, "expired") == 0) {
        return PAM_AUTH_ERR;
    }
    if (strcmp(status, "error") != 0) {
        return PAM_AUTH_ERR;
    }
    if (error_code == NULL) {
        return PAM_AUTHINFO_UNAVAIL;
    }
    if (strcmp(error_code, "RATE_LIMITED") == 0) {
        return PAM_MAXTRIES;
    }
    if (strcmp(error_code, "NO_PROVIDER") == 0) {
        return PAM_PERM_DENIED;
    }
    if (strcmp(error_code, "FORBIDDEN") == 0) {
        return PAM_AUTH_ERR;
    }
    return PAM_AUTHINFO_UNAVAIL;
}

// Read a reply's protocol_version. Absent, JSON null and 0 all mean 1: a broker
// that predates the field speaks version 1 by definition, and an in-place upgrade
// of the module must keep working against one. A value that is not an integer is
// read as absent too, which is where the module is deliberately more forgiving
// than the broker: what must never happen is nonsense read as a *known* version
// other than 1, and this cannot produce one.
static int response_protocol_version(json_object *obj) {
    json_object *field = NULL;
    int version;

    if (!json_object_object_get_ex(obj, "protocol_version", &field) ||
        !json_object_is_type(field, json_type_int)) {
        return PROTOCOL_VERSION;
    }
    version = json_object_get_int(field);
    return version == 0 ? PROTOCOL_VERSION : version;
}

// Decide what a broker response means for username: a PAM result code, or
// BROKER_PENDING if the device flow is still in progress.
//
// This is the client half of the wire contract's one rule (#146, #179): access is
// granted only when success is true *and* status is "authorized", and only for the
// account named in user_id. status is authoritative; success is redundant with it
// on purpose, and the two are required to agree.
//
// requires_device is no longer read. It used to be the only thing standing between
// a started device flow and a grant — the broker sent success=true with
// requires_device=true, and a client that honoured success first let anyone who
// could reach the broker log in — and it took two separate fixes to stop a missing
// or non-boolean requires_device reading as "no device step" (#168, #201). A field
// whose absence turns a non-grant into a grant cannot be made safe by reading it
// more carefully; version 1 replaces it with a status that has no such reading.
static int classify_response(json_object *obj, const char *username) {
    json_object *success_obj = NULL;
    const char *status;
    const char *user_id;
    int version;

    version = response_protocol_version(obj);
    if (version != PROTOCOL_VERSION) {
        log_pam_message(LOG_ERR, "Broker replied with protocol version %d; this module speaks %d. "
                                 "Upgrade the broker and the module together",
                        version, PROTOCOL_VERSION);
        return PAM_AUTHINFO_UNAVAIL;
    }

    // A response we cannot interpret is not a grant.
    //
    // The type is checked, not just the presence: json_object_get_boolean answers
    // true for any non-empty JSON *string*, so `"success":"false"` used to be read
    // as a success (#168).
    if (!json_object_object_get_ex(obj, "success", &success_obj) ||
        !json_object_is_type(success_obj, json_type_boolean)) {
        log_pam_message(LOG_ERR, "Broker response has no boolean success field");
        return PAM_AUTHINFO_UNAVAIL;
    }

    // NULL when absent or not a JSON string; see json_get_string.
    status = json_get_string(obj, "status");

    if (status != NULL && strcmp(status, "pending") == 0) {
        if (json_object_get_boolean(success_obj)) {
            log_pam_message(LOG_ERR, "Broker response says both pending and success; refusing to read it");
            return PAM_AUTHINFO_UNAVAIL;
        }
        return BROKER_PENDING;
    }

    if (!json_object_get_boolean(success_obj)) {
        const char *code = json_get_string(obj, "error_code");
        const char *message = json_get_string(obj, "error_message");

        log_pam_message(LOG_INFO, "Broker refused authentication (status=%s, error_code=%s): %s",
                        SAFE(status), SAFE(code),
                        SAFE_LEN(message != NULL ? message : "(no message)", LOG_MESSAGE_LEN));
        return map_refusal(status, code);
    }

    // success=true from here on, which on its own is not a grant. A status that is
    // absent or one this module does not know fails closed: unknown means no.
    if (status == NULL || strcmp(status, "authorized") != 0) {
        log_pam_message(LOG_ERR, "Broker response has success=true but status=%s; "
                                 "only \"authorized\" grants access",
                        SAFE(status));
        return PAM_AUTH_ERR;
    }

    // The broker binds the identity to the account before it activates a session.
    // It is checked again here, on the value about to be acted on, because the
    // broker is a different process and may be an older version of itself.
    user_id = json_get_string(obj, "user_id");
    if (user_id == NULL || username == NULL || strcmp(user_id, username) != 0) {
        log_pam_message(LOG_ERR, "Broker authorized user_id=%s for a login as %s; refusing",
                        SAFE(user_id), SAFE(username));
        return PAM_AUTH_ERR;
    }

    return PAM_SUCCESS;
}

// Classify a broker reply given the bytes as they arrive on the wire: parse it,
// then hand it to classify_response. Returns a PAM result code, or BROKER_PENDING
// while the device flow is still in progress.
//
// This exists so classify_response — the module's entire decision about whether a
// reply is a grant or a denial — is reachable from a test. It had none: both it and
// map_error_code (now map_refusal) were static and absent from cgo_bridge.h, the Go tests in this
// package did not call into them, and e2e drives an honest broker that cannot
// construct the replies these functions exist to reject, so `classify_response`
// returning PAM_SUCCESS unconditionally passed everything (#197). Two grants had
// already gone in unnoticed that way: `"success":"false"` read as a success (#168),
// and a non-boolean requires_device read as "no device authorization needed" (#201).
//
// classify_response takes a json_object, so it cannot be declared in cgo_bridge.h —
// that header is included by files with no json-c headers available — and a wrapper
// taking the wire bytes is the closer test anyway. It is not a shortcut around the
// decision: the parse and the classification are the two steps
// perform_authentication takes on every reply it receives, in the same order and
// with the same verdict for a reply that is not JSON at all.
int classify_response_text(const char *response, const char *username) {
    json_object *obj;
    int result;

    if (response == NULL) {
        return PAM_AUTHINFO_UNAVAIL;
    }

    obj = json_tokener_parse(response);
    if (obj == NULL) {
        // What perform_authentication does with a reply it cannot parse: no opinion
        // reached, and the auth stack fails closed.
        log_pam_message(LOG_ERR, "Failed to parse broker response");
        return PAM_AUTHINFO_UNAVAIL;
    }

    result = classify_response(obj, username);
    json_object_put(obj);
    return result;
}

// Show a message to the user, tolerating a NULL handle so the authentication
// flow can be driven from tests without a PAM conversation.
static void show_message(pam_handle_t *pamh, const char *message) {
    if (pamh == NULL || message == NULL || message[0] == '\0') {
        return;
    }
    display_message(pamh, message);
}

// Tell the user how to complete the device flow: the instructions, then the QR
// art if the broker sent some and this login can draw it.
//
// Version 1 carries the art only in qr_code, never inside instructions, and makes
// it optional: a perfectly good pending reply may have none, because the broker
// skips an overlong URL or drops the art for size (#179). So the instructions are
// shown on their own and are complete without it. A graphical login is never
// shown the art — a greeter puts PAM_TEXT_INFO in a dialog in whatever font it
// likes, where block characters are noise rather than a code (#172) — and its
// instructions never carried it either.
static void show_device_prompt(pam_handle_t *pamh, json_object *response_obj, const char *login_type) {
    const char *qr_code = json_get_string(response_obj, "qr_code");

    show_message(pamh, json_get_string(response_obj, "instructions"));
    if (qr_code != NULL && qr_code[0] != '\0' && strcmp(login_type, "gui") != 0) {
        show_message(pamh, "Or scan this QR code with your phone:");
        show_message(pamh, qr_code);
    }
}

// Does this login have a conversation function at all? Without one nothing can
// be shown to the user, so a device flow can never be completed.
int conversation_available(pam_handle_t *pamh) {
    const struct pam_conv *conv = NULL;

    if (pamh == NULL || pam_get_item(pamh, PAM_CONV, (const void **)&conv) != PAM_SUCCESS) {
        return 0;
    }
    return conv != NULL && conv->conv != NULL;
}

// The prompt that follows the device instructions (#193).
#define APPROVAL_PROMPT "Press Enter once you have approved this login: "

// Ask the user to press Enter once they have approved the login, and wait for it.
//
// This is what puts the instructions on the user's screen under sshd. sshd's
// keyboard-interactive handler keeps PAM_TEXT_INFO messages back until the module
// asks a question or authentication ends, so a module that showed the URL and
// then polled showed it only once the login was already over, approved or timed
// out. A human could never complete the flow over SSH. e2e did not notice,
// because it approves through the fake issuer's control API (#193). A prompt
// makes sshd send everything accumulated so far, and gives the user a natural way
// to say they are done. It is echo-off, the reply is not read, and it is wiped
// before it is freed. oauth2-pam's module does the same.
static int prompt_for_approval(pam_handle_t *pamh) {
    struct pam_message msg;
    const struct pam_message *msgp = &msg;
    struct pam_response *resp = NULL;
    const struct pam_conv *conv = NULL;
    int retval;

    retval = pam_get_item(pamh, PAM_CONV, (const void **)&conv);
    if (retval != PAM_SUCCESS || conv == NULL || conv->conv == NULL) {
        return PAM_CONV_ERR;
    }

    msg.msg_style = PAM_PROMPT_ECHO_OFF;
    msg.msg = APPROVAL_PROMPT;
    retval = conv->conv(1, &msgp, &resp, conv->appdata_ptr);
    if (resp != NULL) {
        if (resp->resp != NULL) {
            explicit_bzero(resp->resp, strlen(resp->resp));
            free(resp->resp);
        }
        free(resp);
    }
    return retval;
}

// Seconds on a monotonic clock, so a wall-clock adjustment mid-login cannot
// extend or collapse the authentication budget.
static long monotonic_seconds(void) {
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        // Should not happen; degrade to the realtime clock rather than spinning.
        return (long)time(NULL);
    }
    return (long)ts.tv_sec;
}

static void sleep_seconds(long seconds) {
    struct timespec remaining;

    if (seconds <= 0) {
        return;
    }
    remaining.tv_sec = (time_t)seconds;
    remaining.tv_nsec = 0;

    while (nanosleep(&remaining, &remaining) == -1 && errno == EINTR) {
        // Interrupted by a signal; finish the remaining time.
    }
}

// The broker serves exactly one request per connection and then closes it, so
// every attempt — the initial authenticate and each poll — needs its own
// connection.
static int broker_recv_and_close(int sock, char *response, size_t response_size) {
    int rc = receive_auth_response(sock, response, response_size);
    close(sock);
    return rc;
}

// Map a failed read of a broker response onto a PAM result.
//
// PAM_AUTHINFO_UNAVAIL means "I could not reach an opinion": no broker, no reply,
// a reply that is not JSON. A response too large for this module's buffer is a
// different statement — the broker answered, and what is wrong is the contract
// between the two halves of this project, not the transport and not the user. It
// gets PAM_SERVICE_ERR ("error in service module") so that an operator reading
// auth.log can tell the two apart, and so the fix they look for is the response
// size rather than the broker's health. Both fail closed (#162).
static int recv_failure_result(int rc) {
    if (rc == RECV_RESPONSE_TOO_LARGE) {
        return PAM_SERVICE_ERR;
    }
    return PAM_AUTHINFO_UNAVAIL;
}

static int broker_authenticate_once(const char *socket_path, const char *username, const char *service,
                                    const char *rhost, const char *tty,
                                    char *response, size_t response_size) {
    int sock = connect_to_broker(socket_path);
    if (sock == -1) {
        log_pam_message(LOG_ERR, "Failed to connect to authentication broker");
        return RECV_ERROR;
    }
    if (send_auth_request(sock, username, service, rhost, tty) != 0) {
        close(sock);
        return RECV_ERROR;
    }
    return broker_recv_and_close(sock, response, response_size);
}

static int broker_check_session_once(const char *socket_path, const char *session_id, const char *username,
                                     char *response, size_t response_size) {
    int sock = connect_to_broker(socket_path);
    if (sock == -1) {
        log_pam_message(LOG_ERR, "Failed to reconnect to authentication broker while polling");
        return RECV_ERROR;
    }
    if (send_check_session_request(sock, session_id, username) != 0) {
        close(sock);
        return RECV_ERROR;
    }
    return broker_recv_and_close(sock, response, response_size);
}

// Run one full authentication against the broker and return a PAM result code.
//
// This is the whole of the auth phase, factored out of pam_sm_authenticate so it
// can be exercised against a fake broker from Go tests. pamh may be NULL, in
// which case no messages are shown to the user.
//
// timeout_s bounds the wait for the user to complete the device flow. It is
// clamped to [MIN_AUTH_TIMEOUT, MAX_AUTH_TIMEOUT] by parse_arguments, which is
// how pam_sm_authenticate always obtains it; a non-positive value here means
// "poll once, then give up".
//
// Only a transport or parse failure returns PAM_AUTHINFO_UNAVAIL ("I could not
// reach an opinion"), and only a response too large for this module's buffer
// returns PAM_SERVICE_ERR. Everything else — a refusal, a vanished session, an
// exhausted budget — is a denial, so the auth stack fails closed.
int perform_authentication(pam_handle_t *pamh, const char *socket_path, const char *username,
                           const char *service, const char *rhost, const char *tty, int timeout_s) {
    char response[MAX_RESPONSE_SIZE];
    char session_id[MAX_SESSION_ID_SIZE];
    json_object *response_obj;
    const char *session;
    int poll_interval;
    long deadline;
    int result;
    int rc;

    rc = broker_authenticate_once(socket_path, username, service, rhost, tty,
                                  response, sizeof(response));
    if (rc != RECV_OK) {
        return recv_failure_result(rc);
    }

    response_obj = json_tokener_parse(response);
    if (response_obj == NULL) {
        log_pam_message(LOG_ERR, "Failed to parse broker response");
        return PAM_AUTHINFO_UNAVAIL;
    }

    result = classify_response(response_obj, username);
    if (result != BROKER_PENDING) {
        if (result == PAM_SUCCESS) {
            log_pam_message(LOG_INFO, "Authentication successful for user: %s", SAFE(username));
            record_session(pamh, json_get_string(response_obj, "session_id"));
        }
        json_object_put(response_obj);
        return result;
    }

    // Device authorization started. Remember the session so we can poll it, then
    // tell the user where to go.
    session = json_get_string(response_obj, "session_id");
    if (session == NULL || session[0] == '\0') {
        log_pam_message(LOG_ERR, "Broker requires device authorization but returned no session_id");
        json_object_put(response_obj);
        return PAM_AUTHINFO_UNAVAIL;
    }
    if (strlen(session) >= sizeof(session_id)) {
        log_pam_message(LOG_ERR, "Broker returned an over-long session_id (%zu bytes)", strlen(session));
        json_object_put(response_obj);
        return PAM_AUTHINFO_UNAVAIL;
    }
    memcpy(session_id, session, strlen(session) + 1);

    poll_interval = response_poll_interval(response_obj);
    show_device_prompt(pamh, response_obj, classify_login_type(service, tty));
    json_object_put(response_obj);

    if (pamh != NULL) {
        rc = prompt_for_approval(pamh);
        if (rc != PAM_SUCCESS) {
            log_pam_message(LOG_ERR, "Conversation failed while showing device instructions: %s",
                            pam_strerror(pamh, rc));
            return PAM_CONV_ERR;
        }
    }

    log_pam_message(LOG_INFO, "Waiting up to %ds for device authorization by user %s (session %s)",
                    timeout_s, SAFE(username), SAFE(session_id));

    deadline = monotonic_seconds() + (timeout_s > 0 ? timeout_s : 0);

    for (;;) {
        long now = monotonic_seconds();
        long remaining = deadline - now;

        // Wait before polling: the broker has only just handed out the device
        // code, so an immediate poll can only ever report "pending".
        sleep_seconds(remaining < poll_interval ? remaining : poll_interval);

        rc = broker_check_session_once(socket_path, session_id, username,
                                       response, sizeof(response));
        if (rc != RECV_OK) {
            return recv_failure_result(rc);
        }

        response_obj = json_tokener_parse(response);
        if (response_obj == NULL) {
            log_pam_message(LOG_ERR, "Failed to parse broker session-check response");
            return PAM_AUTHINFO_UNAVAIL;
        }

        result = classify_response(response_obj, username);
        json_object_put(response_obj);

        if (result == PAM_MAXTRIES) {
            // (#179) RATE_LIMITED — the only refusal map_refusal answers with
            // PAM_MAXTRIES — means "slow down", not "no", when it answers a poll.
            // Ending the login here failed users who were only being throttled, by a
            // limiter whose window clears on its own. Double the interval, up to
            // MAX_POLL_INTERVAL, and keep polling; the deadline below still bounds the
            // wait. On authenticate, above, it stays a refusal: the limiter's window
            // is longer than a login can wait.
            poll_interval = poll_interval * 2 > MAX_POLL_INTERVAL ? MAX_POLL_INTERVAL : poll_interval * 2;
            log_pam_message(LOG_NOTICE, "Broker is rate limiting session checks; polling every %ds", poll_interval);
        } else if (result != BROKER_PENDING) {
            if (result == PAM_SUCCESS) {
                log_pam_message(LOG_INFO, "Device authorization completed for user: %s", SAFE(username));
                record_session(pamh, session_id);
            }
            return result;
        }

        if (monotonic_seconds() >= deadline) {
            log_pam_message(LOG_NOTICE, "Device authorization not completed within %ds for user %s; denying",
                            timeout_s, SAFE(username));
            return PAM_AUTH_ERR;
        }
    }
}

// ---------------------------------------------------------------------------
// The session phase (#231).
//
// A login's SSH key belongs to the broker session that authorized it, so when
// the login ends the module asks the broker to retire that session with the v1
// revoke_session verb, which withdraws the key and the tokens and audits
// session_revoked. Before this, pam_sm_close_session and pam_sm_setcred did
// nothing and reported success, and a logged-out user's key stayed valid until
// it expired.
//
// The difficulty is getting the session ID from the auth phase to the session
// phase. pam_set_data is the right place for it and is enough for login, su and
// sudo, which run every phase in one process. sshd is not: it runs
// keyboard-interactive authentication in a forked child, and opens and closes
// the session in the monitor, whose PAM handle never saw the child's data. What
// sshd does carry back from that child is the PAM environment, which it imports
// into the monitor's handle with pam_putenv. So the auth phase leaves the ID in
// both places, and the first later phase on the monitor's side — setcred, or
// open_session for an application that never calls setcred — moves it into PAM
// data and deletes the variable. That has to happen before the application
// builds the user's environment, because sshd copies the PAM environment into
// the shell. sshd, login, su and sudo all build it after setcred and
// open_session, either of which takes the variable.
//
// Only the ID this login stored is ever revoked. Nothing here looks a session up
// by account, and the broker refuses to revoke a session for any account but its
// owner.
// ---------------------------------------------------------------------------

// A session ID as the module will hand it on: printable ASCII with no spaces,
// within the protocol's 128 bytes. The broker's are 64 hex digits. This is about
// the courier, not the broker — the value goes into a PAM environment variable,
// where a newline or a control character would be trouble for whatever reads it.
static int valid_session_id(const char *id) {
    size_t len;

    if (id == NULL) {
        return 0;
    }
    len = strlen(id);
    if (len == 0 || len >= MAX_SESSION_ID_SIZE) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        if (id[i] < 0x21 || id[i] > 0x7e) {
            return 0;
        }
    }
    return 1;
}

static void free_session_data(pam_handle_t *pamh, void *data, int error_status) {
    (void)pamh;
    (void)error_status;
    free(data);
}

// Delete the courier variable. pam_putenv with a bare name deletes it, and
// answers PAM_BAD_ITEM when there is nothing to delete, which is not a failure
// here.
static void forget_session_env(pam_handle_t *pamh) {
    (void)pam_putenv(pamh, SESSION_ENV_NAME);
}

// Keep session_id as this handle's session. Returns 1 if it is now in PAM data.
//
// pam_set_data refuses a call that does not come from inside a PAM dispatch, as
// when a test drives pam_sm_* directly. The courier variable then stays where it
// is and serves as the record on its own; see claim_session.
static int store_session(pam_handle_t *pamh, const char *session_id) {
    char *copy = strdup(session_id);

    if (copy == NULL) {
        return 0;
    }
    if (pam_set_data(pamh, SESSION_DATA_NAME, copy, free_session_data) != PAM_SUCCESS) {
        free(copy);
        return 0;
    }
    return 1;
}

// The auth phase's half: remember the session that just authorized this login.
void record_session(pam_handle_t *pamh, const char *session_id) {
    char env[sizeof(SESSION_ENV_NAME) + MAX_SESSION_ID_SIZE];

    if (pamh == NULL) {
        return;
    }
    if (!valid_session_id(session_id)) {
        log_pam_message(LOG_WARNING, "Broker session ID is not one this module can carry to the session phase; "
                                     "the login's key will not be revoked when it ends");
        return;
    }

    if (!store_session(pamh, session_id)) {
        log_pam_message(LOG_DEBUG, "Could not keep the broker session in PAM data; relying on %s",
                        SESSION_ENV_NAME);
    }
    snprintf(env, sizeof(env), "%s=%s", SESSION_ENV_NAME, session_id);
    if (pam_putenv(pamh, env) != PAM_SUCCESS) {
        log_pam_message(LOG_WARNING, "Could not set %s; under sshd the login's key will not be revoked "
                                     "when it ends", SESSION_ENV_NAME);
    }
}

// The later phases' half: find this handle's session, copying its ID into out
// (MAX_SESSION_ID_SIZE bytes). Returns 1 if there is a session still to retire,
// 0 if there is none or it has been retired.
//
// PAM data wins when it is there, and a NULL item is a session already retired.
// Otherwise the courier variable is read, moved into PAM data and deleted. If
// PAM data cannot hold it, the variable is left in place, because it is then the
// only record there is.
int claim_session(pam_handle_t *pamh, char *out) {
    const void *data = NULL;
    const char *env;

    if (pamh == NULL) {
        return 0;
    }

    if (pam_get_data(pamh, SESSION_DATA_NAME, &data) == PAM_SUCCESS) {
        forget_session_env(pamh);
        if (data == NULL) {
            return 0;
        }
        memcpy(out, data, strlen(data) + 1);
        return 1;
    }

    env = pam_getenv(pamh, SESSION_ENV_NAME);
    if (env == NULL) {
        return 0;
    }
    if (!valid_session_id(env)) {
        log_pam_message(LOG_WARNING, "Ignoring a malformed %s", SESSION_ENV_NAME);
        forget_session_env(pamh);
        return 0;
    }
    // Copy first: deleting the variable frees the string env points at.
    memcpy(out, env, strlen(env) + 1);
    if (store_session(pamh, out)) {
        forget_session_env(pamh);
    }
    return 1;
}

// Record that this handle's session is retired, so the second of close_session
// and setcred(PAM_DELETE_CRED) does not revoke it again.
static void mark_session_retired(pam_handle_t *pamh) {
    (void)pam_set_data(pamh, SESSION_DATA_NAME, NULL, NULL);
    forget_session_env(pamh);
}

// Ask the broker to revoke session_id. Returns PAM_SUCCESS if the session is
// gone — revoked now, or SESSION_NOT_FOUND because it had already expired or been
// revoked — and PAM_SESSION_ERR if it may still be there.
int revoke_broker_session(const char *socket_path, const char *session_id, const char *username) {
    char response[MAX_RESPONSE_SIZE];
    json_object *obj, *success_obj = NULL;
    const char *status, *code, *message;
    int sock, rc, result;

    sock = connect_to_broker(socket_path);
    if (sock == -1) {
        log_pam_message(LOG_ERR, "Failed to connect to authentication broker to revoke session %s",
                        SAFE(session_id));
        return PAM_SESSION_ERR;
    }
    if (send_session_request(sock, "revoke_session", session_id, username) != 0) {
        close(sock);
        return PAM_SESSION_ERR;
    }
    rc = receive_auth_response_within(sock, response, sizeof(response), TEARDOWN_READ_TIMEOUT_MS);
    close(sock);
    if (rc != RECV_OK) {
        log_pam_message(LOG_ERR, "No usable reply from the broker to revoking session %s", SAFE(session_id));
        return PAM_SESSION_ERR;
    }

    obj = json_tokener_parse(response);
    if (obj == NULL) {
        log_pam_message(LOG_ERR, "Failed to parse broker revocation response");
        return PAM_SESSION_ERR;
    }

    if (response_protocol_version(obj) != PROTOCOL_VERSION) {
        log_pam_message(LOG_ERR, "Broker replied to a revocation with protocol version %d; this module speaks %d",
                        response_protocol_version(obj), PROTOCOL_VERSION);
        json_object_put(obj);
        return PAM_SESSION_ERR;
    }

    status = json_get_string(obj, "status");
    code = json_get_string(obj, "error_code");
    message = json_get_string(obj, "error_message");
    result = PAM_SESSION_ERR;

    if (json_object_object_get_ex(obj, "success", &success_obj) &&
        json_object_is_type(success_obj, json_type_boolean) && json_object_get_boolean(success_obj) &&
        status != NULL && strcmp(status, "revoked") == 0) {
        log_pam_message(LOG_INFO, "Revoked broker session %s for user %s", SAFE(session_id), SAFE(username));
        result = PAM_SUCCESS;
    } else if (code != NULL && strcmp(code, "SESSION_NOT_FOUND") == 0) {
        // Already expired or revoked: there is nothing left to withdraw.
        log_pam_message(LOG_INFO, "Broker session %s for user %s had already ended", SAFE(session_id),
                        SAFE(username));
        result = PAM_SUCCESS;
    } else {
        log_pam_message(LOG_ERR, "Broker did not revoke session %s (status=%s, error_code=%s): %s",
                        SAFE(session_id), SAFE(status), SAFE(code),
                        SAFE_LEN(message != NULL ? message : "(no message)", LOG_MESSAGE_LEN));
    }

    json_object_put(obj);
    return result;
}

// Retire this handle's session, once. Returns PAM_SUCCESS when it is gone,
// PAM_IGNORE when this login has no session to retire — it was not authenticated
// by this module, or the session was retired already — and PAM_SESSION_ERR when
// the broker could not be told.
int retire_session(pam_handle_t *pamh, const char *socket_path, const char *username) {
    char session_id[MAX_SESSION_ID_SIZE];
    int result;

    if (!claim_session(pamh, session_id)) {
        return PAM_IGNORE;
    }
    result = revoke_broker_session(socket_path, session_id, username);
    if (result == PAM_SUCCESS) {
        mark_session_retired(pamh);
    }
    return result;
}

// Is this handle's session still authorized? For PAM_REINITIALIZE_CRED and
// PAM_REFRESH_CRED, which ask the module to confirm its credential rather than
// make a new one.
static int verify_session(pam_handle_t *pamh, const char *socket_path, const char *username) {
    char session_id[MAX_SESSION_ID_SIZE];
    char response[MAX_RESPONSE_SIZE];
    json_object *obj;
    const char *code;
    int rc, result, gone;

    if (!claim_session(pamh, session_id)) {
        return PAM_IGNORE;
    }
    rc = broker_check_session_once(socket_path, session_id, username, response, sizeof(response));
    if (rc != RECV_OK) {
        return PAM_CRED_UNAVAIL;
    }
    obj = json_tokener_parse(response);
    if (obj == NULL) {
        log_pam_message(LOG_ERR, "Failed to parse broker session-check response");
        return PAM_CRED_UNAVAIL;
    }

    result = classify_response(obj, username);
    code = json_get_string(obj, "error_code");
    // The session is gone or no longer good: the credential has expired. A
    // SESSION_NOT_FOUND arrives as status "error", which classify_response reads
    // as "no opinion", but here it is an answer — the session is not there.
    gone = result == PAM_AUTH_ERR || result == PAM_PERM_DENIED || result == BROKER_PENDING ||
           (code != NULL && (strcmp(code, "SESSION_NOT_FOUND") == 0 || strcmp(code, "SESSION_EXPIRED") == 0 ||
                             strcmp(code, "SESSION_NOT_ACTIVE") == 0));
    json_object_put(obj);

    if (result == PAM_SUCCESS) {
        return PAM_SUCCESS;
    }
    if (!gone) {
        return PAM_CRED_UNAVAIL;
    }
    log_pam_message(LOG_NOTICE, "Broker session %s for user %s is no longer authorized (pam result %d)",
                    SAFE(session_id), SAFE(username), result);
    return PAM_CRED_EXPIRED;
}

// PAM authentication function
PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    const char *username, *service, *rhost, *tty;
    pam_oidc_options opts;
    int retval;

    (void)flags; // PAM_SILENT / PAM_DISALLOW_NULL_AUTHTOK are not honored

    log_pam_message(LOG_INFO, "OIDC PAM authentication started (version %s)", PAM_MODULE_VERSION);

    parse_arguments(argc, argv, &opts);

    retval = get_user_info(pamh, &username, &service, &rhost, &tty);
    if (retval != PAM_SUCCESS) {
        return retval;
    }

    // (#193) A login with no conversation function cannot be shown a device code,
    // so a device flow for it could only wait out its timeout and fail. cron and
    // some polkit paths call PAM this way. Answer at once, before the broker
    // starts a flow nobody can finish.
    //
    // The answer is PAM_CONV_ERR, a failure, and not PAM_IGNORE. In the shipped
    // `auth sufficient` stacks the two come to the same thing: a sufficient
    // module's failure is ignored and the rest of the stack decides. In a
    // second-factor stack — a password module, then `auth required pam_oidc.so` —
    // a required module that answers PAM_IGNORE is skipped, and the password
    // alone would authenticate. The second factor has to fail closed.
    if (!conversation_available(pamh)) {
        log_pam_message(LOG_WARNING, "Service %s has no PAM conversation, so a device code cannot be shown "
                                     "to %s; refusing without starting a device flow",
                        SAFE(service), SAFE(username));
        return PAM_CONV_ERR;
    }

    log_pam_message(LOG_INFO, "Authenticating user: %s", SAFE(username));

    retval = perform_authentication(pamh, opts.socket_path, username, service, rhost, tty, opts.timeout_s);
    if (retval != PAM_SUCCESS) {
        log_pam_message(LOG_INFO, "Authentication failed for user: %s (pam result %d)", SAFE(username), retval);
    }
    return retval;
}

// PAM credential setting function.
//
// This module's credential is the SSH key the broker provisioned during
// authentication, so establishing one has already happened by the time setcred
// runs, and deleting one means retiring the broker session that owns the key
// (#231). Until then this returned PAM_SUCCESS for every flag, PAM_DELETE_CRED
// included, and so claimed a cleanup it never did.
//
// PAM_ESTABLISH_CRED does not ask the broker anything. The session was authorized
// a moment ago, and sshd ends the connection when setcred fails after a successful
// authentication, so a round trip here would add a way to drop good logins and
// nothing a session check could usefully catch. PAM_REINITIALIZE_CRED and
// PAM_REFRESH_CRED do ask: they come later, from an application confirming the
// credential is still good.
//
// A login this module did not authenticate has no session here, and every flag
// answers PAM_IGNORE for it: there is nothing of this module's to establish or
// delete, and PAM_SUCCESS would claim otherwise. The answer also steers the
// stack. sshd's monitor runs setcred down the configured chain, not the path its
// auth child took, so PAM_SUCCESS from a `sufficient` line would skip the setcred
// of whichever later module did authenticate, and PAM_IGNORE for a login this
// module did authenticate would fall through to the stack's pam_deny.so. e2e pins
// both (case_setcred_defers_to_the_module_that_authenticated, and every
// successful login).
PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    char session_id[MAX_SESSION_ID_SIZE];
    const char *username;
    pam_oidc_options opts;
    int action;
    int retval;

    log_pam_message(LOG_DEBUG, "pam_sm_setcred called with flags: %d", flags);

    parse_arguments(argc, argv, &opts);

    // libpam turns a zero into PAM_ESTABLISH_CRED before dispatching; a direct call
    // gets the same reading.
    action = flags & (PAM_ESTABLISH_CRED | PAM_DELETE_CRED | PAM_REINITIALIZE_CRED | PAM_REFRESH_CRED);
    if (action == 0) {
        action = PAM_ESTABLISH_CRED;
    }

    if (action == PAM_ESTABLISH_CRED) {
        // Claiming moves the session out of the PAM environment, which sshd is
        // about to copy into the user's shell.
        return claim_session(pamh, session_id) ? PAM_SUCCESS : PAM_IGNORE;
    }

    if (action != PAM_DELETE_CRED && action != PAM_REINITIALIZE_CRED && action != PAM_REFRESH_CRED) {
        return PAM_IGNORE;
    }

    retval = pam_get_user(pamh, &username, NULL);
    if (retval != PAM_SUCCESS || username == NULL) {
        log_pam_message(LOG_ERR, "Failed to get username: %s", pam_strerror(pamh, retval));
        return PAM_CRED_ERR;
    }

    if (action == PAM_DELETE_CRED) {
        retval = retire_session(pamh, opts.socket_path, username);
        return retval == PAM_SESSION_ERR ? PAM_CRED_ERR : retval;
    }
    return verify_session(pamh, opts.socket_path, username);
}

// The module's account-phase verdict, which is "no opinion".
//
// Authorization is enforced entirely in the auth phase (pam_sm_authenticate ->
// broker: identity binding, group membership, risk policy). This module has
// nothing to add in the account phase, so it returns PAM_IGNORE rather than
// PAM_SUCCESS.
//
// The distinction matters. PAM_SUCCESS from a module marked `sufficient`
// short-circuits the rest of the account stack, so `account sufficient
// pam_oidc.so` — which these example configs used to ship — silently disabled
// every account check after it: pam_time, pam_nologin, pam_access, account
// expiry, pam_unix's shadow checks. Answering a question it was never asked let
// pam_oidc rubber-stamp the account phase for every user.
//
// PAM_IGNORE is not counted toward the stack's result at all, so the modules
// after it decide. If pam_oidc is the *only* account module, an all-ignored
// stack yields PAM_PERM_DENIED: it fails closed rather than admitting everyone.
// The shipped configs use `account optional pam_oidc.so` alongside a real account
// module; see configs/pam/README.md.
//
// This is a separate function so a Go test can pin the value — see
// TestAcctMgmtHasNoOpinion.
int acct_mgmt_verdict(void) {
    return PAM_IGNORE;
}

// PAM account management function
PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    const char *username;
    int retval;
    
    log_pam_message(LOG_DEBUG, "pam_sm_acct_mgmt called with flags: %d", flags);
    
    // Parse arguments
    pam_oidc_options opts;
    parse_arguments(argc, argv, &opts);
    
    // Get username
    retval = pam_get_user(pamh, &username, NULL);
    if (retval != PAM_SUCCESS) {
        log_pam_message(LOG_ERR, "Failed to get username: %s", pam_strerror(pamh, retval));
        return retval;
    }
    
    log_pam_message(LOG_DEBUG, "Account management check for user: %s", SAFE(username));

    return acct_mgmt_verdict();
}

// PAM session open function.
//
// Nothing is set up here: the key went in during authentication. What open_session
// does is take the session from the PAM environment, for an application that
// opens a session without calling setcred first, and answer PAM_IGNORE for a
// login this module did not authenticate.
PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    char session_id[MAX_SESSION_ID_SIZE];
    const char *username;
    pam_oidc_options opts;
    int retval;

    log_pam_message(LOG_DEBUG, "pam_sm_open_session called with flags: %d", flags);

    parse_arguments(argc, argv, &opts);

    if (!claim_session(pamh, session_id)) {
        return PAM_IGNORE;
    }

    retval = pam_get_user(pamh, &username, NULL);
    if (retval != PAM_SUCCESS) {
        log_pam_message(LOG_ERR, "Failed to get username: %s", pam_strerror(pamh, retval));
        return retval;
    }

    log_pam_message(LOG_INFO, "Opening session for user %s (broker session %s)", SAFE(username),
                    SAFE(session_id));
    return PAM_SUCCESS;
}

// PAM session close function: retire the broker session, which withdraws the
// login's SSH key (#231).
//
// The answer is PAM_SESSION_ERR when the broker could not be told. sshd, login, su
// and sudo all go on closing regardless, and the shipped stacks mark this module
// optional; the key then lasts until its expiry-time=, as it always did before.
PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    const char *username;
    pam_oidc_options opts;
    int retval;

    log_pam_message(LOG_DEBUG, "pam_sm_close_session called with flags: %d", flags);

    parse_arguments(argc, argv, &opts);

    retval = pam_get_user(pamh, &username, NULL);
    if (retval != PAM_SUCCESS || username == NULL) {
        log_pam_message(LOG_ERR, "Failed to get username: %s", pam_strerror(pamh, retval));
        return PAM_SESSION_ERR;
    }

    log_pam_message(LOG_INFO, "Closing session for user: %s", SAFE(username));

    return retire_session(pamh, opts.socket_path, username);
}

// PAM password change function
PAM_EXTERN int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; // password changes are not supported; nothing is read from PAM

    log_pam_message(LOG_DEBUG, "pam_sm_chauthtok called with flags: %d", flags);
    
    // Parse arguments
    pam_oidc_options opts;
    parse_arguments(argc, argv, &opts);
    
    // OIDC authentication doesn't support password changes through PAM
    // Password changes should be done through the identity provider
    return PAM_AUTHTOK_ERR;
}