package main

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestLogSafeKeepsBrokerStringsOutOfTheTerminal is #230's third finding. The
// module logs the broker's status, error_code, error_message, user_id and
// session_id, and syslog and journald keep them raw. An administrator reads the
// log in a terminal, so a control character in any of them could forge a log
// line or send that terminal an escape sequence. This is the client half of
// oauth2-pam#49. oidc-pam's broker sends only fixed messages, but the module
// can't assume the broker it talks to does.
func TestLogSafeKeepsBrokerStringsOutOfTheTerminal(t *testing.T) {
	str := func(s string) *string { return &s }

	for _, tc := range []struct {
		name string
		in   *string
		want string
	}{
		{"plain text is unchanged", str("status=denied POLICY_DENIED"), "status=denied POLICY_DENIED"},
		{"a newline cannot start a forged line", str("denied\nsshd[1]: Accepted publickey for root"),
			"denied?sshd[1]: Accepted publickey for root"},
		{"an escape sequence is defused", str("\x1b[2Jcleared"), "?[2Jcleared"},
		{"DEL", str("a\x7fb"), "a?b"},
		{"C1 CSI encoded as UTF-8", str("a\u009b2Jb"), "a?2Jb"},
		{"line and paragraph separators", str("a\u2028b\u2029c"), "a?b?c"},
		{"a lone 0x9B, CSI to a Latin-1 terminal", str("a\x9bb"), "a?b"},
		{"a truncated sequence", str("a\xe2\x82"), "a??"},
		{"printable non-ASCII is kept", str("Grüße, 世界 😀"), "Grüße, 世界 😀"},
		{"an absent field", nil, "(none)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := logSafe(tc.in, 256); got != tc.want {
				t.Errorf("log_safe(%q) = %q, want %q", deref(tc.in), got, tc.want)
			}
		})
	}
}

// A long string is cut to fit the buffer, at a character boundary, so what is
// logged is still well-formed UTF-8.
func TestLogSafeTruncatesOnACharacterBoundary(t *testing.T) {
	long := strings.Repeat("é", 300) // 600 bytes
	got := logSafe(&long, 256)
	if len(got) > 255 {
		t.Errorf("output is %d bytes, past the 255 a 256-byte buffer holds", len(got))
	}
	if !utf8.ValidString(got) {
		t.Errorf("truncation split a character: %q", got[len(got)-4:])
	}
	if len(got) < 250 {
		t.Errorf("output is %d bytes; it should fill the buffer to within one character", len(got))
	}
}

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}
