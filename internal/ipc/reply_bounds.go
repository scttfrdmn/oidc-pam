package ipc

import (
	"strings"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/scttfrdmn/oidc-pam/pkg/security"
)

// Bounds on the reply fields whose length somebody else chose: email and groups
// come from the identity provider. Protocol version 1 fixes these figures
// (oauth2-pam docs/wire-protocol.md, "reply size budget"), and oauth2-pam's broker
// uses the same ones, so a client sees the same reply from either.
//
// Without them, an identity in enough groups pushed an authorized reply past the
// module's 16 KiB buffer. The broker then sent RESPONSE_TOO_LARGE in its place,
// while the session behind it stayed authorized with its key installed: a login
// that could never finish holding live credentials (#230, oauth2-pam#88). A few
// hundred GUID-named groups is enough to do that.
//
// The budgets are in encoded bytes, which is what json.Marshal writes and what the
// buffer holds. Counting the value's bytes instead lets a list of ampersands, six
// bytes each once escaped, measure a sixth of its real size (oauth2-pam#92).
//
// The group bounds are set so each one can be the one that fires: 64 × 96 is twice
// the total, so long names are stopped by the total and ordinary ones by the count.
const (
	maxReplyEmailBytes       = 320 // RFC 5321's longest path
	maxReplyGroups           = 64
	maxReplyGroupBytes       = 96
	maxReplyGroupsTotalBytes = 3072
)

// boundReplyFields applies the reply budgets and the control-character policy to
// the fields of r that came from the provider. It is idempotent, because a reply
// is finalized once to be measured and again to be written.
//
// A group list that doesn't fit is dropped whole, not truncated, and the reply
// says so in metadata.groups_omitted. A client that one day acts on groups has to
// be able to tell an empty list from a list that didn't fit.
func boundReplyFields(r *Response) {
	r.Email = boundedReplyField(r.Email, maxReplyEmailBytes)

	groups, omitted := replyGroups(r.Groups)
	if omitted {
		log.Warn().
			Str("session_id", r.SessionID).
			Int("groups", len(r.Groups)).
			Msg("Group list does not fit the reply budget; omitting it from the reply")
		if r.Metadata == nil {
			r.Metadata = map[string]string{}
		}
		r.Metadata["groups_omitted"] = "true"
	}
	r.Groups = groups
}

// boundedReplyField makes a string somebody else chose safe to put in a reply. It
// removes the characters security.DisallowedTerminalRune names, then truncates on
// a rune boundary until the result fits max bytes of encoded output, so it is
// still valid UTF-8 and still valid JSON.
func boundedReplyField(s string, max int) string {
	if s == "" {
		return s
	}
	var out strings.Builder
	width := 0
	for _, r := range s {
		if security.DisallowedTerminalRune(r) {
			continue
		}
		w := escapedRuneWidth(r)
		if width+w > max {
			break
		}
		width += w
		out.WriteRune(r)
	}
	return out.String()
}

// replyGroups bounds a group list for a reply. It reports true when the list
// doesn't fit and has been dropped.
func replyGroups(groups []string) ([]string, bool) {
	if len(groups) == 0 {
		return groups, false
	}
	if len(groups) > maxReplyGroups {
		return nil, true
	}
	total := 0
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		clean := boundedReplyField(g, maxReplyGroupBytes)
		total += escapedLen(clean)
		if total > maxReplyGroupsTotalBytes {
			return nil, true
		}
		out = append(out, clean)
	}
	return out, false
}

// escapedRuneWidth is how many bytes r takes once encoding/json has written it
// inside a JSON string, with HTML escaping on, which is json.Marshal's default and
// what writeResponse uses. Control characters would take six bytes too, but
// boundedReplyField removes them before this is asked.
func escapedRuneWidth(r rune) int {
	switch r {
	case '"', '\\':
		return 2
	case '&', '<', '>', '\u2028', '\u2029':
		return 6
	}
	// RuneLen is -1 for a surrogate half or an out-of-range rune, which the
	// encoder writes as U+FFFD: three bytes.
	if n := utf8.RuneLen(r); n > 0 {
		return n
	}
	return 3
}

func escapedLen(s string) int {
	total := 0
	for _, r := range s {
		total += escapedRuneWidth(r)
	}
	return total
}
