package security

import "unicode"

// DisallowedTerminalRune reports whether r must be kept out of anything a
// terminal or a log line will show, when the string came from someone else: an
// identity provider, a mapper, a peer. The set is C0 controls, DEL, C1 controls
// (U+0080–U+009F, which includes U+009B, CSI to a terminal decoding UTF-8 and not
// escaped by encoding/json), and the Unicode line and paragraph separators.
//
// It is the set oauth2-pam's wire protocol promises a client is stripped from
// reply fields (oauth2-pam#105), so a client of either broker can print those
// fields as they are.
func DisallowedTerminalRune(r rune) bool {
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
}
