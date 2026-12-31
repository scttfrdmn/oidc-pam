package ipc

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

// authorizedReply is the reply check_session sends once a login is approved.
func authorizedReply(groups []string, email string) *Response {
	return &Response{
		Status:    StatusAuthorized,
		UserID:    "testuser",
		SessionID: strings.Repeat("a", 64),
		Email:     email,
		Groups:    groups,
		Metadata:  map[string]string{"provider": "testidp"},
	}
}

// TestAnIdentityInManyGroupsStillGetsItsReply is the gate for #230's first
// finding. Before the budgets, an identity in a few hundred groups made the
// authorized reply larger than the module's buffer. The broker sent
// RESPONSE_TOO_LARGE instead, while the session behind it stayed authorized with
// its key installed. Now the list is dropped whole and the reply says so.
func TestAnIdentityInManyGroupsStillGetsItsReply(t *testing.T) {
	groups := make([]string, 500)
	for i := range groups {
		// The shape Entra ID sends: object IDs, not names.
		groups[i] = fmt.Sprintf("%08x-0000-4000-8000-%012x", i, i)
	}

	reply := authorizedReply(groups, "testuser@example.com")
	if !fitsModuleBuffer(reply) {
		t.Fatal("an authorized reply for an identity in 500 groups does not fit the module's buffer")
	}
	if reply.Groups != nil {
		t.Errorf("the group list was sent anyway, %d entries", len(reply.Groups))
	}
	if reply.Metadata["groups_omitted"] != "true" {
		t.Error("the list was dropped without metadata.groups_omitted, so it reads as \"no groups\"")
	}
	if reply.Status != StatusAuthorized || !reply.Success {
		t.Errorf("bounding changed the decision: status %q success %v", reply.Status, reply.Success)
	}
}

func TestReplyGroupBudgets(t *testing.T) {
	for _, tc := range []struct {
		name        string
		groups      []string
		wantOmitted bool
	}{
		{"no groups", nil, false},
		{"exactly the count limit", repeatGroups(maxReplyGroups, "researchers"), false},
		{"one over the count limit", repeatGroups(maxReplyGroups+1, "researchers"), true},
		// 40 names of 90 ampersands is 3600 bytes as written and 21600 once escaped.
		// Counting the first would let it through (oauth2-pam#92).
		{"ampersands measured escaped", repeatGroups(40, strings.Repeat("&", 90)), true},
		{"long names under the count", repeatGroups(40, strings.Repeat("g", 90)), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, omitted := replyGroups(tc.groups)
			if omitted != tc.wantOmitted {
				t.Fatalf("omitted = %v, want %v", omitted, tc.wantOmitted)
			}
			if omitted && got != nil {
				t.Errorf("a list that does not fit came back with %d entries; it is dropped whole", len(got))
			}
			if !omitted {
				encoded, err := json.Marshal(got)
				if err != nil {
					t.Fatal(err)
				}
				if len(encoded) > maxReplyGroupsTotalBytes+2*len(got)+2 {
					t.Errorf("the list encodes to %d bytes, past the budget", len(encoded))
				}
			}
		})
	}
}

func repeatGroups(n int, name string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = name
	}
	return out
}

// TestReplyEmailIsFilteredAndBounded covers #230's second finding for email: the
// provider chose it, so control characters come out and its encoded length stops at
// the budget, cut on a rune boundary.
func TestReplyEmailIsFilteredAndBounded(t *testing.T) {
	reply := authorizedReply(nil, "user\x1b[2J@exa\u009bmple.com\u2028")
	finalizeResponse(reply)
	if reply.Email != "user[2J@example.com" {
		t.Errorf("email = %q, want the control characters removed", reply.Email)
	}

	long := strings.Repeat("é", 400) + "@example.com" // 2 bytes a rune, 812 bytes
	reply = authorizedReply(nil, long)
	finalizeResponse(reply)
	encoded, err := json.Marshal(reply.Email)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded)-2 > maxReplyEmailBytes {
		t.Errorf("email encodes to %d bytes, past the %d-byte budget", len(encoded)-2, maxReplyEmailBytes)
	}
	if !utf8.ValidString(reply.Email) {
		t.Error("truncation split a rune")
	}
}

// finalizeResponse runs once to measure a reply and again to write it, so the
// bounding has to give the same answer twice.
func TestReplyBoundingIsIdempotent(t *testing.T) {
	reply := authorizedReply(repeatGroups(maxReplyGroups+1, "g"), "user@example.com")
	finalizeResponse(reply)
	first, _ := json.Marshal(reply)
	finalizeResponse(reply)
	second, _ := json.Marshal(reply)
	if string(first) != string(second) {
		t.Errorf("a second finalize changed the reply:\n%s\n%s", first, second)
	}
	if reply.Metadata["groups_omitted"] != "true" {
		t.Error("groups_omitted was lost on the second pass")
	}
}
