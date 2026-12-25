package event_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/luminyra/coffer/event"
)

func TestSubjects(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{event.Subject("", "shop", event.ApprovalRequested), "coffer.events.shop.approval.requested"},
		{event.Subject("x", "shop.eu", event.ApprovalExpired), "x.shop%2Eeu.approval.expired"},
		{event.Subjects("", ""), "coffer.events.>"},
		{event.Subjects("x", "shop"), "x.shop.>"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	if len(event.Types) != 4 {
		t.Error(event.Types)
	}
}

// TestBody holds the wire format fast: what is empty is left out.
func TestBody(t *testing.T) {
	at := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	body, err := json.Marshal(event.Message[event.ApprovalData]{Type: event.ApprovalRequested, Timestamp: at, Data: event.ApprovalData{
		AppID: "a", UserID: "machine_1", InvocationID: "i", Action: "github.issues.comment", Effect: event.Write,
		CredentialID: "c", CredentialName: "bot", GrantorID: "user_1", RequestTime: at, ExpireTime: at.Add(time.Hour),
	}})
	want := `{"type":"approval.requested","timestamp":"2026-12-25T13:00:00Z","data":{"appId":"a","userId":"machine_1","invocationId":"i",` +
		`"action":"github.issues.comment","effect":"write","credentialId":"c","credentialName":"bot","grantorId":"user_1",` +
		`"requestTime":"2026-12-25T13:00:00Z","expireTime":"2026-12-25T14:00:00Z"}}`
	if err != nil || string(body) != want {
		t.Fatalf("%s\nwant %s, %v", body, want, err)
	}
	typ, err := event.TypeOf(body)
	if err != nil || typ != event.ApprovalRequested {
		t.Fatal(typ, err)
	}
	m, err := event.Decode[event.ApprovalData]("e1", body)
	if err != nil || m.ID != "e1" || m.Data.UserID != "machine_1" || !m.Data.DecideTime.IsZero() || !m.Data.ExpireTime.Equal(at.Add(time.Hour)) {
		t.Fatal(m, err)
	}
	if _, err := event.TypeOf([]byte("{")); !errors.Is(err, event.ErrMalformed) {
		t.Error(err)
	}
}
