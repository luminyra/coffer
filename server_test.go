package coffer

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/luminyra/seal/safe"
	"github.com/luminyra/trans"
	"github.com/luminyra/ward/authz"
)

func TestCredentialBinding(t *testing.T) {
	keys, err := safe.ParseKeyring(safe.GenerateKey())
	if err != nil {
		t.Fatal(err)
	}
	binding := associatedData("app/org/team", "first", 1)
	ciphertext := keys.SealStringStrict("test", binding)
	for _, ad := range []string{
		associatedData("other/org/team", "first", 1),
		associatedData("app/user/team", "first", 1),
		associatedData("app/org/team", "second", 1),
		associatedData("app/org/team", "first", 2),
	} {
		if _, err := keys.OpenStringStrict(ciphertext, ad); !errors.Is(err, safe.ErrOpen) {
			t.Fatal("credential accepted for another scope")
		}
	}
	for _, invalid := range []string{"", " leading", "trailing ", "x\ny"} {
		if validSecret(invalid) {
			t.Fatal("accepted invalid credential")
		}
	}
}

func TestStatusOfRateLimited(t *testing.T) {
	if got := statusOf(fmt.Errorf("check: %w", authz.ErrRateLimited)); got != http.StatusTooManyRequests {
		t.Fatalf("statusOf(ErrRateLimited) = %d, want 429", got)
	}
	limited := statusError{http.StatusTooManyRequests, authz.ErrRateLimited}
	if got := trans.Public(limited).Code; got != trans.ResourceExhausted {
		t.Fatalf("a 429 answers with code %v, want RESOURCE_EXHAUSTED", got)
	}
	if got := statusOf(authz.ErrUnavailable); got != http.StatusServiceUnavailable {
		t.Fatalf("statusOf(ErrUnavailable) = %d, want 503", got)
	}
}
