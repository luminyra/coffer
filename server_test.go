package coffer

import (
	"errors"
	"testing"

	"github.com/luminyra/seal/safe"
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
