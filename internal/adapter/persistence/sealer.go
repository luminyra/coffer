package persistence

import (
	"encoding/json"

	"github.com/luminyra/coffer/internal/application"
	"github.com/luminyra/seal/safe"
)

// Sealer adapts *safe.Keyring to application.Sealer with row-bound associated data.
type Sealer struct {
	Keys *safe.Keyring
}

var _ application.Sealer = (*Sealer)(nil)

// SecretData returns the associated data that a secret's ciphertext is bound to.
// One moved to another row, or a row pointed at another provider, does not open.
func SecretData(tenant, id, provider, kind string, version int64) string {
	data, _ := json.Marshal([]any{"coffer/secret/v2", tenant, id, provider, kind, version})
	return string(data)
}

// ResultData returns the associated data that an invocation result's ciphertext is bound to.
func ResultData(tenant, id string) string {
	data, _ := json.Marshal([]any{"coffer/result/v1", tenant, id})
	return string(data)
}

func (s *Sealer) SealSecret(tenant, id, provider, kind string, version int64, secret string) string {
	return s.Keys.SealStringStrict(secret, SecretData(tenant, id, provider, kind, version))
}

func (s *Sealer) OpenSecret(tenant, id, provider, kind string, version int64, ciphertext string) (string, error) {
	return s.Keys.OpenStringStrict(ciphertext, SecretData(tenant, id, provider, kind, version))
}

func (s *Sealer) SealResult(tenant, id string, result string) string {
	return s.Keys.SealStringStrict(result, ResultData(tenant, id))
}

func (s *Sealer) OpenResult(tenant, id string, ciphertext string) (string, error) {
	return s.Keys.OpenStringStrict(ciphertext, ResultData(tenant, id))
}

func (s *Sealer) ResealSecret(tenant, id, provider, kind string, version int64, ciphertext string) (string, bool, error) {
	return s.Keys.ResealStringStrict(ciphertext, SecretData(tenant, id, provider, kind, version))
}

func (s *Sealer) ResealResult(tenant, id string, ciphertext string) (string, bool, error) {
	return s.Keys.ResealStringStrict(ciphertext, ResultData(tenant, id))
}
