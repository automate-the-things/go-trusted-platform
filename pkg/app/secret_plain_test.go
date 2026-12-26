package app

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/internal/secretvalue"
)

// secretPlain copies v's plaintext out of its enclave for a test assertion,
// through the borrow accessor rather than the deprecated Bytes. A nil v
// yields nil.
func secretPlain(t testing.TB, v *secretvalue.SecretValue) []byte {
	t.Helper()
	if v == nil {
		return nil
	}
	var out []byte
	if err := v.WithBytes(func(b []byte) error {
		out = append([]byte(nil), b...)
		return nil
	}); err != nil {
		t.Fatalf("open secret value: %v", err)
	}
	return out
}
