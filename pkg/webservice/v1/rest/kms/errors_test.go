package kms

import (
	"testing"
)

func TestCoverage964_ErrInvalidRequestWithoutField(t *testing.T) {
	err := &ErrInvalidRequest{Reason: "body is empty"}
	if got := err.Error(); got != "invalid kms request: body is empty" {
		t.Fatalf("Error() = %q", got)
	}
}
