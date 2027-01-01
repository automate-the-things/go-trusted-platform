// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package configdelivery

import (
	"errors"
	"strings"
	"testing"
)

func TestErrInvalidRequest_Error(t *testing.T) {
	err := ErrInvalidRequest{Reason: "missing field"}
	expected := "configdelivery: invalid request: missing field"
	if err.Error() != expected {
		t.Fatalf("expected %q, got %q", expected, err.Error())
	}
}

func TestErrEABValidationFailed_Error(t *testing.T) {
	cause := errors.New("bad key")
	err := ErrEABValidationFailed{Cause: cause}
	expected := "configdelivery: eab validation failed: bad key"
	if err.Error() != expected {
		t.Fatalf("expected %q, got %q", expected, err.Error())
	}
}

func TestErrEABValidationFailed_Unwrap(t *testing.T) {
	cause := errors.New("bad key")
	err := ErrEABValidationFailed{Cause: cause}
	if err.Unwrap() != cause {
		t.Fatal("expected Unwrap to return cause")
	}
}

func TestErrNonceExpired_Error(t *testing.T) {
	err := ErrNonceExpired{}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrNonceRequired_Error(t *testing.T) {
	err := ErrNonceRequired{}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrNonceGenerationFailed_Error(t *testing.T) {
	cause := errors.New("rand failure")
	err := ErrNonceGenerationFailed{Cause: cause}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
	if err.Unwrap() != cause {
		t.Fatal("expected Unwrap to return cause")
	}
}

func TestErrSessionNotFound_Error(t *testing.T) {
	err := ErrSessionNotFound{SessionID: "abc-123"}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrSessionExpired_Error(t *testing.T) {
	err := ErrSessionExpired{SessionID: "abc-123"}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrSessionAlreadyFulfilled_Error(t *testing.T) {
	err := ErrSessionAlreadyFulfilled{SessionID: "abc-123"}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrSessionProfileMissing_Error(t *testing.T) {
	err := ErrSessionProfileMissing{SessionID: "sess-1"}
	expected := "configdelivery: session fulfilled without a resolved profile: sess-1"
	if err.Error() != expected {
		t.Fatalf("expected %q, got %q", expected, err.Error())
	}
}

func TestErrHMACMismatch_Error(t *testing.T) {
	err := ErrHMACMismatch{}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrProfileNotFound_Error(t *testing.T) {
	err := ErrProfileNotFound{ProfileID: 42}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrMissingLogger_Error(t *testing.T) {
	err := ErrMissingLogger{}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrMissingProfileService_Error(t *testing.T) {
	err := ErrMissingProfileService{}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrMissingEABService_Error(t *testing.T) {
	err := ErrMissingEABService{}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrMissingResponseWriter_Error(t *testing.T) {
	err := ErrMissingResponseWriter{}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestErrMissingService_Error(t *testing.T) {
	err := ErrMissingService{}
	if err.Error() == "" {
		t.Fatal("expected non-empty error string")
	}
}

func TestCov964Errors_MessagesAndUnwrap(t *testing.T) {
	cause := errors.New("root cause")

	messages := []struct {
		err  error
		want string
	}{
		{ErrEKCertNotPEM{}, "prestaged ek certificate is not valid PEM"},
		{ErrUnsupportedEKKeyType{}, "unsupported ek certificate public key type"},
		{ErrSignerUnavailable{}, "no db key signer configured"},
		{ErrSignFailed{Cause: cause}, "digest signing failed: root cause"},
		{ErrCertUnavailable{Cause: cause}, "db certificate unavailable: root cause"},
		{ErrRemoteSignNotConfigured{}, "remote signing not configured for this device"},
	}
	for _, m := range messages {
		if got := m.err.Error(); !strings.HasPrefix(got, "configdelivery: ") || !strings.Contains(got, m.want) {
			t.Errorf("%T.Error() = %q, want it to contain %q", m.err, got, m.want)
		}
	}

	for _, err := range []error{ErrEKCertParseFailed{Cause: cause}, ErrCertUnavailable{Cause: cause}, ErrSignFailed{Cause: cause}} {
		if !errors.Is(err, cause) {
			t.Errorf("%T does not unwrap to its cause", err)
		}
	}
	if errors.Is(ErrCertUnavailable{}, cause) {
		t.Error("ErrCertUnavailable without a cause must not match an unrelated error")
	}
}
