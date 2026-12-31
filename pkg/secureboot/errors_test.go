package secureboot

import (
	"errors"
	"testing"
)

// cov964Cause is a distinct cause so errors.Is proves the wrapped chain.
type cov964Cause struct{}

func (cov964Cause) Error() string { return "cov964 cause" }

func TestErrorMessagesAndUnwrap(t *testing.T) {
	cause := cov964Cause{}
	tests := []struct {
		name      string
		err       error
		wantMsg   string
		wantCause bool
	}{
		{
			name:      "WrappedError",
			err:       &WrappedError{Msg: "load", Err: cause},
			wantMsg:   "load: cov964 cause",
			wantCause: true,
		},
		{
			name:    "KMSKeyRefError",
			err:     &KMSKeyRefError{KeyURI: "file:///k"},
			wantMsg: `secureboot: key-uri "file:///k" is not a usable kms:// reference`,
		},
		{
			name:    "KMSPublicKeyError",
			err:     &KMSPublicKeyError{KeyID: "pk"},
			wantMsg: `secureboot: no public key for KMS key "pk"`,
		},
		{
			name:      "KMSCertificateError",
			err:       &KMSCertificateError{Ref: "kms://db", Err: cause},
			wantMsg:   `secureboot: certificate "kms://db": cov964 cause`,
			wantCause: true,
		},
		{
			name:      "KMSSignError",
			err:       &KMSSignError{KeyID: "db", Err: cause},
			wantMsg:   `secureboot: KMS sign with key "db": cov964 cause`,
			wantCause: true,
		},
		{
			name:    "UnsupportedHashError",
			err:     &UnsupportedHashError{Hash: "MD5"},
			wantMsg: `secureboot: unsupported hash "MD5" for KMS signing (want SHA-256/384/512)`,
		},
		{
			name:    "ErrModuleKeyExists",
			err:     ErrModuleKeyExists{Path: "/k.pem"},
			wantMsg: "secureboot: module-signing key already exists (use Force to overwrite): /k.pem",
		},
		{
			name:      "ErrModuleKeyNotFound",
			err:       ErrModuleKeyNotFound{Path: "/k.pem", Err: cause},
			wantMsg:   "secureboot: module-signing key not found: /k.pem: cov964 cause",
			wantCause: true,
		},
		{
			name:    "ErrModuleKeyMalformed",
			err:     ErrModuleKeyMalformed{Path: "/k.pem", Reason: "bad"},
			wantMsg: "secureboot: malformed module-signing key /k.pem: bad",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.wantMsg {
				t.Fatalf("Error() = %q, want %q", got, tc.wantMsg)
			}
			if got := errors.Is(tc.err, cause); got != tc.wantCause {
				t.Fatalf("errors.Is(cause) = %v, want %v", got, tc.wantCause)
			}
		})
	}
}
