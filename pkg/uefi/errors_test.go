package uefi

import (
	"errors"
	"testing"
)

var cov964Cause = errors.New("cov964 cause")

// TestCov964_TypedErrorMessagesAndUnwrap checks each typed error renders its
// message from its fields and unwraps to the cause it carries.
func TestCov964_TypedErrorMessagesAndUnwrap(t *testing.T) {
	sentinel := errors.New("cov964 sentinel")
	tests := []struct {
		name    string
		err     error
		wantMsg string
		causes  []error
	}{
		{
			name:    "ErrEnrollWrite",
			err:     &ErrEnrollWrite{Var: "db", Cause: cov964Cause},
			wantMsg: "uefi: failed to write secure boot variable db: cov964 cause",
			causes:  []error{cov964Cause},
		},
		{
			name:    "ErrUKIVerify",
			err:     &ErrUKIVerify{Cause: cov964Cause},
			wantMsg: "uefi: signed uki verification failed: cov964 cause",
			causes:  []error{cov964Cause},
		},
		{
			name:    "ErrEfivarRead",
			err:     &ErrEfivarRead{Var: "SetupMode", Cause: cov964Cause},
			wantMsg: "uefi: failed to read efi variable SetupMode: cov964 cause",
			causes:  []error{cov964Cause},
		},
		{
			name:    "SentinelCauseError",
			err:     &SentinelCauseError{Sentinel: sentinel, Cause: cov964Cause},
			wantMsg: "cov964 sentinel: cov964 cause",
			causes:  []error{sentinel, cov964Cause},
		},
		{
			name:    "WrappedError",
			err:     &WrappedError{Msg: "cov964 context", Err: cov964Cause},
			wantMsg: "cov964 context: cov964 cause",
			causes:  []error{cov964Cause},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.wantMsg {
				t.Fatalf("Error() = %q, want %q", got, tt.wantMsg)
			}
			for _, cause := range tt.causes {
				if !errors.Is(tt.err, cause) {
					t.Fatalf("errors.Is(%v, %v) = false", tt.err, cause)
				}
			}
			if errors.Is(tt.err, errors.New("cov964 unrelated")) {
				t.Fatal("errors.Is matched an unrelated error")
			}
		})
	}
}

// TestCov964_TypedErrorsAs checks errors.As recovers each typed error and its
// fields through an outer wrapper.
func TestCov964_TypedErrorsAs(t *testing.T) {
	outer := &WrappedError{Msg: "outer", Err: &ErrEnrollWrite{Var: "KEK", Cause: cov964Cause}}
	var enrollErr *ErrEnrollWrite
	if !errors.As(outer, &enrollErr) {
		t.Fatal("errors.As did not find *ErrEnrollWrite")
	}
	if enrollErr.Var != "KEK" {
		t.Fatalf("Var = %q, want KEK", enrollErr.Var)
	}

	var readErr *ErrEfivarRead
	if errors.As(outer, &readErr) {
		t.Fatal("errors.As found *ErrEfivarRead in a chain that has none")
	}
}
