package alpine

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/fips"
)

func TestErrors_964_UnwrapChains(t *testing.T) {
	cause := &MessageError{Msg: "root cause"}

	tests := []struct {
		name    string
		err     error
		wantMsg string
		wantIs  []error
	}{
		{
			name:    "WrappedError",
			err:     &WrappedError{Msg: "outer", Err: cause},
			wantMsg: "outer: root cause",
			wantIs:  []error{cause},
		},
		{
			name:    "SentinelCauseError",
			err:     &SentinelCauseError{Sentinel: fips.ErrVerificationFailed, Cause: cause},
			wantMsg: fips.ErrVerificationFailed.Error() + ": root cause",
			wantIs:  []error{fips.ErrVerificationFailed, cause},
		},
		{
			name:    "CommandOutputError",
			err:     &CommandOutputError{Msg: "run", Err: cause, Detail: "\nOutput: x"},
			wantMsg: "run: root cause\nOutput: x",
			wantIs:  []error{cause},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.wantMsg {
				t.Errorf("Error() = %q, want %q", got, tt.wantMsg)
			}
			for _, target := range tt.wantIs {
				if !errors.Is(tt.err, target) {
					t.Errorf("errors.Is(%v, %v) = false", tt.err, target)
				}
			}
			if errors.Is(tt.err, fips.ErrOpenSSLNotConfigured) {
				t.Errorf("%v must not match an unrelated sentinel", tt.err)
			}
		})
	}
}
