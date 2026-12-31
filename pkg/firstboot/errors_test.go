package firstboot

import (
	"errors"
	"testing"
)

func TestErrorTypes_MessagesAndUnwrap(t *testing.T) {
	cause := errors.New("cause")
	sentinel := errors.New("sentinel")

	tests := []struct {
		name    string
		err     error
		wantMsg string
		wantIs  []error
	}{
		{"message", &MessageError{Msg: "plain"}, "plain", nil},
		{"wrapped", &WrappedError{Msg: "outer", Err: cause}, "outer: cause", []error{cause}},
		{"command output", &CommandOutputError{Msg: "cmd", Err: cause, Detail: " (stderr)"}, "cmd: cause (stderr)", []error{cause}},
		{"sentinel cause", &SentinelCauseError{Sentinel: sentinel, Cause: cause}, "sentinel: cause", []error{sentinel, cause}},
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
		})
	}
}
