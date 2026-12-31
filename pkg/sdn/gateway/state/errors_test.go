package state

import (
	"errors"
	"os"
	"testing"
)

func TestCov964WrappedError(t *testing.T) {
	cause := os.ErrPermission
	err := error(&WrappedError{Msg: "gateway/state: mkdir /x", Err: cause})

	if got, want := err.Error(), "gateway/state: mkdir /x: "+cause.Error(); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("errors.Is(err, os.ErrPermission) = false, want true")
	}
	var wrapped *WrappedError
	if !errors.As(err, &wrapped) || wrapped.Unwrap() != cause {
		t.Fatalf("errors.As did not yield the wrapped cause: %v", err)
	}
}

func TestCov964TypedErrorMessages(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "snapshot not found",
			err:  ErrSnapshotNotFound{GatewayID: "gw-1"},
			want: "gateway/state: snapshot not found for gw-1",
		},
		{
			name: "invalid config",
			err:  errInvalidStateConfig{Field: "root", Reason: "cannot be empty"},
			want: "gateway/state: invalid root: cannot be empty",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.want {
				t.Fatalf("Error() = %q, want %q", got, tc.want)
			}
		})
	}
}
