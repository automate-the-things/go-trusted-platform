package controlplane

import (
	"errors"
	"testing"
)

func TestErrorMessagesNameTheCause(t *testing.T) {
	cause := errors.New("boom")
	wrapped := &WrappedError{Msg: "decode", Err: cause}
	cases := map[string]struct {
		err  error
		want string
	}{
		"missing field":  {ErrMissingField{Field: "GatewayID"}, "controlplane: GatewayID is required"},
		"config invalid": {&ErrConfigInvalid{Field: "base-url", Reason: "bad"}, "controlplane: invalid base-url: bad"},
		"message":        {&MessageError{Msg: "CP returned 500"}, "CP returned 500"},
		"wrapped":        {wrapped, "decode: boom"},
		"running":        {ErrAlreadyRunning{}, "controlplane: reporter already running"},
	}
	for name, tc := range cases {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("%s: Error() = %q, want %q", name, got, tc.want)
		}
	}
	if !errors.Is(wrapped, cause) {
		t.Error("WrappedError must unwrap to its cause")
	}
	if errors.Unwrap(&WrappedError{Msg: "x"}) != nil {
		t.Error("WrappedError without a cause must unwrap to nil")
	}
}
