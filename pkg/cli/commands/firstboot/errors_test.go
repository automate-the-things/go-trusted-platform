package firstboot

import (
	"errors"
	"testing"
)

// errSentinel is the cause wrapped by WrappedError in these tests.
type errSentinel struct{}

func (errSentinel) Error() string { return "sentinel cause" }

func TestMessageError_ReturnsMessage(t *testing.T) {
	err := error(&MessageError{Msg: "no config file found"})
	if got := err.Error(); got != "no config file found" {
		t.Fatalf("Error() = %q, want %q", got, "no config file found")
	}
}

func TestWrappedError_FormatsAndUnwraps(t *testing.T) {
	cause := errSentinel{}
	err := error(&WrappedError{Msg: "failed to read config", Err: cause})

	if got, want := err.Error(), "failed to read config: sentinel cause"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(err, cause) {
		t.Fatal("errors.Is did not reach the wrapped cause")
	}
	var target errSentinel
	if !errors.As(err, &target) {
		t.Fatal("errors.As did not reach the wrapped cause")
	}
	if errors.Is(&WrappedError{Msg: "x", Err: &MessageError{Msg: "y"}}, cause) {
		t.Fatal("errors.Is matched an unrelated cause")
	}
}
