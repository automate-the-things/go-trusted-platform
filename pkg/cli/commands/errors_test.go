package commands

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTypedErrors_NameWhatFailed(t *testing.T) {
	cause := errors.New("disk full")
	cases := []struct {
		name string
		err  error
		want []string
	}{
		{name: "wrapped", err: &WrappedError{Msg: "write bundle", Err: cause}, want: []string{"write bundle: disk full"}},
		{name: "pending credential backend", err: &PendingCredentialBackendError{Op: "credential list"}, want: []string{"credential list", "not yet wired"}},
		{name: "canonical redirect", err: &CanonicalRedirectError{Old: "bootstrap init", New: "init"}, want: []string{"'bootstrap init'", "Run: init"}},
		{name: "init step", err: &ErrInitStepFailed{Step: InitStepGateInit, Err: cause}, want: []string{"init: failed to " + InitStepGateInit, "disk full"}},
		{name: "missing pin", err: &ErrMissingPIN{Flag: "so-pin", EnvVar: "PLATFORMCTL_SO_PIN"}, want: []string{"--so-pin", "PLATFORMCTL_SO_PIN"}},
		{name: "loopback conflict", err: &ErrLoopbackHTTPConflict{Endpoint: "unix:///run/p.sock"}, want: []string{"--loopback-http", "unix:///run/p.sock"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, want := range tc.want {
				assert.True(t, strings.Contains(tc.err.Error(), want), "%q lacks %q", tc.err.Error(), want)
			}
		})
	}
	assert.ErrorIs(t, &WrappedError{Msg: "m", Err: cause}, cause)
	assert.ErrorIs(t, &ErrInitStepFailed{Step: InitStepGateInit, Err: cause}, cause)
}
