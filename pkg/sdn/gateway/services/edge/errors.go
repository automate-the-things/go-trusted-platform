package edge

import (
	"errors"
	"fmt"
)

var (
	// ErrNoVerifier: the service was built without the control plane's
	// attestation verifier. Edge admits no device without it.
	ErrNoVerifier = errors.New("edge: no attestation verifier")

	// ErrInvalidConfig: the listen address or max-devices is unusable.
	ErrInvalidConfig = errors.New("edge: invalid configuration")
)

// ErrListen is a failure to bind the onboarding listener.
type ErrListen struct {
	Address string
	Cause   error
}

func (e *ErrListen) Error() string {
	return fmt.Sprintf("edge: listen on %s: %v", e.Address, e.Cause)
}

func (e *ErrListen) Unwrap() error { return e.Cause }
