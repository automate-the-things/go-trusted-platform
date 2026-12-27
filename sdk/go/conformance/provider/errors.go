package provider

import "errors"

var (
	// ErrInvalidCheck reports a check that a suite cannot run or name.
	ErrInvalidCheck = errors.New("provider: invalid check")

	// ErrUnreachable reports a node that did not open on a transport.
	ErrUnreachable = errors.New("the node cannot be reached")

	// ErrCheckTimeout reports a check that did not end in its time.
	ErrCheckTimeout = errors.New("the check ran past its time")

	// ErrCheckPanicked reports a check that panicked.
	ErrCheckPanicked = errors.New("the check panicked")

	errNoOpen = errors.New("the target has no Open function")
	errNoNode = errors.New("the target opened no node")
)

// skipError is the reason a check does not apply to a node.
type skipError struct{ reason string }

func (e *skipError) Error() string { return e.reason }

// Skip returns the error with which a check says that it does not apply to
// this node, and why. A skipped check is not a pass. A node that cannot be
// reached is a failure and must not be skipped.
func Skip(reason string) error {
	return &skipError{reason: reason}
}
