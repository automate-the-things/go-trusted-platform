package bmc

import (
	"fmt"
	"strconv"
)

// ErrInvalidProfileID indicates a --profile-id that names no device profile.
type ErrInvalidProfileID struct {
	ID string
}

func (e ErrInvalidProfileID) Error() string {
	return fmt.Sprintf("bmc: invalid profile ID %q, want a whole number from 1", e.ID)
}

// parseProfileID returns the decimal form of a profile ID. The ID becomes a
// segment of the request path, so text that is not a number never reaches it.
func parseProfileID(id string) (string, error) {
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil || n == 0 {
		return "", ErrInvalidProfileID{ID: id}
	}
	return strconv.FormatUint(n, 10), nil
}
