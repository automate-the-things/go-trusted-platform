package db

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWrappedError_MessageAndUnwrap(t *testing.T) {
	err := &WrappedError{Msg: "failed to connect to platformd", Err: errDBBackendDown}

	assert.Equal(t, "failed to connect to platformd: "+errDBBackendDown.Error(), err.Error())
	assert.Same(t, errDBBackendDown, errors.Unwrap(err))
}
