package provisioning

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWrappedError_MessageAndUnwrap(t *testing.T) {
	cause := ErrTimeout
	err := &WrappedError{Msg: "boot delivery", Err: cause}

	assert.Equal(t, "boot delivery: "+cause.Error(), err.Error())
	assert.ErrorIs(t, err, ErrTimeout)
	assert.False(t, errors.Is(err, ErrServerError))
}
