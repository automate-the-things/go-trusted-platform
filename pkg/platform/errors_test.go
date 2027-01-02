package platform

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTypedErrors_MessagesAndCauses(t *testing.T) {
	cause := errors.New("pcr read failed")

	policy := ErrPlatformPolicyFailed{Cause: cause}
	assert.ErrorIs(t, policy, cause)
	assert.Contains(t, policy.Error(), "platform policy digest")
	assert.Contains(t, policy.Error(), cause.Error())

	msg := &MessageError{Msg: "registry: boom"}
	assert.Equal(t, "registry: boom", msg.Error())

	sentinel := &SentinelCauseError{Sentinel: ErrInvalidXKMSCN, Cause: cause}
	assert.ErrorIs(t, sentinel, ErrInvalidXKMSCN)
	assert.ErrorIs(t, sentinel, cause)
	assert.Equal(t, ErrInvalidXKMSCN.Error()+": "+cause.Error(), sentinel.Error())

	wrapped := &WrappedError{Msg: "failed to seal", Err: cause}
	assert.Same(t, cause, errors.Unwrap(wrapped))

	pubKeyErr := &ErrTPMSignerPublicKey{CN: "idevid", Err: cause}
	var asPubKey *ErrTPMSignerPublicKey
	require.ErrorAs(t, error(pubKeyErr), &asPubKey)
	assert.Contains(t, pubKeyErr.Error(), `"idevid"`)
	assert.ErrorIs(t, pubKeyErr, cause)
}
