package openflow

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTypedErrors_MessagesAndUnwrap(t *testing.T) {
	cause := &MessageError{Msg: "switch said no"}
	ofErr := &OFError{Type: OFPETMeterModFailed, Code: OFPMMFCOutOfMeters}

	tests := []struct {
		name    string
		err     error
		message string
		cause   error
	}{
		{"message", cause, "switch said no", nil},
		{"wrapped", &WrappedError{Msg: "add flow", Err: cause}, "add flow: switch said no", cause},
		{"batch flow", &BatchFlowError{Index: 2, Xid: 7, Err: ofErr}, "flow mod 2 (xid 7): meter mod failed: out of meters", ofErr},
		{"sentinel cause", &SentinelCauseError{Sentinel: ErrNotConnected, Cause: cause}, ErrNotConnected.Error() + ": switch said no", cause},
		{"meter unsupported", &ErrMeterUnsupported{MeterID: 5, Cause: ofErr}, "meter 5 unsupported by the datapath: meter mod failed: out of meters", ofErr},
		{"meter not found", &ErrMeterNotFound{MeterID: 9}, "meter 9 not found", nil},
		{"length overflow", &ErrMessageLengthOverflow{MessageType: OFPTFlowMod, Length: 70000}, "openflow message type 14 is 70000 bytes, over the 65535-byte limit", nil},
		{"packet-in disabled", &ErrPacketInDisabled{MissSendLen: 0}, "switch kept packet-ins disabled: miss_send_len 0", nil},
		{"invalid packet-in config", &ErrInvalidPacketInConfig{Field: "workers", Reason: "must be positive"}, "invalid packet-in config: workers must be positive", nil},
		{"duplicate route", &ErrDuplicatePacketInRoute{Key: PacketInKey{Reason: PacketInReasonAction, Cookie: 0xf5}}, "duplicate packet-in route: reason 1 cookie 0xf5", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.message, tt.err.Error())
			if tt.cause != nil {
				assert.ErrorIs(t, tt.err, tt.cause)
			}
		})
	}
}

func TestSentinelCauseError_MatchesSentinel(t *testing.T) {
	err := &SentinelCauseError{Sentinel: ErrNotConnected, Cause: &MessageError{Msg: "dial"}}
	assert.ErrorIs(t, err, ErrNotConnected)
	assert.NotErrorIs(t, err, ErrConnectionClosed)
}

func TestErrMessageLengthOverflow_MatchesTooLong(t *testing.T) {
	var err error = &ErrMessageLengthOverflow{MessageType: OFPTPacketOut, Length: MaxMessageSize + 1}
	assert.ErrorIs(t, err, ErrMessageTooLong)
	var overflow *ErrMessageLengthOverflow
	require.True(t, errors.As(err, &overflow))
	assert.Equal(t, MaxMessageSize+1, overflow.Length)
}
