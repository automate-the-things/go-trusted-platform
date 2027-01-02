package openflow

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatch_AddIPv4Masked(t *testing.T) {
	tests := []struct {
		name  string
		add   func(m *Match, ip net.IP, mask net.IPMask)
		field uint8
	}{
		{"source", (*Match).AddIPv4SrcMasked, OFPXMTOFBIPv4Src},
		{"destination", (*Match).AddIPv4DstMasked, OFPXMTOFBIPv4Dst},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			match := NewMatch()
			before := match.Length
			_, network, err := net.ParseCIDR("198.18.0.0/16")
			require.NoError(t, err)

			tt.add(match, network.IP, network.Mask)

			require.Len(t, match.Fields, 1)
			field := match.Fields[0]
			assert.Equal(t, uint16(OFPXMCOpenflowBasic), field.Class)
			assert.Equal(t, tt.field, field.Field)
			assert.True(t, field.HasMask)
			assert.Equal(t, uint8(8), field.Length, "a masked IPv4 payload is value plus mask")
			assert.Equal(t, []byte{198, 18, 0, 0}, field.Value, "the address is encoded as 4 bytes")
			assert.Equal(t, []byte{0xff, 0xff, 0, 0}, field.Mask)
			assert.Equal(t, before+12, match.Length, "OXM header, value and mask")

			data, err := match.MarshalBinary()
			require.NoError(t, err)
			decoded := NewMatch()
			require.NoError(t, decoded.UnmarshalBinary(data))
			require.Len(t, decoded.Fields, 1)
			assert.Equal(t, field.Value, decoded.Fields[0].Value)
			assert.Equal(t, field.Mask, decoded.Fields[0].Mask)
		})
	}
}
