// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package openflow

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The golden bytes are written from the layout in Open vSwitch's
// include/openflow/nicira-ext.h: the header of NXM_NX_PKT_MARK is class
// 0x0001, field 33, four bytes (0x00014204), and 0x00014308 with a mask.

func TestPktMark_GoldenBytes(t *testing.T) {
	t.Run("match", func(t *testing.T) {
		tests := []struct {
			name        string
			value, mask uint32
			golden      string
		}{
			// pkt_mark=0x12c
			{"exact", 0x12c, 0xffffffff, "000142040000012c"},
			// pkt_mark=0x10000/0x10000
			{"masked", 0x10000, 0x10000, "000143080001000000010000"},
			// pkt_mark=0
			{"zero", 0, 0xffffffff, "0001420400000000"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				m := NewMatch()
				m.AddPktMark(tt.value, tt.mask)
				data, err := m.MarshalBinary()
				require.NoError(t, err)
				field := len(tt.golden) / 2
				require.GreaterOrEqual(t, len(data), 4+field)
				assert.Equal(t, 4+field, int(ByteOrder.Uint16(data[2:4])), "the match holds this field alone")
				assert.Equal(t, tt.golden, hex.EncodeToString(data[4:4+field]))
			})
		}
	})

	t.Run("load", func(t *testing.T) {
		tests := []struct {
			name          string
			offset, nbits uint16
			value         uint64
			golden        string
		}{
			// load:0x12c->NXM_NX_PKT_MARK[]
			{"the whole mark", 0, 32, 0x12c, "ffff0018000023200007001f00014204000000000000012c"},
			// load:0x1->NXM_NX_PKT_MARK[16]
			{"one bit", 16, 1, 1, "ffff00180000232000070400000142040000000000000001"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				a, err := NewActionPktMarkLoad(tt.offset, tt.nbits, tt.value)
				require.NoError(t, err)
				data, err := a.MarshalBinary()
				require.NoError(t, err)
				assert.Equal(t, tt.golden, hex.EncodeToString(data))
				assert.Equal(t, int(a.Length()), len(data))
			})
		}
	})

	t.Run("load refuses", func(t *testing.T) {
		for name, args := range map[string]struct {
			offset, nbits uint16
			value         uint64
		}{
			"zero bits":             {0, 0, 0},
			"past bit 31":           {30, 4, 0},
			"value wider than bits": {0, 32, 1 << 32},
		} {
			a, err := NewActionPktMarkLoad(args.offset, args.nbits, args.value)
			var rangeErr *ErrPktMarkLoad
			assert.ErrorAs(t, err, &rangeErr, name)
			assert.Nil(t, a, name)
		}
	})
}
