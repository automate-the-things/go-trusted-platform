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

package ovs

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
)

// TestParseMatchString_PktMark: the packet mark is matched as a whole or with
// a mask, and a flow read back from the switch keeps the match.
func TestParseMatchString_PktMark(t *testing.T) {
	tests := []struct {
		spec, canonical string
		value, mask     uint32
	}{
		{"pkt_mark=0xd2", "pkt_mark=0xd2", 0xd2, 0xffffffff},
		{"pkt_mark=210", "pkt_mark=0xd2", 0xd2, 0xffffffff},
		{"pkt_mark=0", "pkt_mark=0x0", 0, 0xffffffff},
		{"pkt_mark=0xffffffff", "pkt_mark=0xffffffff", 0xffffffff, 0xffffffff},
		{"pkt_mark=0x10000/0x10000", "pkt_mark=0x10000/0x10000", 0x10000, 0x10000},
		{"pkt_mark=0/0xfff", "pkt_mark=0x0/0xfff", 0, 0xfff},
	}
	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			match := openflow.NewMatch()
			require.NoError(t, parseMatchString(match, tt.spec))

			want := openflow.NewMatch()
			want.AddPktMark(tt.value, tt.mask)
			assert.Equal(t, want, match)

			require.Len(t, match.Fields, 1)
			assert.Equal(t, tt.canonical, formatNXMMatchField(match.Fields[0]))
		})
	}
}

// TestParseMatchString_PktMarkErrors: what does not fit the mark is refused,
// never cut to fit.
func TestParseMatchString_PktMarkErrors(t *testing.T) {
	for _, spec := range []string{
		"pkt_mark=",
		"pkt_mark=junk",
		"pkt_mark=-1",
		"pkt_mark=0x100000000",
		"pkt_mark=1/junk",
		"pkt_mark=1/0x100000000",
		"pkt_mark=1/0",
		"pkt_mark=0x10001/0x10000",
	} {
		t.Run(spec, func(t *testing.T) {
			match := openflow.NewMatch()
			err := parseMatchString(match, spec)
			var msg *MessageError
			require.ErrorAs(t, err, &msg)
			assert.Empty(t, match.Fields)
		})
	}
}

// TestParseRegLoad_PktMark: a load reaches the packet mark by either of its
// names, and a register keeps its own load.
func TestParseRegLoad_PktMark(t *testing.T) {
	mark := func(offset, nbits uint16, value uint64) openflow.Action {
		a, err := openflow.NewActionPktMarkLoad(offset, nbits, value)
		require.NoError(t, err)
		return a
	}
	register, err := openflow.NewActionRegLoad(0, 0, 32, 7)
	require.NoError(t, err)

	for spec, want := range map[string]openflow.Action{
		"load:0xd2->NXM_NX_PKT_MARK[]":       mark(0, 32, 0xd2),
		"load:210->pkt_mark[]":               mark(0, 32, 0xd2),
		"load:0xffffffff->NXM_NX_PKT_MARK[]": mark(0, 32, 0xffffffff),
		"load:0x1->NXM_NX_PKT_MARK[16]":      mark(16, 1, 1),
		"load:0xfff->NXM_NX_PKT_MARK[0..11]": mark(0, 12, 0xfff),
		"load:0x7->NXM_NX_REG0[]":            register,
	} {
		t.Run(spec, func(t *testing.T) {
			got, err := parseRegLoad(spec)
			require.NoError(t, err)
			assert.Equal(t, want, got)

			actions, gotoTable, err := parseActions(spec + ",goto_table:10")
			require.NoError(t, err)
			assert.Equal(t, []openflow.Action{want}, actions)
			require.NotNil(t, gotoTable)
			assert.Equal(t, uint8(10), *gotoTable)
		})
	}

	for _, spec := range []string{
		"load:0x100000000->NXM_NX_PKT_MARK[]",
		"load:0x1000->NXM_NX_PKT_MARK[0..11]",
		"load:2->NXM_NX_PKT_MARK[16]",
		"load:1->NXM_NX_PKT_MARK[32]",
		"load:1->NXM_NX_PKT_MARK[30..33]",
		"load:1->NXM_NX_PKT_MARK",
		"load:junk->NXM_NX_PKT_MARK[]",
		"load:1->NXM_NX_PKT_MARKS[]",
	} {
		t.Run("refuses "+spec, func(t *testing.T) {
			got, err := parseRegLoad(spec)
			require.Error(t, err)
			assert.Nil(t, got)
		})
	}
}
