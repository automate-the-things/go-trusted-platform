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

const (
	// NXMFieldPktMark is the packet mark field (4 bytes, maskable), which is
	// the kernel's skb->mark. The number is that of NXM_NX_PKT_MARK,
	// NXM_HEADER(0x0001, 33, 4), in Open vSwitch's
	// include/openflow/nicira-ext.h and include/openvswitch/meta-flow.h,
	// where the conntrack fields of this package have theirs from too.
	NXMFieldPktMark uint8 = 33

	// PktMarkLength is the length of the packet mark in bytes.
	PktMarkLength = 4

	// PktMarkBits is the width of the packet mark in bits.
	PktMarkBits = 8 * PktMarkLength
)

// AddPktMark adds an NXM_NX_PKT_MARK match. A mask of 0xffffffff matches the
// whole mark and is sent without a mask, as ovs-ofctl does.
func (m *Match) AddPktMark(value, mask uint32) {
	valueBytes := make([]byte, PktMarkLength)
	ByteOrder.PutUint32(valueBytes, value)
	var maskBytes []byte
	if mask != 0xffffffff {
		maskBytes = make([]byte, PktMarkLength)
		ByteOrder.PutUint32(maskBytes, mask)
	}
	m.AddField(OFPXMCNxm1, NXMFieldPktMark, valueBytes, maskBytes)
}

// ActionPktMarkLoad loads an immediate value into a bit range of the packet
// mark (NXAST_REG_LOAD; ovs-ofctl
// "load:value->NXM_NX_PKT_MARK[ofs..ofs+nbits-1]"). The other bits keep their
// value.
type ActionPktMarkLoad struct {
	Offset uint16 // First bit written
	NBits  uint16 // Number of bits written, 1..32
	Value  uint64 // Value written; must fit in NBits
}

// NewActionPktMarkLoad builds a load of the packet mark, refusing a bit range
// or value the switch would reject or silently truncate.
func NewActionPktMarkLoad(offset, nbits uint16, value uint64) (*ActionPktMarkLoad, error) {
	if nbits == 0 || uint32(offset)+uint32(nbits) > PktMarkBits || value>>nbits != 0 {
		return nil, &ErrPktMarkLoad{Offset: offset, NBits: nbits, Value: value}
	}
	return &ActionPktMarkLoad{Offset: offset, NBits: nbits, Value: value}, nil
}

// Length returns the action length.
func (a *ActionPktMarkLoad) Length() uint16 {
	return regLoadActionLength
}

// MarshalBinary encodes nx_action_reg_load with the packet mark as its
// destination.
func (a *ActionPktMarkLoad) MarshalBinary() ([]byte, error) {
	data := make([]byte, regLoadActionLength)
	ByteOrder.PutUint16(data[0:2], OFPATExperimenter)
	ByteOrder.PutUint16(data[2:4], regLoadActionLength)
	ByteOrder.PutUint32(data[4:8], NXVendorID)
	ByteOrder.PutUint16(data[8:10], NXASTRegLoad)
	ByteOrder.PutUint16(data[10:12], a.Offset<<6|(a.NBits-1))
	ByteOrder.PutUint32(data[12:16], OXMHeader(OFPXMCNxm1, NXMFieldPktMark, PktMarkLength))
	ByteOrder.PutUint64(data[16:24], a.Value)
	return data, nil
}
