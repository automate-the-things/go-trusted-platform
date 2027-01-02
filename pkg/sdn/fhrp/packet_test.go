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

package fhrp

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Golden vectors were produced by an independent Python encoder of RFC 5798
// §5.2 with the §5.2.8 pseudo-header checksum (see the PR body), so the Go
// encoder is checked against something other than itself.
var goldenVectors = []struct {
	name string
	adv  Advertisement
	src  string
	dst  string
	hex  string
}{
	{
		name: "ipv4 single address",
		adv:  Advertisement{VRID: 1, Priority: 100, MaxAdvertInterval: 100, Addresses: addrs("192.0.2.1")},
		src:  "192.0.2.2", dst: "224.0.0.18",
		hex: "3101640100640606c0000201",
	},
	{
		name: "ipv6 single address",
		adv:  Advertisement{VRID: 20, Priority: 254, MaxAdvertInterval: 100, Addresses: addrs("2001:db8::1")},
		src:  "fe80::1", dst: "ff02::12",
		hex: "3114fe010064a4ac20010db8000000000000000000000001",
	},
	{
		name: "ipv4 two addresses",
		adv:  Advertisement{VRID: 2, Priority: 200, MaxAdvertInterval: 50, Addresses: addrs("198.51.100.1", "203.0.113.1")},
		src:  "198.51.100.2", dst: "224.0.0.18",
		hex: "3102c802003295c8c6336401cb007101",
	},
}

func addrs(list ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(list))
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestAdvertisement_MarshalGolden(t *testing.T) {
	for _, v := range goldenVectors {
		t.Run(v.name, func(t *testing.T) {
			got, err := v.adv.Marshal(netip.MustParseAddr(v.src), netip.MustParseAddr(v.dst))
			require.NoError(t, err)
			assert.Equal(t, v.hex, hex.EncodeToString(got))
		})
	}
}

func TestUnmarshal_GoldenRoundTrip(t *testing.T) {
	for _, v := range goldenVectors {
		t.Run(v.name, func(t *testing.T) {
			raw, err := hex.DecodeString(v.hex)
			require.NoError(t, err)
			adv, err := Unmarshal(raw, netip.MustParseAddr(v.src), netip.MustParseAddr(v.dst))
			require.NoError(t, err)
			assert.Equal(t, v.adv.VRID, adv.VRID)
			assert.Equal(t, v.adv.Priority, adv.Priority)
			assert.Equal(t, v.adv.MaxAdvertInterval, adv.MaxAdvertInterval)
			assert.Equal(t, v.adv.Addresses, adv.Addresses)
		})
	}
}

func TestUnmarshal_Rejects(t *testing.T) {
	src, dst := netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("224.0.0.18")
	good, err := goldenVectors[0].adv.Marshal(src, dst)
	require.NoError(t, err)

	flip := func(i int, mask byte) []byte {
		b := append([]byte(nil), good...)
		b[i] ^= mask
		return b
	}
	cases := map[string]struct {
		buf    []byte
		reason string
	}{
		"short":            {good[:7], "shorter than the header"},
		"version 2":        {flip(0, 0x10), "not version 3"},
		"type 2":           {flip(0, 0x03), "not an advertisement"},
		"zero addresses":   {flip(3, 0x01), "no addresses"},
		"count mismatch":   {flip(3, 0x02), "length does not match"},
		"corrupt checksum": {flip(6, 0x01), "checksum mismatch"},
		"corrupt address":  {flip(11, 0x01), "checksum mismatch"},
		"wrong pseudo src": {good, "checksum mismatch"},
		"zero interval":    {func() []byte { b := append([]byte(nil), good...); b[4], b[5] = 0, 0; return b }(), ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := src
			if name == "wrong pseudo src" {
				s = netip.MustParseAddr("198.51.100.3")
			}
			_, err := Unmarshal(c.buf, s, dst)
			var invalid *ErrInvalidPacket
			require.True(t, errors.As(err, &invalid), "got %v", err)
			if c.reason != "" {
				assert.Contains(t, err.Error(), c.reason)
			}
		})
	}
}

func TestAdvertisement_MarshalRejects(t *testing.T) {
	src, dst := netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("224.0.0.18")
	cases := map[string]Advertisement{
		"interval 0":      {VRID: 1, Priority: 1, MaxAdvertInterval: 0, Addresses: addrs("198.51.100.1")},
		"interval 4096":   {VRID: 1, Priority: 1, MaxAdvertInterval: 4096, Addresses: addrs("198.51.100.1")},
		"no addresses":    {VRID: 1, Priority: 1, MaxAdvertInterval: 100},
		"mixed families":  {VRID: 1, Priority: 1, MaxAdvertInterval: 100, Addresses: addrs("198.51.100.1", "fd00::1")},
		"pseudo mismatch": {VRID: 1, Priority: 1, MaxAdvertInterval: 100, Addresses: addrs("fd00::1")},
	}
	for name, adv := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := adv.Marshal(src, dst)
			var invalid *ErrInvalidPacket
			assert.True(t, errors.As(err, &invalid), "got %v", err)
		})
	}
}

func TestVirtualMAC(t *testing.T) {
	assert.Equal(t, "00:00:5e:00:01:14", VirtualMAC(FamilyIPv4, 20).String())
	assert.Equal(t, "00:00:5e:00:02:14", VirtualMAC(FamilyIPv6, 20).String())
	assert.Equal(t, "224.0.0.18", FamilyIPv4.MulticastAddr().String())
	assert.Equal(t, "ff02::12", FamilyIPv6.MulticastAddr().String())
	assert.Equal(t, "ipv4", FamilyIPv4.String())
	assert.Equal(t, "ipv6", FamilyIPv6.String())
	assert.Equal(t, "unknown", Family(9).String())
}

func TestUnmarshal_RejectsZeroAdvertInterval(t *testing.T) {
	src, dst := netip.MustParseAddr("192.0.2.9"), FamilyIPv4.MulticastAddr()
	buf := make([]byte, headerLen+4)
	buf[0] = Version<<4 | TypeAdvertisement
	buf[1], buf[2], buf[3] = 20, 100, 1
	copy(buf[headerLen:], netip.MustParseAddr("192.0.2.1").AsSlice())
	binary.BigEndian.PutUint16(buf[6:8], checksum(buf, src, dst))

	_, err := Unmarshal(buf, src, dst)
	var invalid *ErrInvalidPacket
	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, "zero advertisement interval", invalid.Reason)
}

func TestChecksum_PadsAnOddLengthMessage(t *testing.T) {
	src, dst := netip.MustParseAddr("192.0.2.9"), FamilyIPv4.MulticastAddr()
	odd := []byte{0x31, 0x14, 0x64}
	// RFC 1071 §4.1: an odd trailing byte is summed as if padded with zero;
	// the pseudo-header length still counts the unpadded message.
	padded := append(append([]byte(nil), odd...), 0)
	want := checksum(padded, src, dst)
	// Correct the length difference the pseudo-header carries (3 vs 4).
	assert.Equal(t, want+1, checksum(odd, src, dst))
}
