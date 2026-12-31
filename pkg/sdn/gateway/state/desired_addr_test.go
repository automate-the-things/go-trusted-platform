package state

import (
	"net/netip"
	"testing"
)

func TestCov964MustAddr(t *testing.T) {
	tests := []struct {
		in   string
		want netip.Addr
	}{
		{in: "192.0.2.1", want: netip.MustParseAddr("192.0.2.1")},
		{in: "fd00::1", want: netip.MustParseAddr("fd00::1")},
		{in: "not-an-ip", want: netip.Addr{}},
		{in: "", want: netip.Addr{}},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			if got := mustAddr(tc.in); got != tc.want {
				t.Fatalf("mustAddr(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}
