package luks

import (
	"errors"
	"strings"
	"testing"
)

// TestEnrollTPM_PCROutOfRange proves the command refuses a bad --pcrs list,
// naming the index, and sends no request.
func TestEnrollTPM_PCROutOfRange(t *testing.T) {
	for name, tc := range map[string]struct {
		pcrs  []int32
		want  ErrInvalidPCR
		names string
	}{
		"negative":       {[]int32{-1}, ErrInvalidPCR{PCR: -1}, "-1 (must be 0-23)"},
		"above the bank": {[]int32{7, 24}, ErrInvalidPCR{PCR: 24}, "24 (must be 0-23)"},
		"given twice":    {[]int32{7, 11, 7}, ErrInvalidPCR{PCR: 7, Repeated: true}, "7 is given twice"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &fakeLUKSServer{}
			cf, _ := embeddedLUKS(t, srv)
			err := runEnrollTPM(cf, &enrollTPMFlags{device: "/dev/vda2", existingPassphrase: "old", pcrs: tc.pcrs})

			var got ErrInvalidPCR
			if !errors.As(err, &got) || got != tc.want {
				t.Fatalf("err = %T %v, want %#v", err, err, tc.want)
			}
			if !strings.Contains(err.Error(), tc.names) {
				t.Errorf("message = %q, want it to hold %q", err, tc.names)
			}
			if srv.got != nil {
				t.Errorf("service was called with %v, want no call", srv.got)
			}
		})
	}
}

// The first and last index of the bank, and no index at all, are sent.
func TestEnrollTPM_ValidPCRsAreSent(t *testing.T) {
	for name, pcrs := range map[string][]int32{"none": nil, "bounds": {0, 23}} {
		t.Run(name, func(t *testing.T) {
			srv := &fakeLUKSServer{}
			cf, _ := embeddedLUKS(t, srv)
			if err := runEnrollTPM(cf, &enrollTPMFlags{device: "/dev/vda2", existingPassphrase: "old", pcrs: pcrs}); err != nil {
				t.Fatalf("runEnrollTPM: %v", err)
			}
			if srv.got == nil {
				t.Error("service was not called")
			}
		})
	}
}
