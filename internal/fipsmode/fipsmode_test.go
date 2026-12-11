package fipsmode

import (
	"crypto/fips140"
	"testing"
)

func TestSetForTesting(t *testing.T) {
	for _, want := range []bool{true, false} {
		restore := SetForTesting(func() bool { return want })
		if got := Enabled(); got != want {
			restore()
			t.Fatalf("SetForTesting(%v): Enabled() = %v", want, got)
		}
		restore()
		if got, orig := Enabled(), fips140.Enabled(); got != orig {
			t.Fatalf("after restore Enabled() = %v, want crypto/fips140.Enabled() = %v", got, orig)
		}
	}
}
