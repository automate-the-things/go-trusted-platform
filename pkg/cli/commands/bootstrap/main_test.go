package bootstrap

import (
	"os"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap"
)

func TestMain(m *testing.M) {
	// The fixtures here deploy over SSH, which a FIPS process refuses;
	// under `make test-fips` they keep the non-FIPS transport rule.
	// pkg/bootstrap tests the FIPS rule itself (TestValidateTransportForMode).
	bootstrap.SetFIPSProcessForTesting(func() bool { return false })
	os.Exit(m.Run())
}
