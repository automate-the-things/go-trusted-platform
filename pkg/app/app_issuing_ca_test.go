package app

import (
	"testing"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/assert"
)

// trustedOnlyCA is a TrustedCA that is not a TCG CA.
type trustedOnlyCA struct{ quicbaasca.TrustedCA }

func TestCoverage964d_SelectIssuingCA(t *testing.T) {
	root := &faultingCA{}
	intermediate := &faultingCA{}

	assert.Nil(t, selectIssuingCA(nil, root, intermediate))
	assert.Same(t, root, selectIssuingCA(&trustedca.CAConfig{SelectedCA: 0}, root, intermediate))
	assert.Same(t, intermediate, selectIssuingCA(&trustedca.CAConfig{SelectedCA: 1}, root, intermediate))
	assert.Same(t, root, selectIssuingCA(&trustedca.CAConfig{SelectedCA: 1}, root, nil),
		"without an intermediate the root issues")
}

func TestCoverage964d_MustTCGCA(t *testing.T) {
	tcg := &faultingCA{}
	assert.Same(t, tcg, mustTCGCA(tcg))
	assert.Nil(t, mustTCGCA(trustedOnlyCA{}))
}
