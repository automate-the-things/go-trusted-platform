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

package policy

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	testDeciderOnce sync.Once
	testDecider     *OPAPortDecider
	testDeciderErr  error
)

// testPortDecider is the package tests' PortDecider: the sdn_port policy
// of the embedded set, one engine for the whole run. A build without the opa
// tag has no engine: the decider then refuses every question with that error,
// so a test that needs an answer carries the tag and the rest run in both
// builds.
func testPortDecider() PortDecider {
	testDeciderOnce.Do(func() {
		testDecider, testDeciderErr = NewEmbeddedPortDecider(context.Background())
	})
	if testDeciderErr != nil {
		return errDecider{testDeciderErr}
	}
	return testDecider
}

// PortDeciderForTest is testPortDecider for the package's external tests.
func PortDeciderForTest() PortDecider { return testPortDecider() }

// errDecider answers every question with its error, errDeciderFailed when it
// has none.
type errDecider struct{ err error }

var errDeciderFailed = errors.New("decider failed")

func (d errDecider) DecidePort(context.Context, PortEvidence) (*PortDecision, error) {
	if d.err != nil {
		return nil, d.err
	}
	return nil, errDeciderFailed
}

func TestNewEngine_NilDecider_Refused(t *testing.T) {
	_, err := NewEngine(Config{BridgeName: "br0", FlowController: newMockFlowController()})
	assert.ErrorIs(t, err, ErrPortDeciderRequired)
}

func TestNewEngine_HandsDeciderToExtractorAndZoneFlowManager(t *testing.T) {
	ctrl := newMockFlowController()
	zfm, err := NewZoneFlowManager(ZoneFlowManagerConfig{
		BridgeName:     "br0",
		FlowController: ctrl,
		PortController: ctrl,
		Plan:           testPlan(t),
	})
	require.NoError(t, err)
	x := NewX509PolicyExtractor()
	_, err = NewEngine(Config{
		BridgeName:      "br0",
		FlowController:  ctrl,
		PortController:  ctrl,
		ZoneFlowManager: zfm,
		PolicyExtractor: x,
		Decider:         errDecider{},
	})
	require.NoError(t, err)
	assert.Equal(t, PortDecider(errDecider{}), x.decider)
	assert.Equal(t, PortDecider(errDecider{}), zfm.portDecider())
}

func TestEngine_AuthenticatePort_DeciderError_Unauthorized(t *testing.T) {
	engine, err := NewEngine(Config{
		BridgeName:     "br0",
		FlowController: newMockFlowController(),
		Decider:        errDecider{},
	})
	require.NoError(t, err)

	cert := createTestCertificate(t, x509.Certificate{
		Subject: pkix.Name{Organization: []string{"tenant-1"}, OrganizationalUnit: []string{"tenant-1"}},
	})
	err = engine.AuthenticatePort("port1", cert)
	require.ErrorIs(t, err, errDeciderFailed)

	state, err := engine.GetPortState("port1")
	require.NoError(t, err)
	assert.Equal(t, PortStateUnauthorized, state)
}

func TestExtractPolicy_NoDecider_Refused(t *testing.T) {
	cert := createTestCertificate(t, x509.Certificate{
		Subject: pkix.Name{Organization: []string{"tenant-1"}, OrganizationalUnit: []string{"tenant-1"}},
	})
	_, err := NewX509PolicyExtractor().ExtractPolicy(cert)
	assert.ErrorIs(t, err, ErrPortDeciderRequired)
}

func TestValidateAdmissionZone_NoDecider_Refused(t *testing.T) {
	err := ValidateAdmissionZone(context.Background(), nil, zone.Defaults(), "storage")
	assert.ErrorIs(t, err, ErrPortDeciderRequired)

	err = ValidateAdmissionZone(context.Background(), errDecider{}, zone.Defaults(), "storage")
	assert.ErrorIs(t, err, errDeciderFailed)
}
