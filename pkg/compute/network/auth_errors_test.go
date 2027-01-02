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

package network

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check the auth service when a component fails to close,
// when the certificate is nil, and when a repeated attestation fails.

func TestNetworkAuthService_Close_ComponentErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("close with component close errors logs warnings", func(t *testing.T) {
		// Create a mock OPA evaluator that will error on close
		mockOPA := &mockOPAEvaluatorWithCloseError{}
		mockFlow := &mockFlowManagerWithCloseError{}

		service := NewNetworkAuthService(
			WithOPAEvaluator(mockOPA),
			WithFlowManager(mockFlow),
		)

		config := &AuthConfig{
			QuarantineVLAN:          1,
			ProductionVLAN:          100,
			BridgeName:              "br0",
			RequirePolicyEvaluation: true,
		}

		err := service.Initialize(ctx, config)
		require.NoError(t, err)

		// Close should complete even with component errors
		err = service.Close()
		assert.NoError(t, err)

		// Verify close was attempted on components
		assert.True(t, mockOPA.closeCalled)
		assert.True(t, mockFlow.closeCalled)
	})
}

func TestNetworkAuthService_ValidateCertificate_NilCertificate(t *testing.T) {
	ctx := context.Background()

	service := NewNetworkAuthService()
	config := &AuthConfig{
		QuarantineVLAN: 1,
		ProductionVLAN: 100,
		BridgeName:     "br0",
	}
	err := service.Initialize(ctx, config)
	require.NoError(t, err)

	request := &PortAuthRequest{
		PortID:      "eth0",
		Certificate: nil,
	}

	result, err := service.Authenticate(ctx, request)
	assert.Error(t, err)
	assert.Nil(t, result)
}

func TestNetworkAuthService_Reattest_WithQuarantineOnFailure(t *testing.T) {
	ctx := context.Background()

	t.Run("reattest failure exceeds max failures triggers quarantine", func(t *testing.T) {
		verifier := &mockAttestationVerifier{shouldVerify: false}
		service := NewNetworkAuthService(
			WithAttestationVerifier(verifier),
		)
		config := &AuthConfig{
			QuarantineVLAN: 1,
			ProductionVLAN: 100,
			BridgeName:     "br0",
			Reattest: &ReattestConfig{
				Enabled:             true,
				Interval:            time.Hour,
				MaxFailures:         1,
				QuarantineOnFailure: true,
				AttestationTimeout:  time.Minute,
			},
		}
		err := service.Initialize(ctx, config)
		require.NoError(t, err)

		// Authenticate first
		cert := createValidTestCert(t)
		request := &PortAuthRequest{
			PortID:      "eth0",
			Certificate: cert,
		}
		_, err = service.Authenticate(ctx, request)
		require.NoError(t, err)

		// First reattest failure
		result, err := service.Reattest(ctx, "eth0", []byte("nonce"))
		assert.Error(t, err)
		assert.NotNil(t, result)

		// Check port state - should be quarantined after max failures
		state, err := service.GetPortState(ctx, "eth0")
		require.NoError(t, err)
		assert.Equal(t, AuthStateRevoked, state.AuthState)
	})

	t.Run("reattest failure with error triggers quarantine", func(t *testing.T) {
		verifier := &mockAttestationVerifier{shouldFail: errors.New("verifier error")}
		service := NewNetworkAuthService(
			WithAttestationVerifier(verifier),
		)
		config := &AuthConfig{
			QuarantineVLAN: 1,
			ProductionVLAN: 100,
			BridgeName:     "br0",
			Reattest: &ReattestConfig{
				Enabled:             true,
				Interval:            time.Hour,
				MaxFailures:         1,
				QuarantineOnFailure: true,
				AttestationTimeout:  time.Minute,
			},
		}
		err := service.Initialize(ctx, config)
		require.NoError(t, err)

		// Authenticate first
		cert := createValidTestCert(t)
		request := &PortAuthRequest{
			PortID:      "eth0",
			Certificate: cert,
		}
		_, err = service.Authenticate(ctx, request)
		require.NoError(t, err)

		// First reattest failure with error
		result, err := service.Reattest(ctx, "eth0", []byte("nonce"))
		assert.Error(t, err)
		assert.NotNil(t, result)

		// Check port state
		state, err := service.GetPortState(ctx, "eth0")
		require.NoError(t, err)
		assert.Equal(t, AuthStateRevoked, state.AuthState)
	})
}

type mockOPAEvaluatorWithCloseError struct {
	closeCalled bool
}

func (m *mockOPAEvaluatorWithCloseError) Initialize(ctx context.Context, endpoint string, policyPath string) error {
	return nil
}

func (m *mockOPAEvaluatorWithCloseError) Evaluate(ctx context.Context, input *OPAInput) (*OPAResult, error) {
	return &OPAResult{Allow: true}, nil
}

func (m *mockOPAEvaluatorWithCloseError) Close() error {
	m.closeCalled = true
	return errors.New("mock close error")
}

type mockFlowManagerWithCloseError struct {
	closeCalled bool
}

func (m *mockFlowManagerWithCloseError) Initialize(ctx context.Context, config *FlowConfig) error {
	return nil
}

func (m *mockFlowManagerWithCloseError) InstallQuarantineRules(ctx context.Context, portID string, vlan uint16) error {
	return nil
}

func (m *mockFlowManagerWithCloseError) InstallProductionRules(ctx context.Context, portID string, vlan uint16) error {
	return nil
}

func (m *mockFlowManagerWithCloseError) RemoveRules(ctx context.Context, portID string) error {
	return nil
}

func (m *mockFlowManagerWithCloseError) GetRules(ctx context.Context, portID string) ([]*FlowRule, error) {
	return nil, nil
}

func (m *mockFlowManagerWithCloseError) InstallRule(ctx context.Context, rule *FlowRule) error {
	return nil
}

func (m *mockFlowManagerWithCloseError) RemoveRule(ctx context.Context, ruleID string) error {
	return nil
}

func (m *mockFlowManagerWithCloseError) TransitionVLAN(ctx context.Context, portID string, fromVLAN uint16, toVLAN uint16) error {
	return nil
}

func (m *mockFlowManagerWithCloseError) Close() error {
	m.closeCalled = true
	return errors.New("mock close error")
}

func createValidTestCert(t *testing.T) *x509.Certificate {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-device"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert
}
