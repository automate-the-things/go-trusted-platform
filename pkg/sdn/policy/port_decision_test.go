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

//go:build opa

package policy

// The tests of this file need an answer from the sdn_port policy, so they build
// with the opa tag. port_decision_noopa_test.go holds the build without it.

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"
	"time"

	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

func TestEngine_AuthenticatePort(t *testing.T) {
	t.Run("Valid certificate with zone extension", func(t *testing.T) {
		engine := createTestEngineWithZones(t)

		cert := createZoneCert(t, "tenant-1", "control-plane")

		err := engine.AuthenticatePort("port1", cert)
		assert.NoError(t, err)

		// Verify port is authorized
		state, err := engine.GetPortState("port1")
		assert.NoError(t, err)
		assert.Equal(t, PortStateAuthorized, state)

		// Verify policy was extracted and applied with zone
		policy, err := engine.GetPolicy("port1")
		assert.NoError(t, err)
		assert.Equal(t, "tenant-1", policy.TenantID)
		assert.Equal(t, zone.Zone("control-plane"), policy.Zone)
	})

	t.Run("Invalid port ID", func(t *testing.T) {
		engine := createTestEngine(t)

		cert := createTestCertificate(t, x509.Certificate{})
		err := engine.AuthenticatePort("", cert)
		assert.ErrorIs(t, err, ErrInvalidPortID)
	})

	t.Run("Nil certificate", func(t *testing.T) {
		engine := createTestEngine(t)

		err := engine.AuthenticatePort("port1", nil)
		assert.ErrorIs(t, err, ErrInvalidCertificate)
	})

	t.Run("Certificate without zone or VLAN fails policy application", func(t *testing.T) {
		engine := createTestEngine(t)

		cert := createTestCertificate(t, x509.Certificate{
			Subject: pkix.Name{
				OrganizationalUnit: []string{"tenant-1"},
				Organization:       []string{"tenant-1"},
			},
		})

		err := engine.AuthenticatePort("port2", cert)
		assert.Error(t, err)
		// No zone extension and no VLAN: fails at policy application (invalid VLAN)
		assert.Contains(t, err.Error(), "policy application failed")

		// Verify port is unauthorized
		state, err := engine.GetPortState("port2")
		assert.NoError(t, err)
		assert.Equal(t, PortStateUnauthorized, state)
	})

	t.Run("Certificate without tenant ID fails policy extraction", func(t *testing.T) {
		engine := createTestEngine(t)

		// No Organization or CommonName — ErrMissingTenantID from extractor
		cert := createTestCertificate(t, x509.Certificate{})

		err := engine.AuthenticatePort("port3", cert)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "policy extraction failed")
	})
}

// TestEngine_AuthenticatePortErrorPaths tests error handling in AuthenticatePort
func TestEngine_AuthenticatePortErrorPaths(t *testing.T) {
	t.Run("Certificate validation fails", func(t *testing.T) {
		controller := newMockFlowController()
		roots := x509.NewCertPool()
		intermediates := x509.NewCertPool()
		validator := NewDefaultCertificateValidator(roots, intermediates)

		config := Config{
			Decider:              testPortDecider(),
			BridgeName:           "br0",
			FlowController:       controller,
			CertificateValidator: validator,
		}

		engine, err := NewEngine(config)
		require.NoError(t, err)

		// Create an expired certificate — validation fails before extraction
		cert := createTestCertificate(t, x509.Certificate{
			Subject: pkix.Name{
				OrganizationalUnit: []string{"tenant-1"},
				Organization:       []string{"tenant-1"},
			},
			NotBefore: time.Now().Add(-48 * time.Hour),
			NotAfter:  time.Now().Add(-24 * time.Hour),
		})

		err = engine.AuthenticatePort("port1", cert)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "certificate validation failed")

		// Port should be in unauthorized state
		state, err := engine.GetPortState("port1")
		assert.NoError(t, err)
		assert.Equal(t, PortStateUnauthorized, state)
	})

	t.Run("Policy extraction fails", func(t *testing.T) {
		controller := newMockFlowController()
		config := Config{
			Decider:        testPortDecider(),
			BridgeName:     "br0",
			FlowController: controller,
		}

		engine, err := NewEngine(config)
		require.NoError(t, err)

		// Create cert with no Organization and no CommonName → ErrMissingTenantID
		cert := createTestCertificate(t, x509.Certificate{})

		err = engine.AuthenticatePort("port1", cert)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "policy extraction failed")

		// Port should be in unauthorized state
		state, err := engine.GetPortState("port1")
		assert.NoError(t, err)
		assert.Equal(t, PortStateUnauthorized, state)
	})

	t.Run("Policy application fails after extraction", func(t *testing.T) {
		controller := newMockFlowController()
		config := Config{
			Decider:        testPortDecider(),
			BridgeName:     "br0",
			FlowController: controller,
		}
		engine, err := NewEngine(config)
		require.NoError(t, err)

		// Cert with tenant but without zone extension and without VLAN.
		// ExtractPolicy succeeds (tenant extracted), validatePolicy fails
		// (Zone="" and VLAN=0) → "policy application failed: invalid VLAN ID".
		cert := createTestCertificate(t, x509.Certificate{
			Subject: pkix.Name{
				OrganizationalUnit: []string{"tenant-1"},
				Organization:       []string{"tenant-1"},
			},
		})

		err = engine.AuthenticatePort("port1", cert)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "policy application failed")

		// Port should be in unauthorized state
		state, err := engine.GetPortState("port1")
		assert.NoError(t, err)
		assert.Equal(t, PortStateUnauthorized, state)
	})
}

// TestEngine_AuthenticatePortStateRecording tests error recording in state machine
func TestEngine_AuthenticatePortStateRecording(t *testing.T) {
	t.Run("Error recorded in state machine on validation failure", func(t *testing.T) {
		controller := newMockFlowController()
		roots := x509.NewCertPool()
		intermediates := x509.NewCertPool()
		validator := NewDefaultCertificateValidator(roots, intermediates)

		config := Config{
			Decider:              testPortDecider(),
			BridgeName:           "br0",
			FlowController:       controller,
			CertificateValidator: validator,
		}

		engine, err := NewEngine(config)
		require.NoError(t, err)

		// Create an expired certificate — validation fails before extraction
		cert := createTestCertificate(t, x509.Certificate{
			Subject: pkix.Name{
				OrganizationalUnit: []string{"tenant-1"},
				Organization:       []string{"tenant-1"},
			},
			NotBefore: time.Now().Add(-48 * time.Hour),
			NotAfter:  time.Now().Add(-24 * time.Hour),
		})

		err = engine.AuthenticatePort("port1", cert)
		assert.Error(t, err)

		// Verify error was recorded in state machine
		info, err := engine.GetPortInfo("port1")
		require.NoError(t, err)
		assert.NotNil(t, info.LastError)
	})

	t.Run("Auth attempts incremented", func(t *testing.T) {
		// Create valid cert with zone extension for Z3-compatible authentication
		cert := createZoneCert(t, "tenant-1", "control-plane")

		// Authenticate successfully using zone-aware engine
		engineWithZones := createTestEngineWithZones(t)
		require.NoError(t, engineWithZones.AuthenticatePort("port1", cert))

		// Check auth attempts
		info, err := engineWithZones.GetPortInfo("port1")
		require.NoError(t, err)
		assert.Equal(t, 1, info.AuthAttempts)
	})
}

// TestEngine_AuthenticatePort_FromProvisioning tests authentication from provisioning state
func TestEngine_AuthenticatePort_FromProvisioning(t *testing.T) {
	engine := createTestEngineWithZones(t)

	// Set to provisioning
	require.NoError(t, engine.SetPortState("port1", PortStateProvisioning))

	// Authenticate from provisioning using zone-extension cert
	cert := createZoneCert(t, "tenant-1", "control-plane")

	err := engine.AuthenticatePort("port1", cert)
	assert.NoError(t, err)

	// Verify authorized
	state, err := engine.GetPortState("port1")
	require.NoError(t, err)
	assert.Equal(t, PortStateAuthorized, state)
}

// TestEngine_AuthenticatePort_FromUnauthorized tests authentication from unauthorized state
func TestEngine_AuthenticatePort_FromUnauthorized(t *testing.T) {
	engine := createTestEngineWithZones(t)

	// First set to provisioning, then unauthorized
	require.NoError(t, engine.SetPortState("port1", PortStateProvisioning))
	require.NoError(t, engine.SetPortState("port1", PortStateUnauthorized))

	// Authenticate from unauthorized using zone-extension cert
	cert := createZoneCert(t, "tenant-1", "control-plane")

	err := engine.AuthenticatePort("port1", cert)
	assert.NoError(t, err)

	// Verify authorized
	state, err := engine.GetPortState("port1")
	require.NoError(t, err)
	assert.Equal(t, PortStateAuthorized, state)
}

// TestIsZoneDeclared_Private exercises the private helper via ExtractPolicy.
func TestIsZoneDeclared_Private(t *testing.T) {
	t.Parallel()

	zones := zone.Defaults()
	e := NewX509PolicyExtractor(WithPolicyExtractorDecider(testPortDecider()), WithPolicyExtractorZones(zones))

	// A declared zone should not fail closed.
	ext, err := quicbaasca.CreateNetworkZoneExtension(string(zone.ZoneControlPlane))
	require.NoError(t, err)

	cert := selfSignedCert(t, x509.Certificate{
		Subject:         pkix.Name{OrganizationalUnit: []string{"org"}, Organization: []string{"org"}},
		ExtraExtensions: []pkix.Extension{ext},
	})

	pol, err := e.ExtractPolicy(cert)
	require.NoError(t, err)
	assert.Equal(t, zone.Zone(zone.ZoneControlPlane), pol.Zone)
}

// TestValidateAdmissionZone_Allowed admits onto ordinary zones and an
// owner-defined zone.
func TestValidateAdmissionZone_Allowed(t *testing.T) {
	zones, err := zone.Resolve([]zone.ZoneConfig{{
		Name: "lab", Offset: 9, PortClasses: []zone.PortClass{zone.PortClassHypervisor}, Isolate: true,
	}})
	require.NoError(t, err)
	for _, z := range []zone.Zone{zone.ZoneStorage, zone.ZoneBackup, zone.ZoneHypervisor, "lab"} {
		assert.NoError(t, ValidateAdmissionZone(context.Background(), testPortDecider(), zones, z), "zone %s", z)
	}
}

// TestValidateAdmissionZone_ControlPlaneBehindPrivilegedPath admits onto
// control-plane only when the zone set opens an audited path into it.
func TestValidateAdmissionZone_ControlPlaneBehindPrivilegedPath(t *testing.T) {
	zones, err := zone.Resolve([]zone.ZoneConfig{{
		Name: "lab", Offset: 9, PortClasses: []zone.PortClass{zone.PortClassHypervisor}, Isolate: true,
		AllowTo:          []zone.ZonePath{{Zone: zone.ZoneControlPlane, Services: []string{"api"}}},
		PrivilegedAccess: &zone.PrivilegedAccess{Reason: "ci", ApprovedBy: "owner"},
	}})
	require.NoError(t, err)
	require.NoError(t, zone.Validate(zones))
	assert.NoError(t, ValidateAdmissionZone(context.Background(), testPortDecider(), zones, zone.ZoneControlPlane))
}

// TestValidateAdmissionZone_Refused covers one refusal per rule.
func TestValidateAdmissionZone_Refused(t *testing.T) {
	tests := []struct {
		zone   zone.Zone
		reason string
	}{
		{"nowhere", admissionUndeclared},
		{zone.ZoneManagement, admissionOOB},
		{zone.ZoneTransit, admissionTransit},
		{zone.ZoneFabric, admissionFabric},
		{zone.ZoneProvisioning, admissionLifecycle},
		{zone.ZoneQuarantine, admissionLifecycle},
		{zone.ZoneControlPlane, admissionControl},
	}
	for _, tc := range tests {
		err := ValidateAdmissionZone(context.Background(), testPortDecider(), zone.Defaults(), tc.zone)
		var target ErrAdmissionZone
		require.True(t, errors.As(err, &target), "zone %s: got %v", tc.zone, err)
		assert.Equal(t, tc.zone, target.Zone)
		assert.Equal(t, tc.reason, target.Reason, "zone %s", tc.zone)
		assert.Contains(t, err.Error(), string(tc.zone))
	}
}

// TestExtractPolicy_HappyPath verifies zone propagation in the returned policy.
func TestX509PolicyExtractor_ExtractPolicy_HappyPath(t *testing.T) {
	t.Parallel()

	zones := zone.Defaults()
	e := NewX509PolicyExtractor(WithPolicyExtractorDecider(testPortDecider()), WithPolicyExtractorZones(zones))

	ext, err := quicbaasca.CreateNetworkZoneExtension(string(zone.ZoneControlPlane))
	require.NoError(t, err)

	cert := selfSignedCert(t, x509.Certificate{
		Subject: pkix.Name{
			OrganizationalUnit: []string{"corp"},
			Organization:       []string{"corp"},
		},
		ExtraExtensions: []pkix.Extension{ext},
	})

	pol, err := e.ExtractPolicy(cert)
	require.NoError(t, err)
	assert.Equal(t, zone.Zone(zone.ZoneControlPlane), pol.Zone)
	assert.Equal(t, "corp", pol.TenantID)
	assert.NotNil(t, pol.Certificate)
}

// TestExtractPolicy_MissingExtension verifies backward-compatible behaviour
// when no zone extension is present (zone stays empty, no error).
func TestX509PolicyExtractor_ExtractPolicy_MissingExtension(t *testing.T) {
	t.Parallel()

	e := NewX509PolicyExtractor(WithPolicyExtractorDecider(testPortDecider()))
	cert := selfSignedCert(t, x509.Certificate{
		Subject: pkix.Name{OrganizationalUnit: []string{"org"}, Organization: []string{"org"}},
	})

	pol, err := e.ExtractPolicy(cert)
	require.NoError(t, err)
	assert.Equal(t, zone.Zone(""), pol.Zone)
}

// TestExtractPolicy_UndeclaredZone_FailClosed verifies that a zone value not
// in the resolved set triggers quarantine placement and an ErrZoneNotDeclared.
func TestX509PolicyExtractor_ExtractPolicy_UndeclaredZone_FailClosed(t *testing.T) {
	t.Parallel()

	zones := zone.Defaults()
	e := NewX509PolicyExtractor(WithPolicyExtractorDecider(testPortDecider()), WithPolicyExtractorZones(zones))

	ext, err := quicbaasca.CreateNetworkZoneExtension("totally-unknown-zone")
	require.NoError(t, err)

	cert := selfSignedCert(t, x509.Certificate{
		Subject: pkix.Name{
			OrganizationalUnit: []string{"tenant"},
			Organization:       []string{"tenant"},
		},
		ExtraExtensions: []pkix.Extension{ext},
	})

	pol, err := e.ExtractPolicy(cert)
	require.Error(t, err)

	var notDeclared ErrZoneNotDeclared
	require.ErrorAs(t, err, &notDeclared)

	// The returned policy must carry the quarantine zone, not the bad one.
	quarantine, qErr := zone.ZoneForRole(zones, zone.LifecycleRoleQuarantine)
	require.NoError(t, qErr)
	assert.Equal(t, quarantine, pol.Zone)
}

// TestZoneFlowManager_ValidateAdmissionZone uses the configured zone set,
// and the built-ins when none is configured.
func TestZoneFlowManager_ValidateAdmissionZone(t *testing.T) {
	m := &ZoneFlowManager{decider: testPortDecider()}
	assert.NoError(t, m.ValidateAdmissionZone(zone.ZoneStorage))
	var target ErrAdmissionZone
	require.True(t, errors.As(m.ValidateAdmissionZone(zone.ZoneManagement), &target))

	m = &ZoneFlowManager{zones: []zone.ZoneConfig{{Name: "only"}}, decider: testPortDecider()}
	assert.NoError(t, m.ValidateAdmissionZone("only"))
	require.True(t, errors.As(m.ValidateAdmissionZone(zone.ZoneStorage), &target), "storage is not in this zone set")
}
