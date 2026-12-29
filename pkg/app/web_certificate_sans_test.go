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

package app

import (
	"context"
	"slices"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// sansRecordingCA records the names of every certificate request and refuses
// the request, so no key store is needed to see what was asked for.
type sansRecordingCA struct {
	quicbaasca.CACertificateAuthority
	requested []quicbaasca.CASubjectAlternativeNames
}

func (c *sansRecordingCA) IssueCertificate(_ context.Context, req *quicbaasca.CACertificateRequest) (*quicbaasca.IssuedCertificate, error) {
	names := *req.SANS
	names.DNS = slices.Clone(req.SANS.DNS)
	names.IPs = slices.Clone(req.SANS.IPs)
	names.Email = slices.Clone(req.SANS.Email)
	c.requested = append(c.requested, names)
	return nil, errCARefused{"issue"}
}

// A renewal issues with the web service config the first issue used. The
// localhost names belong to the request alone, so a second request asks for
// the same names as the first and the config keeps the operator's names.
func TestIssueWebServiceCertificate_RenewalKeepsConfiguredSANS(t *testing.T) {
	ca := &sansRecordingCA{}
	a := &App{Logger: logging.DefaultLogger(), CAConfig: &trustedca.CAConfig{}, CA: ca}
	a.CAConfig.IncludeLocalhostSANS = true

	ws := harnessWebService("web", "web.example.test")
	ws.Certificate.SANS = &quicbaasca.CASubjectAlternativeNames{
		DNS:   []string{"web.example.test"},
		IPs:   []string{"192.0.2.10"},
		Email: []string{"hostmaster@example.test"},
	}
	attrs := &xkmssdk.KeyAttributes{CN: "web.example.test"}

	for range 2 {
		err := a.issueWebServiceCertificate(context.Background(), "web", ws, attrs, installOptional)
		require.ErrorIs(t, err, errCARefused{"issue"})
	}

	require.Len(t, ca.requested, 2)
	require.Equal(t,
		[]string{"web.example.test", "localhost", "localhost.localdomain"}, ca.requested[0].DNS)
	require.Contains(t, ca.requested[0].IPs, "192.0.2.10")
	require.Equal(t, ca.requested[0], ca.requested[1])

	require.Equal(t, []string{"web.example.test"}, ws.Certificate.SANS.DNS)
	require.Equal(t, []string{"192.0.2.10"}, ws.Certificate.SANS.IPs)
	require.Equal(t, []string{"hostmaster@example.test"}, ws.Certificate.SANS.Email)
}
