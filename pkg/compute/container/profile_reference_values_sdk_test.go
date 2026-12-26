// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package container

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"

	qbservice "github.com/jeremyhahn/go-quicbaas/pkg/service"
	"github.com/jeremyhahn/go-quicbaas/pkg/service/attestationtest"
	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// memAttestationStore is the in-memory AttestationStore the SDK's own tests
// use in place of the platform shard's qrdb KV.
type memAttestationStore map[string][]byte

func (m memAttestationStore) Put(_ context.Context, key string, value []byte) error {
	m[key] = append([]byte(nil), value...)
	return nil
}

func (m memAttestationStore) Get(_ context.Context, key string) ([]byte, bool, error) {
	v, ok := m[key]
	return v, ok, nil
}

func (m memAttestationStore) Scan(_ context.Context, prefix string) (map[string][]byte, error) {
	out := make(map[string][]byte)
	for k, v := range m {
		if strings.HasPrefix(k, prefix) {
			out[k] = v
		}
	}
	return out, nil
}

func (m memAttestationStore) Delete(_ context.Context, key string) error {
	delete(m, key)
	return nil
}

// TestProfileReferenceValues_NameAcceptedBySDK stores signed reference values
// under the name ProfileReferenceValues builds, through the go-quicbaas
// AttestationService, and reads them back by that name: an operator can store
// the reference values the fleet attestor names.
func TestProfileReferenceValues_NameAcceptedBySDK(t *testing.T) {
	ctx := tenantctx.WithTenant(context.Background(), "tenant-a")

	name, err := ProfileReferenceValues(&entities.DeviceProfile{ID: 9})
	require.NoError(t, err)

	authority, err := attestationtest.NewAuthority("reference signer root")
	require.NoError(t, err)
	signerCert, signerKey, err := attestationtest.SignerUnder(authority)
	require.NoError(t, err)
	corim, err := attestationtest.SignCoRIM(attestationtest.PCRValues(0, 7), signerKey,
		[]*x509.Certificate{signerCert, authority.Certificate})
	require.NoError(t, err)

	svc := qbservice.NewAttestationService(nil, nil, qbservice.WithAttestationStore(memAttestationStore{}))
	_, err = svc.PutEndorsement(ctx, &qbservice.PutEndorsementRequest{
		Name:           "reference-signer",
		Kind:           qbservice.EndorsementReferenceSigner,
		CertificatePEM: authority.CertificatePEM(),
	})
	require.NoError(t, err)

	_, slashErr := svc.PutReferenceValues(ctx, &qbservice.PutReferenceValuesRequest{Name: "device-profile/9", SignedCoRIM: corim})
	require.ErrorContains(t, slashErr, "without '/'", "the SDK refuses the old device-profile/<id> name")

	stored, err := svc.PutReferenceValues(ctx, &qbservice.PutReferenceValuesRequest{Name: name, SignedCoRIM: corim})
	require.NoError(t, err, "the SDK accepts the reference-values name %q", name)
	require.Equal(t, name, stored.Name)

	got, err := svc.GetReferenceValues(ctx, &qbservice.GetReferenceValuesRequest{Name: name})
	require.NoError(t, err)
	require.Equal(t, name, got.Name)
}
