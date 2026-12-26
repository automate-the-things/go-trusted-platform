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

package issuance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	baasservice "github.com/jeremyhahn/go-quicbaas/sdk/go/service"
)

// tenantRecordingKMS answers a fixed public key and records the tenant the
// lookup was bound to, refusing an unbound lookup as go-quicbaas v0.16.2
// does.
type tenantRecordingKMS struct {
	public  []byte
	tenant  string
	lookups int
}

func (k *tenantRecordingKMS) GetPublicKey(ctx context.Context, req *baasservice.GetPublicKeyRequest) (*baasservice.GetPublicKeyResponse, error) {
	k.lookups++
	tenant, err := tenantctx.FromContext(ctx, "kms.GetPublicKey")
	if err != nil {
		return nil, err
	}
	k.tenant = tenant
	return &baasservice.GetPublicKeyResponse{KeyID: req.KeyID, PublicKey: k.public}, nil
}

// tenantCtx is the context of a request bound to a tenant.
func tenantCtx() context.Context {
	return tenantctx.WithTenant(context.Background(), "tenant-a")
}

func TestCheckKMSKey_LooksUpInTheBoundTenantOnly(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	kms := &tenantRecordingKMS{public: der}
	err = checkKMSKey(context.Background(), kms, "signer", &key.PublicKey)
	var unbound *CSRTenantError
	if !errors.As(err, &unbound) || unbound.KeyID != "signer" || !IsInvalidRequest(err) {
		t.Fatalf("unbound request: error = %v, want CSRTenantError", err)
	}
	if kms.lookups != 0 {
		t.Fatalf("an unbound request reached the KMS in tenant %q", kms.tenant)
	}

	if err := checkKMSKey(tenantctx.WithSystem(context.Background()), kms, "signer", &key.PublicKey); err != nil {
		t.Fatalf("system request: %v", err)
	}
	if !tenantctx.IsSystem(kms.tenant) {
		t.Fatalf("system request looked up in tenant %q, want the system tenant", kms.tenant)
	}

	ctx := tenantctx.WithTenant(context.Background(), "tenant-a")
	if err := checkKMSKey(ctx, kms, "signer", &key.PublicKey); err != nil {
		t.Fatalf("tenant-a request: %v", err)
	}
	if kms.tenant != "tenant-a" {
		t.Fatalf("tenant-a request looked up in tenant %q, want tenant-a", kms.tenant)
	}
}
