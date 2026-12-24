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

package daemon

import (
	"context"
	"strings"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
)

// kmsTenantKeyID returns the ID the KMS stores ctx's tenant's key keyID under.
// go-quicbaas scopes the key ID itself on generate, import, get, list, rotate
// and delete (pkg/service/kms_tenant.go tenantScopedKeyID, v0.12.0-alpha):
// "tenant/<tenant>/<key>", and the bare ID for the system tenant or for a
// context that carries none. Its other key operations take the ID as given.
func kmsTenantKeyID(ctx context.Context, keyID string) string {
	if keyID == "" {
		return ""
	}
	return kmsTenantKeyPrefix(ctx) + keyID
}

// kmsTenantKeyName is the inverse: the caller's name for a stored key ID.
func kmsTenantKeyName(ctx context.Context, keyID string) string {
	return strings.TrimPrefix(keyID, kmsTenantKeyPrefix(ctx))
}

func kmsTenantKeyPrefix(ctx context.Context) string {
	tenantID := qbiam.TenantFromContext(ctx)
	if quicbaas.IsSystemTenant(tenantID) {
		return ""
	}
	return "tenant/" + tenantID + "/"
}

// tenantCryptoClient is a crypto client that names each key in the namespace
// of the tenant ctx carries. The SDK crypto operations look a key up by the ID
// in the request, so without it a caller reaches another tenant's key by
// naming it, and not the key it generated itself.
type tenantCryptoClient struct {
	cryptoclient.Client
}

// newTenantCryptoClient wraps client; a nil client stays nil, so its routes
// still answer 503.
func newTenantCryptoClient(client cryptoclient.Client) cryptoclient.Client {
	if client == nil {
		return nil
	}
	return tenantCryptoClient{Client: client}
}

// Encrypt runs on the caller's tenant's key.
func (c tenantCryptoClient) Encrypt(ctx context.Context, req *cryptoclient.EncryptRequest) (*cryptoclient.EncryptResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	return c.Client.Encrypt(ctx, &scoped)
}

// Decrypt runs on the caller's tenant's key.
func (c tenantCryptoClient) Decrypt(ctx context.Context, req *cryptoclient.DecryptRequest) (*cryptoclient.DecryptResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	return c.Client.Decrypt(ctx, &scoped)
}

// Sign runs on the caller's tenant's key.
func (c tenantCryptoClient) Sign(ctx context.Context, req *cryptoclient.SignRequest) (*cryptoclient.SignResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	return c.Client.Sign(ctx, &scoped)
}

// Verify runs on the caller's tenant's key.
func (c tenantCryptoClient) Verify(ctx context.Context, req *cryptoclient.VerifyRequest) (*cryptoclient.VerifyResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	return c.Client.Verify(ctx, &scoped)
}

// Rewrap runs on the caller's tenant's key.
func (c tenantCryptoClient) Rewrap(ctx context.Context, req *cryptoclient.RewrapRequest) (*cryptoclient.RewrapResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	resp, err := c.Client.Rewrap(ctx, &scoped)
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	return &named, nil
}

// EncryptBatch runs on the caller's tenant's key.
func (c tenantCryptoClient) EncryptBatch(ctx context.Context, req *cryptoclient.EncryptBatchRequest) (*cryptoclient.EncryptBatchResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	resp, err := c.Client.EncryptBatch(ctx, &scoped)
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	return &named, nil
}

// DecryptBatch runs on the caller's tenant's key.
func (c tenantCryptoClient) DecryptBatch(ctx context.Context, req *cryptoclient.DecryptBatchRequest) (*cryptoclient.DecryptBatchResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	resp, err := c.Client.DecryptBatch(ctx, &scoped)
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	return &named, nil
}

// GenerateDataKey runs on the caller's tenant's key.
func (c tenantCryptoClient) GenerateDataKey(ctx context.Context, req *cryptoclient.GenerateDataKeyRequest) (*cryptoclient.GenerateDataKeyResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	resp, err := c.Client.GenerateDataKey(ctx, &scoped)
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	return &named, nil
}

// GenerateWrappedDataKey runs on the caller's tenant's key.
func (c tenantCryptoClient) GenerateWrappedDataKey(ctx context.Context, req *cryptoclient.GenerateWrappedDataKeyRequest) (*cryptoclient.GenerateWrappedDataKeyResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	resp, err := c.Client.GenerateWrappedDataKey(ctx, &scoped)
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	return &named, nil
}

// GenerateHMAC runs on the caller's tenant's key.
func (c tenantCryptoClient) GenerateHMAC(ctx context.Context, req *cryptoclient.GenerateHMACRequest) (*cryptoclient.GenerateHMACResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	resp, err := c.Client.GenerateHMAC(ctx, &scoped)
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	return &named, nil
}

// VerifyHMAC runs on the caller's tenant's key.
func (c tenantCryptoClient) VerifyHMAC(ctx context.Context, req *cryptoclient.VerifyHMACRequest) (*cryptoclient.VerifyHMACResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	return c.Client.VerifyHMAC(ctx, &scoped)
}

// tenantKMSClient does the same for the key management operations go-quicbaas
// does not scope. The ones it scopes pass through unchanged.
type tenantKMSClient struct {
	kmsclient.Client
}

// newTenantKMSClient wraps client; a nil client stays nil.
func newTenantKMSClient(client kmsclient.Client) kmsclient.Client {
	if client == nil {
		return nil
	}
	return tenantKMSClient{Client: client}
}

// ImportKey names the wrapping key in the caller's tenant; go-quicbaas scopes
// the imported key's own name.
func (c tenantKMSClient) ImportKey(ctx context.Context, req *kmsclient.ImportKeyRequest) (*kmsclient.ImportKeyResponse, error) {
	scoped := *req
	scoped.WrappingKeyID = kmsTenantKeyID(ctx, req.WrappingKeyID)
	return c.Client.ImportKey(ctx, &scoped)
}

// ExportKey runs on the caller's tenant's key and wrapping key.
func (c tenantKMSClient) ExportKey(ctx context.Context, req *kmsclient.ExportKeyRequest) (*kmsclient.ExportKeyResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	scoped.WrappingKeyID = kmsTenantKeyID(ctx, req.WrappingKeyID)
	resp, err := c.Client.ExportKey(ctx, &scoped)
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	named.WrappingKeyID = kmsTenantKeyName(ctx, resp.WrappingKeyID)
	return &named, nil
}

// GetPublicKey runs on the caller's tenant's key.
func (c tenantKMSClient) GetPublicKey(ctx context.Context, keyID string) (*kmsclient.GetPublicKeyResponse, error) {
	resp, err := c.Client.GetPublicKey(ctx, kmsTenantKeyID(ctx, keyID))
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	return &named, nil
}

// RevokeKey runs on the caller's tenant's key.
func (c tenantKMSClient) RevokeKey(ctx context.Context, keyID, reason string) error {
	return c.Client.RevokeKey(ctx, kmsTenantKeyID(ctx, keyID), reason)
}

// ListKeyVersions runs on the caller's tenant's key.
func (c tenantKMSClient) ListKeyVersions(ctx context.Context, keyID string) (*kmsclient.ListKeyVersionsResponse, error) {
	resp, err := c.Client.ListKeyVersions(ctx, kmsTenantKeyID(ctx, keyID))
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	return &named, nil
}

// UpdateKeyStatus runs on the caller's tenant's key.
func (c tenantKMSClient) UpdateKeyStatus(ctx context.Context, req *kmsclient.UpdateKeyStatusRequest) (*kmsclient.UpdateKeyStatusResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	resp, err := c.Client.UpdateKeyStatus(ctx, &scoped)
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	return &named, nil
}

// GetKeyMetadata runs on the caller's tenant's key.
func (c tenantKMSClient) GetKeyMetadata(ctx context.Context, keyID string) (*kmsclient.KeyMetadataResponse, error) {
	resp, err := c.Client.GetKeyMetadata(ctx, kmsTenantKeyID(ctx, keyID))
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	named.Name = kmsTenantKeyName(ctx, resp.Name)
	return &named, nil
}

// UpdateKeyMetadata runs on the caller's tenant's key.
func (c tenantKMSClient) UpdateKeyMetadata(ctx context.Context, req *kmsclient.UpdateKeyMetadataRequest) (*kmsclient.KeyMetadataResponse, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	resp, err := c.Client.UpdateKeyMetadata(ctx, &scoped)
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	named.Name = kmsTenantKeyName(ctx, resp.Name)
	return &named, nil
}

// SetKeyPolicy runs on the caller's tenant's key.
func (c tenantKMSClient) SetKeyPolicy(ctx context.Context, req *kmsclient.SetKeyPolicyRequest) error {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	return c.Client.SetKeyPolicy(ctx, &scoped)
}

// GetKeyPolicy runs on the caller's tenant's key.
func (c tenantKMSClient) GetKeyPolicy(ctx context.Context, keyID string) (*kmsclient.KeyPolicy, error) {
	resp, err := c.Client.GetKeyPolicy(ctx, kmsTenantKeyID(ctx, keyID))
	if err != nil || resp == nil {
		return resp, err
	}
	named := *resp
	named.KeyID = kmsTenantKeyName(ctx, resp.KeyID)
	return &named, nil
}

// SetKeyRotationPolicy runs on the caller's tenant's key.
func (c tenantKMSClient) SetKeyRotationPolicy(ctx context.Context, req *kmsclient.SetKeyRotationPolicyRequest) (*kmsclient.KeyRotationPolicy, error) {
	scoped := *req
	scoped.KeyID = kmsTenantKeyID(ctx, req.KeyID)
	return c.Client.SetKeyRotationPolicy(ctx, &scoped)
}

// GetKeyRotationPolicy runs on the caller's tenant's key.
func (c tenantKMSClient) GetKeyRotationPolicy(ctx context.Context, keyID string) (*kmsclient.KeyRotationPolicy, error) {
	return c.Client.GetKeyRotationPolicy(ctx, kmsTenantKeyID(ctx, keyID))
}

// DeleteKeyRotationPolicy runs on the caller's tenant's key.
func (c tenantKMSClient) DeleteKeyRotationPolicy(ctx context.Context, keyID string) error {
	return c.Client.DeleteKeyRotationPolicy(ctx, kmsTenantKeyID(ctx, keyID))
}
