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
	"encoding/base64"
	"fmt"
	"sort"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-quicbaas/api/proto"
	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/errclass"
)

const (
	// secretRawKey is the SDK data-map key the adapter stores the opaque
	// secret bytes under.
	secretRawKey = "_raw"

	// secretPrefixDataKey names the secret bytes in a GetSecretsByPrefix
	// SecretData.Data map.
	secretPrefixDataKey = "data"
)

// ErrSecretRawData reports a stored secret whose raw payload is neither
// bytes nor a base64 string, so the adapter cannot return its data.
type ErrSecretRawData struct {
	SecretID string
	Type     string
}

func (e ErrSecretRawData) Error() string {
	return fmt.Sprintf("secret %q: raw data has unsupported type %s", e.SecretID, e.Type)
}

// GRPCStatus maps the error to codes.DataLoss: the secret exists but its
// payload cannot be decoded.
func (e ErrSecretRawData) GRPCStatus() *status.Status {
	return status.New(codes.DataLoss, e.Error())
}

// secretRawData extracts the secret bytes StoreSecret wrote under
// secretRawKey. The SDK keeps them as []byte in memory, but a transport
// that JSON-encodes the data map (the embedded transport does) returns them
// as a base64 string. A data map without secretRawKey carries no raw
// payload; secretData reads such a secret's stored bytes instead.
func secretRawData(secretID string, data map[string]interface{}) ([]byte, error) {
	raw, ok := data[secretRawKey]
	if !ok || raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case []byte:
		return v, nil
	case string:
		decoded, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, ErrSecretRawData{SecretID: secretID, Type: "non-base64 string"}
		}
		return decoded, nil
	default:
		return nil, ErrSecretRawData{SecretID: secretID, Type: fmt.Sprintf("%T", raw)}
	}
}

// secretData returns the bytes of the secret Get answered at path. A secret
// StoreSecret wrote carries them under secretRawKey and is decoded by
// secretRawData. Any other secret (one RotateSecret or the quicbaas secrets
// service wrote, which passes the caller's bytes through) has no such key,
// and Get answers its payload decoded: a JSON object as its fields, other
// bytes as a string. Neither form returns the bytes as they were stored, so
// they are read with GetWithBytes, whose empty field lends the whole stored
// payload verbatim. The read is pinned to the version Get answered, so that
// data, metadata and version belong together.
func (a *SecretsServerAdapter) secretData(ctx context.Context, path string, secret *quicbaas.Secret) ([]byte, error) {
	if isSecretRawMap(secret.Data) {
		return secretRawData(path, secret.Data)
	}
	var opts []quicbaas.SecretOption
	if secret.Version > 0 {
		opts = append(opts, quicbaas.WithSecretVersion(secret.Version))
	}
	var data []byte
	err := a.client.GetWithBytes(ctx, path, "", func(payload []byte) error {
		// The lent slice is valid only during the call.
		data = append([]byte(nil), payload...)
		return nil
	}, opts...)
	if err != nil {
		return nil, status.Errorf(errclass.Code(err), "read secret %q failed: %v", path, err)
	}
	return data, nil
}

// tenantSecretsClient is the secrets client the adapter holds. It binds each
// call to the caller's tenant with tenantCall before the SDK client sees it.
type tenantSecretsClient struct {
	client       quicbaas.SecretsClient
	systemTenant string
}

var _ quicbaas.SecretsClient = (*tenantSecretsClient)(nil)

// NewTenantSecretsClient returns client with each call bound to the caller's
// tenant. systemTenant is the tenant ID of the platform's administrators. It
// returns nil for a nil client.
func NewTenantSecretsClient(client quicbaas.SecretsClient, systemTenant string) quicbaas.SecretsClient {
	if client == nil {
		return nil
	}
	return &tenantSecretsClient{client: client, systemTenant: systemTenant}
}

// Store stores a secret under the caller's tenant.
func (c *tenantSecretsClient) Store(ctx context.Context, req *quicbaas.StoreSecretRequest) (*quicbaas.StoreSecretResponse, error) {
	ctx, err := tenantNameCall(ctx, c.systemTenant, req.Path)
	if err != nil {
		return nil, err
	}
	return c.client.Store(ctx, req)
}

// Get reads a secret of the caller's tenant.
func (c *tenantSecretsClient) Get(ctx context.Context, path string, opts ...quicbaas.SecretOption) (*secretsclient.Secret, error) {
	ctx, err := tenantNameCall(ctx, c.systemTenant, path)
	if err != nil {
		return nil, err
	}
	return c.client.Get(ctx, path, opts...)
}

// GetWithBytes lends fn the stored bytes of a secret of the caller's tenant.
func (c *tenantSecretsClient) GetWithBytes(ctx context.Context, path, field string, fn func([]byte) error, opts ...quicbaas.SecretOption) error {
	ctx, err := tenantNameCall(ctx, c.systemTenant, path)
	if err != nil {
		return err
	}
	return c.client.GetWithBytes(ctx, path, field, fn, opts...)
}

// GetVersion reads one version of a secret of the caller's tenant.
func (c *tenantSecretsClient) GetVersion(ctx context.Context, req *secretsclient.GetSecretVersionRequest) (*secretsclient.SecretVersionInfo, error) {
	ctx, err := tenantNameCall(ctx, c.systemTenant, req.SecretID)
	if err != nil {
		return nil, err
	}
	return c.client.GetVersion(ctx, req)
}

// ListVersions lists the versions of a secret of the caller's tenant.
func (c *tenantSecretsClient) ListVersions(ctx context.Context, secretID string) (*secretsclient.ListSecretVersionsResponse, error) {
	ctx, err := tenantNameCall(ctx, c.systemTenant, secretID)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.ListVersions(ctx, secretID)
	if err != nil {
		return nil, c.missing(ctx, secretID, err)
	}
	return resp, nil
}

// List lists the caller's secrets under a prefix. A prefix outside the caller's
// scope lists nothing.
func (c *tenantSecretsClient) List(ctx context.Context, prefix string) (*quicbaas.ListSecretsResponse, error) {
	ctx, scope, err := tenantCall(ctx, c.systemTenant)
	if err != nil {
		return nil, err
	}
	if hasRelativeSegment(prefix) {
		return &quicbaas.ListSecretsResponse{}, nil
	}
	resp, err := c.client.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	return &quicbaas.ListSecretsResponse{Paths: scope.filter(resp.Paths)}, nil
}

// missing returns the error of a failed call on a named secret. QuicBaaS
// answers some calls on a name that does not exist with an internal error;
// those answer NotFound, as a name outside the caller's scope does.
func (c *tenantSecretsClient) missing(ctx context.Context, name string, err error) error {
	if errclass.Code(err) != codes.Internal {
		return err
	}
	if _, getErr := c.client.Get(ctx, name); getErr != nil && errclass.Code(getErr) == codes.NotFound {
		return ErrTenantCallRefused{Code: codes.NotFound, Reason: "not found"}
	}
	return err
}

// Delete deletes a secret of the caller's tenant.
func (c *tenantSecretsClient) Delete(ctx context.Context, path string) error {
	ctx, err := tenantNameCall(ctx, c.systemTenant, path)
	if err != nil {
		return err
	}
	if err := c.client.Delete(ctx, path); err != nil {
		return c.missing(ctx, path, err)
	}
	return nil
}

// Ensure returns a secret of the caller's tenant, and stores a generated one
// when there is none.
func (c *tenantSecretsClient) Ensure(ctx context.Context, req *secretsclient.EnsureSecretRequest) (*secretsclient.EnsureSecretResponse, error) {
	ctx, err := tenantNameCall(ctx, c.systemTenant, req.Path)
	if err != nil {
		return nil, err
	}
	return c.client.Ensure(ctx, req)
}

// Rotate writes a new version of a secret of the caller's tenant.
func (c *tenantSecretsClient) Rotate(ctx context.Context, req *secretsclient.RotateSecretRequest) (*secretsclient.RotateSecretResponse, error) {
	ctx, err := tenantNameCall(ctx, c.systemTenant, req.SecretID)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Rotate(ctx, req)
	if err != nil {
		return nil, c.missing(ctx, req.SecretID, err)
	}
	return resp, nil
}

// Rollback writes an earlier version of a secret of the caller's tenant as its
// newest.
func (c *tenantSecretsClient) Rollback(ctx context.Context, req *secretsclient.RollbackSecretRequest) (*secretsclient.RollbackSecretResponse, error) {
	ctx, err := tenantNameCall(ctx, c.systemTenant, req.SecretID)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Rollback(ctx, req)
	if err != nil {
		return nil, c.missing(ctx, req.SecretID, err)
	}
	return resp, nil
}

// UpdateStatus sets the status of a secret of the caller's tenant.
func (c *tenantSecretsClient) UpdateStatus(ctx context.Context, req *secretsclient.UpdateSecretStatusRequest) error {
	ctx, err := tenantNameCall(ctx, c.systemTenant, req.SecretID)
	if err != nil {
		return err
	}
	if err := c.client.UpdateStatus(ctx, req); err != nil {
		return c.missing(ctx, req.SecretID, err)
	}
	return nil
}

// SetRotationPolicy sets the rotation policy of a secret of the caller's
// tenant.
func (c *tenantSecretsClient) SetRotationPolicy(ctx context.Context, req *secretsclient.SetRotationPolicyRequest) error {
	ctx, err := tenantNameCall(ctx, c.systemTenant, req.SecretID)
	if err != nil {
		return err
	}
	if err := c.client.SetRotationPolicy(ctx, req); err != nil {
		return c.missing(ctx, req.SecretID, err)
	}
	return nil
}

// GetRotationPolicy reads the rotation policy of a secret of the caller's
// tenant.
func (c *tenantSecretsClient) GetRotationPolicy(ctx context.Context, secretID string) (*secretsclient.RotationPolicy, error) {
	ctx, err := tenantNameCall(ctx, c.systemTenant, secretID)
	if err != nil {
		return nil, err
	}
	return c.client.GetRotationPolicy(ctx, secretID)
}

// listSecretPaths returns the sorted secret paths under prefix so offset
// cursors page through a stable order.
func (a *SecretsServerAdapter) listSecretPaths(ctx context.Context, prefix string) ([]string, error) {
	resp, err := a.client.List(ctx, prefix)
	if err != nil {
		return nil, status.Errorf(callErrorCode(err, codes.Internal), "list secrets failed: %v", err)
	}
	paths := append([]string(nil), resp.Paths...)
	sort.Strings(paths)
	return paths, nil
}

// GetSecretsByPrefix returns the secrets whose path starts with the prefix,
// one page at a time, with their data when IncludeData is set.
func (a *SecretsServerAdapter) GetSecretsByPrefix(ctx context.Context, req *pb.GetSecretsByPrefixRequest) (*pb.GetSecretsByPrefixResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "Secrets service unavailable")
	}

	paths, err := a.listSecretPaths(ctx, req.GetPrefix())
	if err != nil {
		return nil, err
	}
	start, end, nextCursor, hasMore, err := paginateKMSOffset(len(paths), req.GetLimit(), req.GetCursor())
	if err != nil {
		return nil, err
	}

	secrets := make(map[string]*pb.SecretData, end-start)
	for _, path := range paths[start:end] {
		entry := &pb.SecretData{}
		if req.GetIncludeData() {
			secret, getErr := a.client.Get(ctx, path)
			if getErr != nil {
				return nil, status.Errorf(callErrorCode(getErr, codes.Internal), "get secret %q failed: %v", path, getErr)
			}
			raw, rawErr := a.secretData(ctx, path, secret)
			if rawErr != nil {
				return nil, rawErr
			}
			entry.Data = map[string][]byte{secretPrefixDataKey: raw}
			entry.Metadata = secret.Metadata
			entry.Version = int64(secret.Version)
		}
		secrets[path] = entry
	}

	return &pb.GetSecretsByPrefixResponse{
		Secrets:    secrets,
		NextCursor: nextCursor,
		HasMore:    hasMore,
		TotalCount: int32(len(paths)),
		Timestamp:  time.Now().Unix(),
	}, nil
}
