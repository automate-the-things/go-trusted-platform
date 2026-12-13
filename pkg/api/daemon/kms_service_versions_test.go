package daemon

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	pb "github.com/jeremyhahn/go-quicbaas/api/proto"
	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeDEKClient records the requests the DEK adapter sends and answers with
// fixed DEK metadata, or with err when it is set.
type fakeDEKClient struct {
	err        error
	info       dekclient.DEKInfo
	lastCreate *dekclient.CreateDEKRequest
	lastList   *dekclient.ListDEKsRequest
	lastRotate *dekclient.RotateDEKRequest
	lastDelete *dekclient.DeleteDEKRequest
	lastSafety *dekclient.SetDEKSafetyRequest
	lastPath   string
}

func (f *fakeDEKClient) CreateDEK(ctx context.Context, req *dekclient.CreateDEKRequest) (*dekclient.CreateDEKResponse, error) {
	f.lastCreate = req
	if f.err != nil {
		return nil, f.err
	}
	info := f.info
	return &dekclient.CreateDEKResponse{DEK: &info}, nil
}

func (f *fakeDEKClient) GetDEK(ctx context.Context, path string) (*dekclient.DEKInfo, error) {
	f.lastPath = path
	if f.err != nil {
		return nil, f.err
	}
	info := f.info
	return &info, nil
}

func (f *fakeDEKClient) ListDEKs(ctx context.Context, req *dekclient.ListDEKsRequest) (*dekclient.ListDEKsResponse, error) {
	f.lastList = req
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.ListDEKsResponse{DEKs: []dekclient.DEKInfo{f.info}, TotalCount: 1}, nil
}

func (f *fakeDEKClient) RotateDEK(ctx context.Context, req *dekclient.RotateDEKRequest) (*dekclient.RotateDEKResponse, error) {
	f.lastRotate = req
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.RotateDEKResponse{Path: req.Path, OldVersion: 1, NewVersion: 2}, nil
}

func (f *fakeDEKClient) DeleteDEK(ctx context.Context, req *dekclient.DeleteDEKRequest) (*dekclient.DeleteDEKResponse, error) {
	f.lastDelete = req
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.DeleteDEKResponse{Path: req.Path, Deleted: true}, nil
}

func (f *fakeDEKClient) GetDEKStatus(ctx context.Context, path string) (*dekclient.DEKStatusResponse, error) {
	f.lastPath = path
	if f.err != nil {
		return nil, f.err
	}
	info := f.info
	return &dekclient.DEKStatusResponse{
		DEK:                  &info,
		ReencryptionProgress: &dekclient.ReencryptionProgress{InProgress: true, TotalKeys: 10, ProcessedKeys: 4, FailedKeys: 1},
	}, nil
}

func (f *fakeDEKClient) SetDefaultDEK(ctx context.Context, path string) (*dekclient.SetDefaultDEKResponse, error) {
	f.lastPath = path
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.SetDefaultDEKResponse{Path: path, PreviousDefault: "tenants/a/old"}, nil
}

func (f *fakeDEKClient) SetDEKSafety(ctx context.Context, req *dekclient.SetDEKSafetyRequest) error {
	f.lastSafety = req
	return f.err
}

func (f *fakeDEKClient) ClearDEKSafety(ctx context.Context, path string) error {
	f.lastPath = path
	return f.err
}

func (f *fakeDEKClient) StartReencryption(ctx context.Context, req *dekclient.StartReencryptionRequest) (*dekclient.StartReencryptionResponse, error) {
	return nil, errKMSLifecycleMock{method: "StartReencryption"}
}

func (f *fakeDEKClient) GetReencryptionProgress(ctx context.Context, req *dekclient.GetReencryptionProgressRequest) (*dekclient.ReencryptionProgressResponse, error) {
	return nil, errKMSLifecycleMock{method: "GetReencryptionProgress"}
}

func testDEKInfo() dekclient.DEKInfo {
	return dekclient.DEKInfo{
		Path:          "tenants/a/dek",
		Algorithm:     "AES-256-GCM",
		Version:       3,
		Status:        "active",
		IsDefault:     true,
		CreatedAt:     time.Unix(1700000000, 0),
		UsageCount:    25,
		MaxUsageCount: 100,
		BytesUsed:     10,
		MaxBytesUsed:  20,
		Description:   "orders",
		BackendType:   "software",
	}
}

func TestDEKServerAdapter_DelegatesToDEKClient(t *testing.T) {
	ctx := context.Background()
	client := &fakeDEKClient{info: testDEKInfo()}
	adapter := NewDEKServerAdapter(client, slog.Default())

	created, err := adapter.CreateDEK(ctx, &pb.CreateDEKRequest{
		Path:          "tenants/a/dek",
		Algorithm:     pb.KeyAlgorithm_KEY_ALG_CHACHA20_POLY1305,
		Description:   "orders",
		MaxOperations: 100,
	})
	require.NoError(t, err)
	assert.Equal(t, pb.KeyAlgorithm_KEY_ALG_CHACHA20_POLY1305, dekAlgorithmToPb(client.lastCreate.Algorithm))
	assert.Equal(t, uint64(100), client.lastCreate.MaxOperations)
	assert.Equal(t, pb.KeyAlgorithm_KEY_ALG_AES_256_GCM, created.GetDek().GetAlgorithm())
	assert.Equal(t, uint64(3), created.GetDek().GetVersion())
	assert.Equal(t, int64(1700000000), created.GetDek().GetCreatedAt())
	assert.Zero(t, created.GetDek().GetRotatedAt(), "zero time maps to 0")

	got, err := adapter.GetDEK(ctx, &pb.GetDEKRequest{Path: "tenants/a/dek"})
	require.NoError(t, err)
	assert.Equal(t, "tenants/a/dek", client.lastPath)
	assert.True(t, got.GetDek().GetIsDefault())

	listed, err := adapter.ListDEKs(ctx, &pb.ListDEKsRequest{Prefix: "tenants/", Recursive: true, Limit: 5})
	require.NoError(t, err)
	assert.Equal(t, &dekclient.ListDEKsRequest{Prefix: "tenants/", Recursive: true, Limit: 5}, client.lastList)
	require.Len(t, listed.GetDeks(), 1)
	assert.Equal(t, int32(1), listed.GetTotalCount())

	rotated, err := adapter.RotateDEK(ctx, &pb.RotateDEKRequest{Path: "tenants/a/dek", Background: true})
	require.NoError(t, err)
	assert.True(t, client.lastRotate.Background)
	assert.Equal(t, uint64(1), rotated.GetOldVersion())
	assert.Equal(t, uint64(2), rotated.GetNewVersion())

	deleted, err := adapter.DeleteDEK(ctx, &pb.DeleteDEKRequest{Path: "tenants/a/dek", Force: true, MigrateTo: "tenants/b/dek"})
	require.NoError(t, err)
	assert.Equal(t, &dekclient.DeleteDEKRequest{Path: "tenants/a/dek", Force: true, MigrateTo: "tenants/b/dek"}, client.lastDelete)
	assert.True(t, deleted.GetDeleted())

	st, err := adapter.GetDEKStatus(ctx, &pb.GetDEKStatusRequest{Path: "tenants/a/dek"})
	require.NoError(t, err)
	assert.InDelta(t, 50.0, st.GetUsagePercent(), 0.001, "the byte limit (10/20) dominates the count limit (25/100)")
	assert.Equal(t, int32(4), st.GetReencryptionProgress().GetProcessedKeys())
	assert.True(t, st.GetReencryptionProgress().GetInProgress())

	def, err := adapter.SetDefaultDEK(ctx, &pb.SetDefaultDEKRequest{Path: "tenants/a/dek"})
	require.NoError(t, err)
	assert.Equal(t, "tenants/a/dek", client.lastPath)
	assert.Equal(t, "tenants/a/dek", def.GetPath())
	assert.Equal(t, "tenants/a/old", def.GetPreviousDefault())

	safety, err := adapter.SetDEKSafety(ctx, &pb.SetDEKSafetyRequest{
		Path: "tenants/a/dek", MaxOperations: 1000, MaxBytes: 4096, WarningPercent: 75,
	})
	require.NoError(t, err)
	assert.Equal(t, &dekclient.SetDEKSafetyRequest{
		Path: "tenants/a/dek", MaxOperations: 1000, MaxBytes: 4096, WarningPercent: 75,
	}, client.lastSafety)
	assert.Equal(t, "tenants/a/dek", safety.GetPath())

	client.lastPath = ""
	cleared, err := adapter.ClearDEKSafety(ctx, &pb.ClearDEKSafetyRequest{Path: "tenants/a/dek"})
	require.NoError(t, err)
	assert.Equal(t, "tenants/a/dek", client.lastPath)
	assert.Equal(t, "tenants/a/dek", cleared.GetPath())
}

func TestDEKServerAdapter_Errors(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(a *DEKServerAdapter, path string) error{
		"CreateDEK": func(a *DEKServerAdapter, path string) error {
			_, err := a.CreateDEK(ctx, &pb.CreateDEKRequest{Path: path})
			return err
		},
		"GetDEK": func(a *DEKServerAdapter, path string) error {
			_, err := a.GetDEK(ctx, &pb.GetDEKRequest{Path: path})
			return err
		},
		"RotateDEK": func(a *DEKServerAdapter, path string) error {
			_, err := a.RotateDEK(ctx, &pb.RotateDEKRequest{Path: path})
			return err
		},
		"DeleteDEK": func(a *DEKServerAdapter, path string) error {
			_, err := a.DeleteDEK(ctx, &pb.DeleteDEKRequest{Path: path})
			return err
		},
		"GetDEKStatus": func(a *DEKServerAdapter, path string) error {
			_, err := a.GetDEKStatus(ctx, &pb.GetDEKStatusRequest{Path: path})
			return err
		},
		"SetDefaultDEK": func(a *DEKServerAdapter, path string) error {
			_, err := a.SetDefaultDEK(ctx, &pb.SetDefaultDEKRequest{Path: path})
			return err
		},
		"SetDEKSafety": func(a *DEKServerAdapter, path string) error {
			_, err := a.SetDEKSafety(ctx, &pb.SetDEKSafetyRequest{Path: path})
			return err
		},
		"ClearDEKSafety": func(a *DEKServerAdapter, path string) error {
			_, err := a.ClearDEKSafety(ctx, &pb.ClearDEKSafetyRequest{Path: path})
			return err
		},
	}
	failing := map[string]codes.Code{
		"CreateDEK":      codes.Internal,
		"GetDEK":         codes.NotFound,
		"RotateDEK":      codes.Internal,
		"DeleteDEK":      codes.Internal,
		"GetDEKStatus":   codes.NotFound,
		"SetDefaultDEK":  codes.Internal,
		"SetDEKSafety":   codes.Internal,
		"ClearDEKSafety": codes.Internal,
	}

	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			unavailable := NewDEKServerAdapter(nil, slog.Default())
			assert.Equal(t, codes.Unavailable, status.Code(call(unavailable, "p")))

			client := &fakeDEKClient{info: testDEKInfo()}
			adapter := NewDEKServerAdapter(client, slog.Default())
			assert.Equal(t, codes.InvalidArgument, status.Code(call(adapter, "")))

			client.err = errKMSLifecycleMock{method: name}
			assert.Equal(t, failing[name], status.Code(call(adapter, "p")))
		})
	}

	t.Run("ListDEKs", func(t *testing.T) {
		_, err := NewDEKServerAdapter(nil, slog.Default()).ListDEKs(ctx, &pb.ListDEKsRequest{})
		assert.Equal(t, codes.Unavailable, status.Code(err))

		client := &fakeDEKClient{err: errKMSLifecycleMock{method: "ListDEKs"}}
		_, err = NewDEKServerAdapter(client, slog.Default()).ListDEKs(ctx, &pb.ListDEKsRequest{})
		assert.Equal(t, codes.Internal, status.Code(err))
	})
}

func TestDEKAlgorithmToPb(t *testing.T) {
	assert.Equal(t, pb.KeyAlgorithm_KEY_ALG_AES_256_GCM, dekAlgorithmToPb("aes-256-gcm"))
	assert.Equal(t, pb.KeyAlgorithm_KEY_ALG_CHACHA20_POLY1305, dekAlgorithmToPb("ChaCha20-Poly1305"))
	assert.Equal(t, pb.KeyAlgorithm_KEY_ALG_UNSPECIFIED, dekAlgorithmToPb("rot13"))
}

func TestDEKUsagePercent_NoLimits(t *testing.T) {
	assert.Zero(t, dekUsagePercent(&dekclient.DEKInfo{UsageCount: 99, BytesUsed: 99}))
}

// versionSecretsClient answers the secret version, rotate, rollback and
// status calls; every other method fails through extSecretsClientMock.
type versionSecretsClient struct {
	extSecretsClientMock
	lastGetVersion *secretsclient.GetSecretVersionRequest
	lastRotate     *secretsclient.RotateSecretRequest
	lastRollback   *secretsclient.RollbackSecretRequest
	lastStatus     *secretsclient.UpdateSecretStatusRequest
}

func (c *versionSecretsClient) GetVersion(ctx context.Context, req *secretsclient.GetSecretVersionRequest) (*secretsclient.SecretVersionInfo, error) {
	c.lastGetVersion = req
	return &secretsclient.SecretVersionInfo{SecretID: req.SecretID, Version: req.Version, Data: []byte("v1-data"), CreatedBy: "ops"}, nil
}

func (c *versionSecretsClient) ListVersions(ctx context.Context, secretID string) (*secretsclient.ListSecretVersionsResponse, error) {
	return &secretsclient.ListSecretVersionsResponse{Versions: []secretsclient.SecretVersionInfo{
		{SecretID: secretID, Version: 1, Data: []byte("v1-data")},
		{SecretID: secretID, Version: 2, Data: []byte("v2-data")},
	}}, nil
}

func (c *versionSecretsClient) Rotate(ctx context.Context, req *secretsclient.RotateSecretRequest) (*secretsclient.RotateSecretResponse, error) {
	c.lastRotate = req
	return &secretsclient.RotateSecretResponse{SecretID: req.SecretID, OldVersion: 2, NewVersion: 3}, nil
}

func (c *versionSecretsClient) Rollback(ctx context.Context, req *secretsclient.RollbackSecretRequest) (*secretsclient.RollbackSecretResponse, error) {
	c.lastRollback = req
	return &secretsclient.RollbackSecretResponse{SecretID: req.SecretID, NewVersion: 4}, nil
}

func (c *versionSecretsClient) UpdateStatus(ctx context.Context, req *secretsclient.UpdateSecretStatusRequest) error {
	c.lastStatus = req
	return nil
}

func TestSecretsServerAdapter_VersionsDelegateToSecretsClient(t *testing.T) {
	ctx := context.Background()
	client := &versionSecretsClient{}
	adapter := NewSecretsServerAdapter(client, slog.Default())

	got, err := adapter.GetSecretVersion(ctx, &pb.GetSecretVersionRequest{SecretId: "db/pw", Version: 1})
	require.NoError(t, err)
	assert.Equal(t, &secretsclient.GetSecretVersionRequest{SecretID: "db/pw", Version: 1}, client.lastGetVersion)
	assert.Equal(t, []byte("v1-data"), got.GetData())
	assert.Equal(t, "ops", got.GetVersion().GetCreatedBy())

	listed, err := adapter.ListSecretVersions(ctx, &pb.ListSecretVersionsRequest{SecretId: "db/pw"})
	require.NoError(t, err)
	require.Len(t, listed.GetVersions(), 2)
	assert.Equal(t, uint64(2), listed.GetVersions()[1].GetVersion())

	rotated, err := adapter.RotateSecret(ctx, &pb.RotateSecretRequest{SecretId: "db/pw", NewData: []byte("v3"), Metadata: map[string]string{"by": "ops"}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"_raw":"djM="}`, string(client.lastRotate.NewData), "rotate wraps the new bytes the way StoreSecret does")
	assert.Equal(t, "ops", client.lastRotate.Metadata["by"])
	assert.Equal(t, uint64(3), rotated.GetNewVersion())

	rolled, err := adapter.RollbackSecret(ctx, &pb.RollbackSecretRequest{SecretId: "db/pw", TargetVersion: 1})
	require.NoError(t, err)
	assert.Equal(t, 1, client.lastRollback.TargetVersion)
	assert.Equal(t, uint64(4), rolled.GetNewVersion())

	updated, err := adapter.UpdateSecretStatus(ctx, &pb.UpdateSecretStatusRequest{SecretId: "db/pw", Status: pb.SecretStatus_SECRET_STATUS_DISABLED})
	require.NoError(t, err)
	assert.Equal(t, secretsclient.SecretStatusDisabled, client.lastStatus.Status)
	assert.Equal(t, pb.SecretStatus_SECRET_STATUS_DISABLED, updated.GetStatus())
}

// payloadSecretsClient keeps each version's stored payload the way the secrets
// service does: Store writes the request's encoded data map, Rotate writes
// NewData as given, Get decodes the latest payload into the data map and
// GetVersion returns a version's payload still encoded.
type payloadSecretsClient struct {
	extSecretsClientMock
	versions [][]byte
}

func (c *payloadSecretsClient) Store(ctx context.Context, req *secretsclient.StoreSecretRequest) (*secretsclient.StoreSecretResponse, error) {
	payload, err := req.Payload()
	if err != nil {
		return nil, err
	}
	c.versions = append(c.versions, payload)
	return &secretsclient.StoreSecretResponse{Version: len(c.versions)}, nil
}

func (c *payloadSecretsClient) Rotate(ctx context.Context, req *secretsclient.RotateSecretRequest) (*secretsclient.RotateSecretResponse, error) {
	c.versions = append(c.versions, req.NewData)
	return &secretsclient.RotateSecretResponse{SecretID: req.SecretID, OldVersion: len(c.versions) - 1, NewVersion: len(c.versions)}, nil
}

func (c *payloadSecretsClient) Get(ctx context.Context, path string, opts ...secretsclient.GetOption) (*secretsclient.Secret, error) {
	var data map[string]interface{}
	if err := json.Unmarshal(c.versions[len(c.versions)-1], &data); err != nil {
		return nil, err
	}
	return &secretsclient.Secret{Path: path, Data: data, Version: len(c.versions)}, nil
}

func (c *payloadSecretsClient) GetVersion(ctx context.Context, req *secretsclient.GetSecretVersionRequest) (*secretsclient.SecretVersionInfo, error) {
	return &secretsclient.SecretVersionInfo{SecretID: req.SecretID, Version: req.Version, Data: c.versions[req.Version-1]}, nil
}

// TestSecretsServerAdapter_RotatedVersionsReadBack stores a secret, rotates it
// and reads version 1's exact bytes through GetSecretVersion and the rotated
// bytes through GetSecret and GetSecretVersion.
func TestSecretsServerAdapter_RotatedVersionsReadBack(t *testing.T) {
	ctx := context.Background()
	adapter := NewSecretsServerAdapter(&payloadSecretsClient{}, slog.Default())
	original := []byte{0x00, 0xff, 'v', '1'}
	rotated := []byte("rotated-data")

	_, err := adapter.StoreSecret(ctx, &pb.StoreSecretRequest{SecretId: "db/pw", Data: original})
	require.NoError(t, err)
	_, err = adapter.RotateSecret(ctx, &pb.RotateSecretRequest{SecretId: "db/pw", NewData: rotated})
	require.NoError(t, err)

	v1, err := adapter.GetSecretVersion(ctx, &pb.GetSecretVersionRequest{SecretId: "db/pw", Version: 1})
	require.NoError(t, err)
	assert.Equal(t, original, v1.GetData())

	v2, err := adapter.GetSecretVersion(ctx, &pb.GetSecretVersionRequest{SecretId: "db/pw", Version: 2})
	require.NoError(t, err)
	assert.Equal(t, rotated, v2.GetData())

	latest, err := adapter.GetSecret(ctx, &pb.GetSecretRequest{SecretId: "db/pw"})
	require.NoError(t, err)
	assert.Equal(t, rotated, latest.GetData())
	assert.Equal(t, uint64(2), latest.GetVersion())
}

func TestSecretVersionData(t *testing.T) {
	got, err := secretVersionData("p", []byte("opaque"))
	require.NoError(t, err)
	assert.Equal(t, []byte("opaque"), got, "a payload that is not a data map is returned as stored")

	got, err = secretVersionData("p", []byte(`{"other":"x"}`))
	require.NoError(t, err)
	assert.Equal(t, []byte(`{"other":"x"}`), got, "a data map without the raw or data key is returned as stored")

	got, err = secretVersionData("p", []byte(`{"data":"text"}`))
	require.NoError(t, err)
	assert.Equal(t, []byte("text"), got)

	_, err = secretVersionData("p", []byte(`{"_raw":"%%"}`))
	assert.Error(t, err)
}

// v0162RollbackClient answers a rollback the way go-quicbaas v0.16.2 does:
// NewVersion is TargetVersion+1 although the rollback appended the
// secret's newest version.
type v0162RollbackClient struct {
	versionSecretsClient
}

func (c *v0162RollbackClient) Rollback(ctx context.Context, req *secretsclient.RollbackSecretRequest) (*secretsclient.RollbackSecretResponse, error) {
	return &secretsclient.RollbackSecretResponse{SecretID: req.SecretID, NewVersion: req.TargetVersion + 1}, nil
}

func (c *v0162RollbackClient) ListVersions(ctx context.Context, secretID string) (*secretsclient.ListSecretVersionsResponse, error) {
	return &secretsclient.ListSecretVersionsResponse{Versions: []secretsclient.SecretVersionInfo{
		{SecretID: secretID, Version: 3}, {SecretID: secretID, Version: 1}, {SecretID: secretID, Version: 2},
	}}, nil
}

// TestSecretsServerAdapter_RollbackReportsNewestVersion stores, rotates and
// rolls a secret back to version 1: the rollback wrote version 3, so the
// adapter reports 3, not the SDK's TargetVersion+1.
func TestSecretsServerAdapter_RollbackReportsNewestVersion(t *testing.T) {
	adapter := NewSecretsServerAdapter(&v0162RollbackClient{}, slog.Default())
	rolled, err := adapter.RollbackSecret(context.Background(), &pb.RollbackSecretRequest{SecretId: "db/pw", TargetVersion: 1})
	require.NoError(t, err)
	assert.Equal(t, uint64(3), rolled.GetNewVersion())
}

func TestSecretsServerAdapter_VersionsErrors(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(a *SecretsServerAdapter, id string) error{
		"GetSecretVersion": func(a *SecretsServerAdapter, id string) error {
			_, err := a.GetSecretVersion(ctx, &pb.GetSecretVersionRequest{SecretId: id, Version: 1})
			return err
		},
		"ListSecretVersions": func(a *SecretsServerAdapter, id string) error {
			_, err := a.ListSecretVersions(ctx, &pb.ListSecretVersionsRequest{SecretId: id})
			return err
		},
		"RotateSecret": func(a *SecretsServerAdapter, id string) error {
			_, err := a.RotateSecret(ctx, &pb.RotateSecretRequest{SecretId: id, NewData: []byte("x")})
			return err
		},
		"RollbackSecret": func(a *SecretsServerAdapter, id string) error {
			_, err := a.RollbackSecret(ctx, &pb.RollbackSecretRequest{SecretId: id, TargetVersion: 1})
			return err
		},
		"UpdateSecretStatus": func(a *SecretsServerAdapter, id string) error {
			_, err := a.UpdateSecretStatus(ctx, &pb.UpdateSecretStatusRequest{SecretId: id, Status: pb.SecretStatus_SECRET_STATUS_ENABLED})
			return err
		},
	}
	failing := map[string]codes.Code{
		"GetSecretVersion":   codes.NotFound,
		"ListSecretVersions": codes.NotFound,
		"RotateSecret":       codes.Internal,
		"RollbackSecret":     codes.Internal,
		"UpdateSecretStatus": codes.Internal,
	}

	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, codes.Unavailable, status.Code(call(NewSecretsServerAdapter(nil, slog.Default()), "db/pw")))

			adapter := NewSecretsServerAdapter(&extSecretsClientMock{}, slog.Default())
			assert.Equal(t, codes.InvalidArgument, status.Code(call(adapter, "")))
			assert.Equal(t, failing[name], status.Code(call(adapter, "db/pw")))
		})
	}

	adapter := NewSecretsServerAdapter(&versionSecretsClient{}, slog.Default())
	_, err := adapter.RotateSecret(ctx, &pb.RotateSecretRequest{SecretId: "db/pw"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "rotate without new data")
	_, err = adapter.RollbackSecret(ctx, &pb.RollbackSecretRequest{SecretId: "db/pw"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "rollback without a target version")
	_, err = adapter.UpdateSecretStatus(ctx, &pb.UpdateSecretStatusRequest{SecretId: "db/pw"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "unspecified status")
}
