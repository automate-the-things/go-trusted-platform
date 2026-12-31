package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"testing"
	"time"

	pb "github.com/jeremyhahn/go-quicbaas/api/proto"

	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"
	dekpb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen/dekpb"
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

	lastReencrypt *dekclient.StartReencryptionRequest
	lastProgress  *dekclient.GetReencryptionProgressRequest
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
	f.lastReencrypt = req
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.StartReencryptionResponse{OperationID: "op-1", Path: req.Path, Started: true, EstimatedItems: 7}, nil
}

func (f *fakeDEKClient) GetReencryptionProgress(ctx context.Context, req *dekclient.GetReencryptionProgressRequest) (*dekclient.ReencryptionProgressResponse, error) {
	f.lastProgress = req
	if f.err != nil {
		return nil, f.err
	}
	return &dekclient.ReencryptionProgressResponse{
		OperationID: req.OperationID,
		Path:        req.Path,
		Status:      "running",
		Progress: &dekclient.ReencryptionProgress{
			InProgress:          true,
			TotalKeys:           7,
			ProcessedKeys:       3,
			EstimatedCompletion: time.Unix(1700000100, 0),
		},
	}, nil
}

// TestDEKServerAdapter_Reencryption proves the re-encryption RPCs reach the
// DEK client instead of the generated Unimplemented stub, and map its
// answer and errors.
func TestDEKServerAdapter_Reencryption(t *testing.T) {
	ctx := context.Background()
	client := &fakeDEKClient{info: testDEKInfo()}
	adapter := NewDEKServerAdapter(client, slog.Default())

	started, err := adapter.StartReencryption(ctx, &dekpb.StartReencryptionRequest{
		Path: "tenants/a/dek", FromVersion: 2, ToVersion: 3, BatchSize: 50, Force: true,
	})
	require.NoError(t, err)
	assert.Equal(t, &dekclient.StartReencryptionRequest{Path: "tenants/a/dek", FromVersion: 2, ToVersion: 3, BatchSize: 50, Force: true}, client.lastReencrypt)
	assert.Equal(t, "op-1", started.GetOperationId())
	assert.True(t, started.GetStarted())
	assert.Equal(t, int32(7), started.GetEstimatedItems())

	progress, err := adapter.GetReencryptionProgress(ctx, &dekpb.GetReencryptionProgressRequest{Path: "tenants/a/dek", OperationId: "op-1"})
	require.NoError(t, err)
	assert.Equal(t, &dekclient.GetReencryptionProgressRequest{Path: "tenants/a/dek", OperationID: "op-1"}, client.lastProgress)
	assert.Equal(t, "running", progress.GetStatus())
	assert.Equal(t, int32(3), progress.GetProgress().GetProcessedKeys())
	assert.Equal(t, int64(1700000100), progress.GetProgress().GetEstimatedCompletion())

	_, err = adapter.StartReencryption(ctx, &dekpb.StartReencryptionRequest{})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = adapter.GetReencryptionProgress(ctx, &dekpb.GetReencryptionProgressRequest{})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	client.err = errKMSLifecycleMock{method: "reencrypt"}
	_, err = adapter.StartReencryption(ctx, &dekpb.StartReencryptionRequest{Path: "tenants/a/dek"})
	require.Error(t, err)
	_, err = adapter.GetReencryptionProgress(ctx, &dekpb.GetReencryptionProgressRequest{Path: "tenants/a/dek"})
	require.Error(t, err)

	unavailable := NewDEKServerAdapter(nil, slog.Default())
	_, err = unavailable.StartReencryption(ctx, &dekpb.StartReencryptionRequest{Path: "p"})
	assert.Equal(t, codes.Unavailable, status.Code(err))
	_, err = unavailable.GetReencryptionProgress(ctx, &dekpb.GetReencryptionProgressRequest{Path: "p"})
	assert.Equal(t, codes.Unavailable, status.Code(err))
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

	created, err := adapter.CreateDEK(ctx, &dekpb.CreateDEKRequest{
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

	got, err := adapter.GetDEK(ctx, &dekpb.GetDEKRequest{Path: "tenants/a/dek"})
	require.NoError(t, err)
	assert.Equal(t, "tenants/a/dek", client.lastPath)
	assert.True(t, got.GetDek().GetIsDefault())

	listed, err := adapter.ListDEKs(ctx, &dekpb.ListDEKsRequest{Prefix: "tenants/", Recursive: true, Limit: 5})
	require.NoError(t, err)
	assert.Equal(t, &dekclient.ListDEKsRequest{Prefix: "tenants/", Recursive: true, Limit: 5}, client.lastList)
	require.Len(t, listed.GetDeks(), 1)
	assert.Equal(t, int32(1), listed.GetTotalCount())

	rotated, err := adapter.RotateDEK(ctx, &dekpb.RotateDEKRequest{Path: "tenants/a/dek", Background: true})
	require.NoError(t, err)
	assert.True(t, client.lastRotate.Background)
	assert.Equal(t, uint64(1), rotated.GetOldVersion())
	assert.Equal(t, uint64(2), rotated.GetNewVersion())

	deleted, err := adapter.DeleteDEK(ctx, &dekpb.DeleteDEKRequest{Path: "tenants/a/dek", Force: true, MigrateTo: "tenants/b/dek"})
	require.NoError(t, err)
	assert.Equal(t, &dekclient.DeleteDEKRequest{Path: "tenants/a/dek", Force: true, MigrateTo: "tenants/b/dek"}, client.lastDelete)
	assert.True(t, deleted.GetDeleted())

	st, err := adapter.GetDEKStatus(ctx, &dekpb.GetDEKStatusRequest{Path: "tenants/a/dek"})
	require.NoError(t, err)
	assert.InDelta(t, 50.0, st.GetUsagePercent(), 0.001, "the byte limit (10/20) dominates the count limit (25/100)")
	assert.Equal(t, int32(4), st.GetReencryptionProgress().GetProcessedKeys())
	assert.True(t, st.GetReencryptionProgress().GetInProgress())

	def, err := adapter.SetDefaultDEK(ctx, &dekpb.SetDefaultDEKRequest{Path: "tenants/a/dek"})
	require.NoError(t, err)
	assert.Equal(t, "tenants/a/dek", client.lastPath)
	assert.Equal(t, "tenants/a/dek", def.GetPath())
	assert.Equal(t, "tenants/a/old", def.GetPreviousDefault())

	safety, err := adapter.SetDEKSafety(ctx, &dekpb.SetDEKSafetyRequest{
		Path: "tenants/a/dek", MaxOperations: 1000, MaxBytes: 4096, WarningPercent: 75,
	})
	require.NoError(t, err)
	assert.Equal(t, &dekclient.SetDEKSafetyRequest{
		Path: "tenants/a/dek", MaxOperations: 1000, MaxBytes: 4096, WarningPercent: 75,
	}, client.lastSafety)
	assert.Equal(t, "tenants/a/dek", safety.GetPath())

	client.lastPath = ""
	cleared, err := adapter.ClearDEKSafety(ctx, &dekpb.ClearDEKSafetyRequest{Path: "tenants/a/dek"})
	require.NoError(t, err)
	assert.Equal(t, "tenants/a/dek", client.lastPath)
	assert.Equal(t, "tenants/a/dek", cleared.GetPath())
}

func TestDEKServerAdapter_Errors(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(a *DEKServerAdapter, path string) error{
		"CreateDEK": func(a *DEKServerAdapter, path string) error {
			_, err := a.CreateDEK(ctx, &dekpb.CreateDEKRequest{Path: path})
			return err
		},
		"GetDEK": func(a *DEKServerAdapter, path string) error {
			_, err := a.GetDEK(ctx, &dekpb.GetDEKRequest{Path: path})
			return err
		},
		"RotateDEK": func(a *DEKServerAdapter, path string) error {
			_, err := a.RotateDEK(ctx, &dekpb.RotateDEKRequest{Path: path})
			return err
		},
		"DeleteDEK": func(a *DEKServerAdapter, path string) error {
			_, err := a.DeleteDEK(ctx, &dekpb.DeleteDEKRequest{Path: path})
			return err
		},
		"GetDEKStatus": func(a *DEKServerAdapter, path string) error {
			_, err := a.GetDEKStatus(ctx, &dekpb.GetDEKStatusRequest{Path: path})
			return err
		},
		"SetDefaultDEK": func(a *DEKServerAdapter, path string) error {
			_, err := a.SetDefaultDEK(ctx, &dekpb.SetDefaultDEKRequest{Path: path})
			return err
		},
		"SetDEKSafety": func(a *DEKServerAdapter, path string) error {
			_, err := a.SetDEKSafety(ctx, &dekpb.SetDEKSafetyRequest{Path: path})
			return err
		},
		"ClearDEKSafety": func(a *DEKServerAdapter, path string) error {
			_, err := a.ClearDEKSafety(ctx, &dekpb.ClearDEKSafetyRequest{Path: path})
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
		_, err := NewDEKServerAdapter(nil, slog.Default()).ListDEKs(ctx, &dekpb.ListDEKsRequest{})
		assert.Equal(t, codes.Unavailable, status.Code(err))

		client := &fakeDEKClient{err: errKMSLifecycleMock{method: "ListDEKs"}}
		_, err = NewDEKServerAdapter(client, slog.Default()).ListDEKs(ctx, &dekpb.ListDEKsRequest{})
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
	// written holds the versions Rotate and Rollback wrote, so the
	// listing names them the way the secrets service does.
	written []int
}

func (c *versionSecretsClient) GetVersion(ctx context.Context, req *secretsclient.GetSecretVersionRequest) (*secretsclient.SecretVersionInfo, error) {
	c.lastGetVersion = req
	return &secretsclient.SecretVersionInfo{SecretID: req.SecretID, Version: req.Version, Data: []byte("v1-data"), CreatedBy: "ops"}, nil
}

func (c *versionSecretsClient) ListVersions(ctx context.Context, secretID string) (*secretsclient.ListSecretVersionsResponse, error) {
	versions := []secretsclient.SecretVersionInfo{
		{SecretID: secretID, Version: 1, Data: []byte("v1-data")},
		{SecretID: secretID, Version: 2, Data: []byte("v2-data")},
	}
	for _, version := range c.written {
		versions = append(versions, secretsclient.SecretVersionInfo{SecretID: secretID, Version: version})
	}
	return &secretsclient.ListSecretVersionsResponse{Versions: versions}, nil
}

func (c *versionSecretsClient) Rotate(ctx context.Context, req *secretsclient.RotateSecretRequest) (*secretsclient.RotateSecretResponse, error) {
	c.lastRotate = req
	c.written = append(c.written, 3)
	return &secretsclient.RotateSecretResponse{SecretID: req.SecretID, OldVersion: 2, NewVersion: 3}, nil
}

func (c *versionSecretsClient) Rollback(ctx context.Context, req *secretsclient.RollbackSecretRequest) (*secretsclient.RollbackSecretResponse, error) {
	c.lastRollback = req
	c.written = append(c.written, 4)
	return &secretsclient.RollbackSecretResponse{SecretID: req.SecretID, NewVersion: 4}, nil
}

func (c *versionSecretsClient) UpdateStatus(ctx context.Context, req *secretsclient.UpdateSecretStatusRequest) error {
	c.lastStatus = req
	return nil
}

func TestSecretsServerAdapter_VersionsDelegateToSecretsClient(t *testing.T) {
	ctx := tokenCallerContext("tenant-a")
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
	assert.Equal(t, []byte("v3"), client.lastRotate.NewData)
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

func TestSecretsServerAdapter_VersionsErrors(t *testing.T) {
	ctx := tokenCallerContext("tenant-a")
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

// payloadVersionSecretsClient answers GetVersion with the payload the
// secrets service keeps for each version.
type payloadVersionSecretsClient struct {
	extSecretsClientMock
	payloads map[int][]byte
}

func (c *payloadVersionSecretsClient) GetVersion(ctx context.Context, req *secretsclient.GetSecretVersionRequest) (*secretsclient.SecretVersionInfo, error) {
	return &secretsclient.SecretVersionInfo{SecretID: req.SecretID, Version: req.Version, Data: c.payloads[req.Version]}, nil
}

// A version StoreSecret wrote is kept as the JSON data map carrying the bytes
// under secretRawKey; GetSecretVersion answers the secret bytes, as GetSecret
// does, not the encoded map. A version RotateSecret wrote as plain bytes, and
// a JSON object without secretRawKey, are answered as they are stored.
func TestSecretsServerAdapter_GetSecretVersionDecodesTheStoredPayload(t *testing.T) {
	ctx := tokenCallerContext("tenant-a")
	client := &payloadVersionSecretsClient{payloads: map[int][]byte{
		1: []byte(`{"_raw":"` + base64.StdEncoding.EncodeToString([]byte("version-1-data")) + `"}`),
		2: []byte("version-2-data"),
		3: []byte(`{"value":"kept"}`),
	}}
	adapter := NewSecretsServerAdapter(client, slog.Default())

	for version, want := range map[uint64][]byte{
		1: []byte("version-1-data"),
		2: []byte("version-2-data"),
		3: []byte(`{"value":"kept"}`),
	} {
		got, err := adapter.GetSecretVersion(ctx, &pb.GetSecretVersionRequest{SecretId: "db/pw", Version: version})
		require.NoError(t, err, "version %d", version)
		assert.Equal(t, want, got.GetData(), "version %d", version)
		assert.Equal(t, version, got.GetVersion().GetVersion())
	}

	client.payloads[4] = []byte(`{"_raw":"not base64!"}`)
	_, err := adapter.GetSecretVersion(ctx, &pb.GetSecretVersionRequest{SecretId: "db/pw", Version: 4})
	assert.Equal(t, codes.DataLoss, status.Code(err))
}

// A payload of the caller's own that has a "_raw" field reads back exactly as
// it was written: beside other fields it is not the map StoreSecret writes, and
// one of that very shape is stored inside such a map by RotateSecret.
func TestSecretsServerAdapter_CallerPayloadWithRawKey(t *testing.T) {
	ctx := tokenCallerContext("tenant-a")
	for _, payload := range []string{
		`{"_raw":"YWJj","user":"db"}`,
		`{"_raw":7,"user":"db"}`,
		`{"_raw":null}`,
		`{"_raw":"YWJj"}`,
		`{ "_raw" : 7 }`,
	} {
		client := newJSONSecretsClient()
		adapter := NewSecretsServerAdapter(client, slog.Default())
		storeTestSecrets(t, adapter, "db/pw")
		_, err := adapter.RotateSecret(ctx, &pb.RotateSecretRequest{SecretId: "db/pw", NewData: []byte(payload)})
		require.NoError(t, err, payload)

		current, err := adapter.GetSecret(ctx, &pb.GetSecretRequest{SecretId: "db/pw"})
		require.NoError(t, err, payload)
		assert.Equal(t, payload, string(current.GetData()))

		versions := NewSecretsServerAdapter(&payloadVersionSecretsClient{
			payloads: map[int][]byte{2: client.store["db/pw"]},
		}, slog.Default())
		version, err := versions.GetSecretVersion(ctx, &pb.GetSecretVersionRequest{SecretId: "db/pw", Version: 2})
		require.NoError(t, err, payload)
		assert.Equal(t, payload, string(version.GetData()))
	}
}

// A payload the secrets service stored without the adapter, with "_raw" among
// its fields, is answered as it is stored.
func TestSecretsServerAdapter_ServicePayloadWithRawField(t *testing.T) {
	ctx := tokenCallerContext("tenant-a")
	const payload = `{"_raw":"YWJj","user":"db"}`
	client := newJSONSecretsClient()
	client.store["db/pw"] = []byte(payload)
	current, err := NewSecretsServerAdapter(client, slog.Default()).GetSecret(ctx, &pb.GetSecretRequest{SecretId: "db/pw"})
	require.NoError(t, err)
	assert.Equal(t, payload, string(current.GetData()))

	versions := &payloadVersionSecretsClient{payloads: map[int][]byte{1: []byte(payload)}}
	version, err := NewSecretsServerAdapter(versions, slog.Default()).GetSecretVersion(ctx, &pb.GetSecretVersionRequest{SecretId: "db/pw", Version: 1})
	require.NoError(t, err)
	assert.Equal(t, payload, string(version.GetData()))
}

// rollbackSecretsClient keeps a secret's versions the way the secrets
// service does: a rollback writes the target's data as the next version.
// It answers the rollback as the quicbaas secrets service does, with the
// target version plus one.
type rollbackSecretsClient struct {
	extSecretsClientMock
	versions [][]byte
	listErr  error
}

func (c *rollbackSecretsClient) Rollback(ctx context.Context, req *secretsclient.RollbackSecretRequest) (*secretsclient.RollbackSecretResponse, error) {
	c.versions = append(c.versions, c.versions[req.TargetVersion-1])
	return &secretsclient.RollbackSecretResponse{SecretID: req.SecretID, NewVersion: req.TargetVersion + 1}, nil
}

func (c *rollbackSecretsClient) ListVersions(ctx context.Context, secretID string) (*secretsclient.ListSecretVersionsResponse, error) {
	if c.listErr != nil {
		return nil, c.listErr
	}
	listed := make([]secretsclient.SecretVersionInfo, 0, len(c.versions))
	for i, data := range c.versions {
		listed = append(listed, secretsclient.SecretVersionInfo{SecretID: secretID, Version: i + 1, Data: data})
	}
	return &secretsclient.ListSecretVersionsResponse{Versions: listed}, nil
}

// A rollback reports the version it wrote. With three versions, a rollback
// to version 1 writes version 4; the service's own answer (target + 1)
// names version 2, which already exists.
func TestSecretsServerAdapter_RollbackReportsTheVersionItWrote(t *testing.T) {
	ctx := tokenCallerContext("tenant-a")
	client := &rollbackSecretsClient{versions: [][]byte{[]byte("v1"), []byte("v2"), []byte("v3")}}
	adapter := NewSecretsServerAdapter(client, slog.Default())

	rolled, err := adapter.RollbackSecret(ctx, &pb.RollbackSecretRequest{SecretId: "db/pw", TargetVersion: 1})
	require.NoError(t, err)
	require.Len(t, client.versions, 4)
	assert.Equal(t, uint64(4), rolled.GetNewVersion())
	assert.Equal(t, "db/pw", rolled.GetSecretId())

	// The rollback succeeded, so a listing that fails keeps the service's
	// answer rather than failing the call.
	client.listErr = errors.New("list failed")
	rolled, err = adapter.RollbackSecret(ctx, &pb.RollbackSecretRequest{SecretId: "db/pw", TargetVersion: 1})
	require.NoError(t, err)
	assert.Equal(t, uint64(2), rolled.GetNewVersion())
}

// racingRollbackClient lands another caller's writes around a rollback.
type racingRollbackClient struct {
	rollbackSecretsClient
	ahead, behind [][]byte
}

func (c *racingRollbackClient) Rollback(ctx context.Context, req *secretsclient.RollbackSecretRequest) (*secretsclient.RollbackSecretResponse, error) {
	c.versions = append(c.versions, c.ahead...)
	resp, err := c.rollbackSecretsClient.Rollback(ctx, req)
	c.versions = append(c.versions, c.behind...)
	return resp, err
}

func (c *racingRollbackClient) GetVersion(_ context.Context, req *secretsclient.GetSecretVersionRequest) (*secretsclient.SecretVersionInfo, error) {
	return &secretsclient.SecretVersionInfo{SecretID: req.SecretID, Version: req.Version, Data: c.versions[req.Version-1]}, nil
}

// A write that lands beside a rollback, ahead of it or behind it, is not
// reported as the version the rollback wrote.
func TestSecretsServerAdapter_RollbackBesideAnotherWrite(t *testing.T) {
	other := [][]byte{[]byte("other")}
	for name, tc := range map[string]struct {
		ahead, behind [][]byte
		want          uint64
	}{
		"behind": {behind: other, want: 3},
		"ahead":  {ahead: other, want: 4},
		"both":   {ahead: other, behind: other, want: 4},
	} {
		t.Run(name, func(t *testing.T) {
			client := &racingRollbackClient{ahead: tc.ahead, behind: tc.behind}
			client.versions = [][]byte{[]byte("v1"), []byte("v2")}
			adapter := NewSecretsServerAdapter(client, slog.Default())
			rolled, err := adapter.RollbackSecret(tokenCallerContext("tenant-a"), &pb.RollbackSecretRequest{SecretId: "db/pw", TargetVersion: 1})
			require.NoError(t, err)
			assert.Equal(t, tc.want, rolled.GetNewVersion())
		})
	}
}
