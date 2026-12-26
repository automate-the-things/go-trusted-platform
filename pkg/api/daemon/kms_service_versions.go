package daemon

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"strings"
	"time"

	pb "github.com/jeremyhahn/go-quicbaas/api/proto"

	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"
	dekpb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen/dekpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/errclass"
)

// ListDEKs returns the DEKs under an optional path prefix.
func (a *DEKServerAdapter) ListDEKs(ctx context.Context, req *dekpb.ListDEKsRequest) (*dekpb.ListDEKsResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "DEK service unavailable")
	}

	resp, err := a.client.ListDEKs(ctx, &dekclient.ListDEKsRequest{
		Prefix:    req.GetPrefix(),
		Recursive: req.GetRecursive(),
		Limit:     int(req.GetLimit()),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "DEK listing failed: %v", err)
	}

	deks := make([]*dekpb.DEKMetadata, 0, len(resp.DEKs))
	for i := range resp.DEKs {
		deks = append(deks, dekInfoToPb(&resp.DEKs[i]))
	}
	return &dekpb.ListDEKsResponse{
		Deks:       deks,
		TotalCount: int32(resp.TotalCount),
		Timestamp:  time.Now().Unix(),
	}, nil
}

// GetDEKStatus returns a DEK's metadata, AEAD usage and re-encryption progress.
func (a *DEKServerAdapter) GetDEKStatus(ctx context.Context, req *dekpb.GetDEKStatusRequest) (*dekpb.GetDEKStatusResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "DEK service unavailable")
	}
	if req.GetPath() == "" {
		return nil, status.Error(codes.InvalidArgument, "path is required")
	}

	resp, err := a.client.GetDEKStatus(ctx, req.GetPath())
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "DEK status not found: %v", err)
	}

	out := &dekpb.GetDEKStatusResponse{
		Dek:       dekInfoToPb(resp.DEK),
		Timestamp: time.Now().Unix(),
	}
	if resp.DEK != nil {
		out.UsagePercent = dekUsagePercent(resp.DEK)
	}
	out.ReencryptionProgress = reencryptionProgressToPb(resp.ReencryptionProgress)
	return out, nil
}

// StartReencryption starts background re-encryption of the data sealed under
// the DEK at path from one version to another.
func (a *DEKServerAdapter) StartReencryption(ctx context.Context, req *dekpb.StartReencryptionRequest) (*dekpb.StartReencryptionResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "DEK service unavailable")
	}
	if req.GetPath() == "" {
		return nil, status.Error(codes.InvalidArgument, "path is required")
	}

	resp, err := a.client.StartReencryption(ctx, &dekclient.StartReencryptionRequest{
		Path:        req.GetPath(),
		FromVersion: int(req.GetFromVersion()),
		ToVersion:   int(req.GetToVersion()),
		BatchSize:   int(req.GetBatchSize()),
		Force:       req.GetForce(),
	})
	if err != nil {
		return nil, status.Errorf(errclass.Code(err), "DEK re-encryption start failed: %v", err)
	}

	return &dekpb.StartReencryptionResponse{
		OperationId:    resp.OperationID,
		Started:        resp.Started,
		Path:           resp.Path,
		EstimatedItems: int32(resp.EstimatedItems),
		Timestamp:      time.Now().Unix(),
	}, nil
}

// GetReencryptionProgress reports the progress of a re-encryption of the DEK
// at path, or of the operation named by operation_id.
func (a *DEKServerAdapter) GetReencryptionProgress(ctx context.Context, req *dekpb.GetReencryptionProgressRequest) (*dekpb.GetReencryptionProgressResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "DEK service unavailable")
	}
	if req.GetPath() == "" && req.GetOperationId() == "" {
		return nil, status.Error(codes.InvalidArgument, "path or operation_id is required")
	}

	resp, err := a.client.GetReencryptionProgress(ctx, &dekclient.GetReencryptionProgressRequest{
		Path:        req.GetPath(),
		OperationID: req.GetOperationId(),
	})
	if err != nil {
		return nil, status.Errorf(errclass.Code(err), "DEK re-encryption progress failed: %v", err)
	}

	return &dekpb.GetReencryptionProgressResponse{
		OperationId: resp.OperationID,
		Path:        resp.Path,
		Status:      resp.Status,
		Progress:    reencryptionProgressToPb(resp.Progress),
		Error:       resp.Error,
		Timestamp:   time.Now().Unix(),
	}, nil
}

// reencryptionProgressToPb converts SDK re-encryption progress to its proto
// form; nil stays nil.
func reencryptionProgressToPb(progress *dekclient.ReencryptionProgress) *dekpb.ReencryptionProgress {
	if progress == nil {
		return nil
	}
	return &dekpb.ReencryptionProgress{
		InProgress:          progress.InProgress,
		TotalKeys:           int32(progress.TotalKeys),
		ProcessedKeys:       int32(progress.ProcessedKeys),
		FailedKeys:          int32(progress.FailedKeys),
		StartedAt:           unixOrZero(progress.StartedAt),
		EstimatedCompletion: unixOrZero(progress.EstimatedCompletion),
	}
}

// SetDefaultDEK marks the DEK at path as the default for its path level.
func (a *DEKServerAdapter) SetDefaultDEK(ctx context.Context, req *dekpb.SetDefaultDEKRequest) (*dekpb.SetDefaultDEKResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "DEK service unavailable")
	}
	if req.GetPath() == "" {
		return nil, status.Error(codes.InvalidArgument, "path is required")
	}

	resp, err := a.client.SetDefaultDEK(ctx, req.GetPath())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "DEK set-default failed: %v", err)
	}

	return &dekpb.SetDefaultDEKResponse{
		Path:            resp.Path,
		PreviousDefault: resp.PreviousDefault,
		Timestamp:       time.Now().Unix(),
	}, nil
}

// SetDEKSafety sets the AEAD safety limits of the DEK at path.
func (a *DEKServerAdapter) SetDEKSafety(ctx context.Context, req *dekpb.SetDEKSafetyRequest) (*dekpb.SetDEKSafetyResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "DEK service unavailable")
	}
	if req.GetPath() == "" {
		return nil, status.Error(codes.InvalidArgument, "path is required")
	}

	err := a.client.SetDEKSafety(ctx, &dekclient.SetDEKSafetyRequest{
		Path:           req.GetPath(),
		MaxOperations:  req.GetMaxOperations(),
		MaxBytes:       req.GetMaxBytes(),
		WarningPercent: int(req.GetWarningPercent()),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "DEK set-safety failed: %v", err)
	}

	return &dekpb.SetDEKSafetyResponse{Path: req.GetPath(), Timestamp: time.Now().Unix()}, nil
}

// ClearDEKSafety removes the custom AEAD safety limits of the DEK at path.
func (a *DEKServerAdapter) ClearDEKSafety(ctx context.Context, req *dekpb.ClearDEKSafetyRequest) (*dekpb.ClearDEKSafetyResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "DEK service unavailable")
	}
	if req.GetPath() == "" {
		return nil, status.Error(codes.InvalidArgument, "path is required")
	}

	if err := a.client.ClearDEKSafety(ctx, req.GetPath()); err != nil {
		return nil, status.Errorf(codes.Internal, "DEK clear-safety failed: %v", err)
	}

	return &dekpb.ClearDEKSafetyResponse{Path: req.GetPath(), Timestamp: time.Now().Unix()}, nil
}

// dekInfoToPb converts SDK DEK metadata to its proto form; nil stays nil.
func dekInfoToPb(info *dekclient.DEKInfo) *dekpb.DEKMetadata {
	if info == nil {
		return nil
	}
	return &dekpb.DEKMetadata{
		Path:           info.Path,
		Algorithm:      dekAlgorithmToPb(info.Algorithm),
		Version:        uint64(info.Version),
		Status:         info.Status,
		IsDefault:      info.IsDefault,
		CreatedAt:      unixOrZero(info.CreatedAt),
		RotatedAt:      unixOrZero(info.RotatedAt),
		UsageCount:     info.UsageCount,
		BytesUsed:      info.BytesUsed,
		MaxUsageCount:  info.MaxUsageCount,
		MaxBytesUsed:   info.MaxBytesUsed,
		WarningPercent: int32(info.WarningPercent),
		Description:    info.Description,
		BackendType:    info.BackendType,
	}
}

// dekAlgorithmsByName maps the DEK service's algorithm names (matched
// case-insensitively) to their proto enum values.
var dekAlgorithmsByName = map[string]pb.KeyAlgorithm{
	"aes-256-gcm":       pb.KeyAlgorithm_KEY_ALG_AES_256_GCM,
	"chacha20-poly1305": pb.KeyAlgorithm_KEY_ALG_CHACHA20_POLY1305,
}

// dekAlgorithmToPb maps a DEK algorithm name to the proto enum; unknown
// names map to KEY_ALG_UNSPECIFIED.
func dekAlgorithmToPb(name string) pb.KeyAlgorithm {
	return dekAlgorithmsByName[strings.ToLower(name)]
}

// dekUsagePercent is the larger of the operation-count and byte-count usage
// against their limits; a DEK without limits reports zero.
func dekUsagePercent(info *dekclient.DEKInfo) float64 {
	var percent float64
	if info.MaxUsageCount > 0 {
		percent = float64(info.UsageCount) * 100 / float64(info.MaxUsageCount)
	}
	if info.MaxBytesUsed > 0 {
		percent = max(percent, float64(info.BytesUsed)*100/float64(info.MaxBytesUsed))
	}
	return percent
}

// GetSecretVersion retrieves one version of a secret, including its data.
func (a *SecretsServerAdapter) GetSecretVersion(ctx context.Context, req *pb.GetSecretVersionRequest) (*pb.GetSecretVersionResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "Secrets service unavailable")
	}
	if req.GetSecretId() == "" {
		return nil, status.Error(codes.InvalidArgument, "secret_id is required")
	}

	info, err := a.client.GetVersion(ctx, &secretsclient.GetSecretVersionRequest{
		SecretID: req.GetSecretId(),
		Version:  int(req.GetVersion()),
	})
	if err != nil {
		return nil, status.Errorf(errclass.Code(err), "get secret version failed: %v", err)
	}

	data, err := secretVersionData(req.GetSecretId(), info.Data)
	if err != nil {
		return nil, err
	}

	return &pb.GetSecretVersionResponse{
		Version:   secretVersionToPb(info),
		Data:      data,
		Timestamp: time.Now().Unix(),
	}, nil
}

// secretVersionData returns the secret bytes of one stored version. The
// secrets service answers a version's payload as it was written: for a
// version StoreSecret wrote that is the JSON data map carrying the bytes
// under secretRawKey, decoded here the way GetSecret decodes the current
// version. A version written as plain bytes (RotateSecret passes new_data
// through) is returned as it is.
func secretVersionData(secretID string, payload []byte) ([]byte, error) {
	var data map[string]interface{}
	if json.Unmarshal(payload, &data) != nil || !isSecretRawMap(data) {
		return payload, nil
	}
	return secretRawData(secretID, data)
}

// isSecretRawMap reports whether data has the shape StoreSecret writes: the
// secret bytes under secretRawKey and nothing else. A JSON object that has
// secretRawKey among other fields is a payload of its own.
func isSecretRawMap(data map[string]interface{}) bool {
	raw, ok := data[secretRawKey]
	return ok && raw != nil && len(data) == 1
}

// rotatedSecretPayload returns the bytes RotateSecret hands the secrets
// service for newData: newData itself, or, when newData would read back as the
// data map StoreSecret writes, newData inside such a map, so that a reader
// gets exactly the caller's bytes.
func rotatedSecretPayload(newData []byte) ([]byte, error) {
	var data map[string]interface{}
	if json.Unmarshal(newData, &data) != nil || !isSecretRawMap(data) {
		return newData, nil
	}
	return json.Marshal(map[string][]byte{secretRawKey: newData})
}

// ListSecretVersions lists the versions of a secret without their data.
func (a *SecretsServerAdapter) ListSecretVersions(ctx context.Context, req *pb.ListSecretVersionsRequest) (*pb.ListSecretVersionsResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "Secrets service unavailable")
	}
	if req.GetSecretId() == "" {
		return nil, status.Error(codes.InvalidArgument, "secret_id is required")
	}

	resp, err := a.client.ListVersions(ctx, req.GetSecretId())
	if err != nil {
		return nil, status.Errorf(errclass.Code(err), "list secret versions failed: %v", err)
	}

	versions := make([]*pb.SecretVersion, 0, len(resp.Versions))
	for i := range resp.Versions {
		versions = append(versions, secretVersionToPb(&resp.Versions[i]))
	}
	return &pb.ListSecretVersionsResponse{
		Versions:  versions,
		Timestamp: time.Now().Unix(),
	}, nil
}

// RotateSecret stores new data as the secret's next version.
func (a *SecretsServerAdapter) RotateSecret(ctx context.Context, req *pb.RotateSecretRequest) (*pb.RotateSecretResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "Secrets service unavailable")
	}
	if req.GetSecretId() == "" {
		return nil, status.Error(codes.InvalidArgument, "secret_id is required")
	}
	if len(req.GetNewData()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "new_data is required")
	}

	payload, err := rotatedSecretPayload(req.GetNewData())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "secret rotation failed: %v", err)
	}
	resp, err := a.client.Rotate(ctx, &secretsclient.RotateSecretRequest{
		SecretID: req.GetSecretId(),
		NewData:  payload,
		Metadata: req.GetMetadata(),
	})
	if err != nil {
		return nil, status.Errorf(errclass.Code(err), "secret rotation failed: %v", err)
	}

	return &pb.RotateSecretResponse{
		SecretId:   resp.SecretID,
		OldVersion: uint64(resp.OldVersion),
		NewVersion: uint64(resp.NewVersion),
		Timestamp:  time.Now().Unix(),
	}, nil
}

// RollbackSecret makes an earlier version's data the secret's newest version.
func (a *SecretsServerAdapter) RollbackSecret(ctx context.Context, req *pb.RollbackSecretRequest) (*pb.RollbackSecretResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "Secrets service unavailable")
	}
	if req.GetSecretId() == "" {
		return nil, status.Error(codes.InvalidArgument, "secret_id is required")
	}
	if req.GetTargetVersion() == 0 {
		return nil, status.Error(codes.InvalidArgument, "target_version is required")
	}

	// The newest version ahead of the rollback tells the version it writes
	// from the earlier ones; without it the newest one after is reported.
	before := 0
	if listed, listErr := a.client.ListVersions(ctx, req.GetSecretId()); listErr == nil {
		before = newestSecretVersion(listed)
	}

	resp, err := a.client.Rollback(ctx, &secretsclient.RollbackSecretRequest{
		SecretID:      req.GetSecretId(),
		TargetVersion: int(req.GetTargetVersion()),
	})
	if err != nil {
		return nil, status.Errorf(errclass.Code(err), "secret rollback failed: %v", err)
	}

	return &pb.RollbackSecretResponse{
		SecretId:   resp.SecretID,
		NewVersion: a.rolledBackVersion(ctx, req.GetSecretId(), int(req.GetTargetVersion()), before, resp.NewVersion),
		Timestamp:  time.Now().Unix(),
	}, nil
}

// newestSecretVersion returns the highest version number listed, 0 for none.
func newestSecretVersion(listed *secretsclient.ListSecretVersionsResponse) int {
	newest := 0
	if listed == nil {
		return newest
	}
	for _, version := range listed.Versions {
		newest = max(newest, version.Version)
	}
	return newest
}

// rolledBackVersion answers the number of the version a rollback to target
// wrote. The quicbaas secrets service answers the target version plus one,
// which names an existing, older version whenever later versions exist: a
// rollback to version 1 of a three-version secret writes version 4, not 2.
// The version written is one listed after before, the newest version there was
// ahead of the rollback (0 when unknown). When another write landed beside the
// rollback there are several, and the one that carries the target's data is it.
// When the listing fails or is empty, the service's own answer is kept: the
// rollback itself succeeded.
func (a *SecretsServerAdapter) rolledBackVersion(ctx context.Context, secretID string, target, before, answered int) uint64 {
	listed, err := a.client.ListVersions(ctx, secretID)
	if err != nil {
		a.logger.Warn("secret rollback: version listing failed, reporting the service's version",
			"secret_id", secretID, "error", err)
		return uint64(answered)
	}
	newest := newestSecretVersion(listed)
	if newest == 0 {
		return uint64(answered)
	}
	if before == 0 || newest <= before+1 {
		return uint64(newest)
	}
	written, err := a.versionWithDataOf(ctx, secretID, target, before, listed.Versions)
	if err != nil || written == 0 {
		a.logger.Warn("secret rollback: the version written is not certain, reporting the newest",
			"secret_id", secretID, "version", newest, "error", err)
		return uint64(newest)
	}
	return uint64(written)
}

// versionWithDataOf returns the lowest listed version above before whose data
// is that of version target, 0 when there is none.
func (a *SecretsServerAdapter) versionWithDataOf(ctx context.Context, secretID string, target, before int, listed []secretsclient.SecretVersionInfo) (int, error) {
	want, err := a.client.GetVersion(ctx, &secretsclient.GetSecretVersionRequest{SecretID: secretID, Version: target})
	if err != nil {
		return 0, err
	}
	written := 0
	for _, candidate := range listed {
		if candidate.Version <= before || (written != 0 && candidate.Version > written) {
			continue
		}
		got, err := a.client.GetVersion(ctx, &secretsclient.GetSecretVersionRequest{SecretID: secretID, Version: candidate.Version})
		if err != nil {
			return 0, err
		}
		if subtle.ConstantTimeCompare(got.Data, want.Data) == 1 {
			written = candidate.Version
		}
	}
	return written, nil
}

// secretStatusFromPb maps the proto secret status to the SDK status.
var secretStatusFromPb = map[pb.SecretStatus]secretsclient.SecretStatus{
	pb.SecretStatus_SECRET_STATUS_ENABLED:  secretsclient.SecretStatusEnabled,
	pb.SecretStatus_SECRET_STATUS_DISABLED: secretsclient.SecretStatusDisabled,
	pb.SecretStatus_SECRET_STATUS_DELETED:  secretsclient.SecretStatusDeleted,
}

// UpdateSecretStatus enables, disables or soft-deletes a secret.
func (a *SecretsServerAdapter) UpdateSecretStatus(ctx context.Context, req *pb.UpdateSecretStatusRequest) (*pb.UpdateSecretStatusResponse, error) {
	if a.client == nil {
		return nil, status.Error(codes.Unavailable, "Secrets service unavailable")
	}
	if req.GetSecretId() == "" {
		return nil, status.Error(codes.InvalidArgument, "secret_id is required")
	}
	sdkStatus, ok := secretStatusFromPb[req.GetStatus()]
	if !ok {
		return nil, status.Errorf(codes.InvalidArgument, "unsupported secret status %s", req.GetStatus())
	}

	err := a.client.UpdateStatus(ctx, &secretsclient.UpdateSecretStatusRequest{
		SecretID: req.GetSecretId(),
		Status:   sdkStatus,
	})
	if err != nil {
		return nil, status.Errorf(errclass.Code(err), "secret status update failed: %v", err)
	}

	return &pb.UpdateSecretStatusResponse{
		SecretId:  req.GetSecretId(),
		Status:    req.GetStatus(),
		Timestamp: time.Now().Unix(),
	}, nil
}

// secretVersionToPb converts SDK secret version metadata to its proto form.
// The data is not part of pb.SecretVersion; callers that return it carry it
// separately.
func secretVersionToPb(info *secretsclient.SecretVersionInfo) *pb.SecretVersion {
	return &pb.SecretVersion{
		SecretId:  info.SecretID,
		Version:   uint64(info.Version),
		Metadata:  info.Metadata,
		CreatedAt: unixOrZero(info.CreatedAt),
		CreatedBy: info.CreatedBy,
	}
}
