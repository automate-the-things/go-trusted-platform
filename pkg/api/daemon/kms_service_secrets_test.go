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
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-quicbaas/api/proto"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/errclass"
)

var errJSONSecretsList = errors.New("list failed")

// jsonSecretsClient keeps secret data the way the SDK embedded transport
// does: the data map is JSON-encoded on Store and decoded on Get, so a
// []byte value comes back as a base64 string. Rotate stores the new bytes
// as they are. Get answers a payload that is not a JSON object as a string
// under "data", and GetWithBytes with an empty field lends the stored bytes
// themselves.
type jsonSecretsClient struct {
	extSecretsClientMock
	store   map[string][]byte
	version int
	listErr error
	getErr  error

	getWithBytesErr error
	// lentVersion and lentOpts record the version option and the number of
	// options of the last GetWithBytes call.
	lentVersion int
	lentOpts    int
}

// getRequestRecorder is a transport that records the request the SDK
// secrets client sends, so a test can read what a GetOption selects.
type getRequestRecorder struct {
	req interface{}
}

func (r *getRequestRecorder) Request(_ context.Context, _, _ string, req interface{}) (interface{}, error) {
	r.req = req
	return nil, errors.New("recorded")
}

func (r *getRequestRecorder) RequestStream(context.Context, string, string, interface{}) (transport.Stream, error) {
	return nil, errors.New("recorded")
}

func (r *getRequestRecorder) Conn() interface{} { return nil }

func (r *getRequestRecorder) Close() error { return nil }

func (r *getRequestRecorder) Healthy() bool { return true }

// getOptionVersion returns the version opts select, as the SDK secrets
// client puts it on the wire.
func getOptionVersion(opts ...secrets.GetOption) int {
	rec := &getRequestRecorder{}
	_, _ = secrets.NewClient(rec).Get(context.Background(), "probe", opts...)
	if rec.req == nil {
		return -1
	}
	return int(reflect.ValueOf(rec.req).Elem().FieldByName("Version").Int())
}

// fakeGetWithBytes answers a fake's GetWithBytes from what its Get returned,
// the way the SDK lends a field: an empty field lends the whole data map as
// JSON, any other field must hold a string and is lent as its bytes.
func fakeGetWithBytes(secret *secrets.Secret, err error, field string, fn func([]byte) error) error {
	if err != nil {
		return err
	}
	if secret == nil {
		return errors.New("fake: secret not found")
	}
	if field == "" {
		payload, err := json.Marshal(secret.Data)
		if err != nil {
			return err
		}
		return fn(payload)
	}
	value, ok := secret.Data[field].(string)
	if !ok {
		return errors.New("fake: field not found or not a string")
	}
	return fn([]byte(value))
}

func newJSONSecretsClient() *jsonSecretsClient {
	return &jsonSecretsClient{store: make(map[string][]byte), version: 3}
}

func (c *jsonSecretsClient) Rotate(_ context.Context, req *secrets.RotateSecretRequest) (*secrets.RotateSecretResponse, error) {
	if _, ok := c.store[req.SecretID]; !ok {
		return nil, errors.New("not found")
	}
	c.store[req.SecretID] = append([]byte(nil), req.NewData...)
	c.version++
	return &secrets.RotateSecretResponse{SecretID: req.SecretID, OldVersion: c.version - 1, NewVersion: c.version}, nil
}

func (c *jsonSecretsClient) Store(_ context.Context, req *secrets.StoreSecretRequest) (*secrets.StoreSecretResponse, error) {
	encoded, err := json.Marshal(req.Data)
	if err != nil {
		return nil, err
	}
	c.store[req.Path] = encoded
	return &secrets.StoreSecretResponse{Version: 1}, nil
}

func (c *jsonSecretsClient) Get(_ context.Context, path string, _ ...secrets.GetOption) (*secrets.Secret, error) {
	if c.getErr != nil {
		return nil, c.getErr
	}
	encoded, ok := c.store[path]
	if !ok {
		return nil, errors.New("not found")
	}
	data := make(map[string]interface{})
	if err := json.Unmarshal(encoded, &data); err != nil {
		data = map[string]interface{}{"data": string(encoded)}
	}
	return &secrets.Secret{Path: path, Data: data, Metadata: map[string]string{"k": "v"}, Version: c.version}, nil
}

func (c *jsonSecretsClient) GetWithBytes(ctx context.Context, path, field string, fn func([]byte) error, opts ...secrets.GetOption) error {
	c.lentVersion = getOptionVersion(opts...)
	c.lentOpts = len(opts)
	if c.getWithBytesErr != nil {
		return c.getWithBytesErr
	}
	if field == "" {
		if c.getErr != nil {
			return c.getErr
		}
		encoded, ok := c.store[path]
		if !ok {
			return errors.New("not found")
		}
		lent := append([]byte(nil), encoded...)
		err := fn(lent)
		// The SDK wipes the lent bytes once fn returns.
		for i := range lent {
			lent[i] = 0
		}
		return err
	}
	secret, err := c.Get(ctx, path, opts...)
	return fakeGetWithBytes(secret, err, field, fn)
}

func (c *jsonSecretsClient) List(_ context.Context, prefix string) (*secrets.ListSecretsResponse, error) {
	if c.listErr != nil {
		return nil, c.listErr
	}
	paths := make([]string, 0, len(c.store))
	for path := range c.store {
		if strings.HasPrefix(path, prefix) {
			paths = append(paths, path)
		}
	}
	return &secrets.ListSecretsResponse{Paths: paths}, nil
}

func (c *jsonSecretsClient) Delete(_ context.Context, path string) error {
	if _, ok := c.store[path]; !ok {
		return sdkerrors.NewNotFound("secrets.Delete", "secret not found")
	}
	delete(c.store, path)
	return nil
}

func storeTestSecrets(t *testing.T, adapter *SecretsServerAdapter, ids ...string) {
	t.Helper()
	for _, id := range ids {
		_, err := adapter.StoreSecret(tokenCallerContext("tenant-a"), &pb.StoreSecretRequest{SecretId: id, Data: []byte("value-" + id)})
		require.NoError(t, err)
	}
}

func TestSecretRawData(t *testing.T) {
	tests := []struct {
		name    string
		data    map[string]interface{}
		want    []byte
		wantErr bool
	}{
		{name: "bytes", data: map[string]interface{}{secretRawKey: []byte("abc")}, want: []byte("abc")},
		{name: "base64 string", data: map[string]interface{}{secretRawKey: "YWJj"}, want: []byte("abc")},
		{name: "absent", data: map[string]interface{}{"other": "x"}},
		{name: "null", data: map[string]interface{}{secretRawKey: nil}},
		{name: "not base64", data: map[string]interface{}{secretRawKey: "%%%"}, wantErr: true},
		{name: "number", data: map[string]interface{}{secretRawKey: 42.0}, wantErr: true},
		{name: "raw key wins over service key", data: map[string]interface{}{secretRawKey: "YWJj", "data": "other"}, want: []byte("abc")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := secretRawData("s1", tt.data)
			if tt.wantErr {
				var rawErr ErrSecretRawData
				require.ErrorAs(t, err, &rawErr)
				assert.Equal(t, "s1", rawErr.SecretID)
				assert.Equal(t, codes.DataLoss, status.Code(err))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSecretsServerAdapter_GetSecret_JSONTransportRoundTrip(t *testing.T) {
	adapter := NewSecretsServerAdapter(newJSONSecretsClient(), slog.Default())
	storeTestSecrets(t, adapter, "db/password")

	resp, err := adapter.GetSecret(tokenCallerContext("tenant-a"), &pb.GetSecretRequest{SecretId: "db/password"})

	require.NoError(t, err)
	assert.Equal(t, []byte("value-db/password"), resp.GetData())
	assert.Equal(t, uint64(3), resp.GetVersion())
}

func TestSecretsServerAdapter_GetSecret_UndecodableData(t *testing.T) {
	client := newJSONSecretsClient()
	client.store["bad"] = []byte(`{"_raw":"%%%"}`)
	adapter := NewSecretsServerAdapter(client, slog.Default())

	_, err := adapter.GetSecret(tokenCallerContext("tenant-a"), &pb.GetSecretRequest{SecretId: "bad"})

	assert.Equal(t, codes.DataLoss, status.Code(err))
}

// readSecretBothWays reads id through GetSecret and through
// GetSecretsByPrefix and checks that both answer the same bytes and version.
func readSecretBothWays(t *testing.T, adapter *SecretsServerAdapter, id string) ([]byte, uint64) {
	t.Helper()
	ctx := tokenCallerContext("tenant-a")
	got, err := adapter.GetSecret(ctx, &pb.GetSecretRequest{SecretId: id})
	require.NoError(t, err)
	byPrefix, err := adapter.GetSecretsByPrefix(ctx, &pb.GetSecretsByPrefixRequest{Prefix: id, IncludeData: true})
	require.NoError(t, err)
	entry := byPrefix.GetSecrets()[id]
	require.NotNil(t, entry)
	assert.Equal(t, got.GetData(), entry.GetData()[secretPrefixDataKey], "GetSecretsByPrefix data")
	assert.Equal(t, int64(got.GetVersion()), entry.GetVersion(), "GetSecretsByPrefix version")
	return got.GetData(), got.GetVersion()
}

// A secret RotateSecret or the secrets service wrote has no _raw key: the
// adapter answers its stored bytes exactly, whatever their form, and reads
// them at the version Get answered.
func TestSecretsServerAdapter_GetSecret_RotatedPayloadVerbatim(t *testing.T) {
	payloads := []struct {
		name string
		data string
	}{
		{name: "cli value object", data: `{"value":"cm90YXRlZA=="}`},
		{name: "plain bytes", data: "rotated-plain"},
		{name: "object with data key", data: `{"data":"x"}`},
		{name: "object with non-string data", data: `{"data":42}`},
		{name: "key order and spacing", data: "{ \"z\" : 1,\n  \"value\":\"b\" }"},
	}
	for _, tt := range payloads {
		t.Run("rotate/"+tt.name, func(t *testing.T) {
			client := newJSONSecretsClient()
			adapter := NewSecretsServerAdapter(client, slog.Default())
			storeTestSecrets(t, adapter, "db/password")
			_, err := adapter.RotateSecret(tokenCallerContext("tenant-a"), &pb.RotateSecretRequest{SecretId: "db/password", NewData: []byte(tt.data)})
			require.NoError(t, err)

			data, version := readSecretBothWays(t, adapter, "db/password")

			assert.Equal(t, []byte(tt.data), data)
			assert.Equal(t, uint64(4), version)
			assert.Equal(t, 4, client.lentVersion, "GetWithBytes reads the version Get answered")
		})
		t.Run("stored/"+tt.name, func(t *testing.T) {
			client := newJSONSecretsClient()
			client.store["svc/secret"] = []byte(tt.data)
			adapter := NewSecretsServerAdapter(client, slog.Default())

			data, version := readSecretBothWays(t, adapter, "svc/secret")

			assert.Equal(t, []byte(tt.data), data)
			assert.Equal(t, uint64(3), version)
			assert.Equal(t, 3, client.lentVersion)
		})
	}
}

// A secret whose Get answers version 0 is read with no version option.
func TestSecretsServerAdapter_GetSecret_RotatedPayloadUnversioned(t *testing.T) {
	client := newJSONSecretsClient()
	client.store["svc/secret"] = []byte(`{"value":"cm90YXRlZA=="}`)
	client.version = 0
	adapter := NewSecretsServerAdapter(client, slog.Default())

	data, _ := readSecretBothWays(t, adapter, "svc/secret")

	assert.Equal(t, []byte(`{"value":"cm90YXRlZA=="}`), data)
	assert.Equal(t, 0, client.lentOpts)
}

// A failed read of the stored payload is an error, never empty data.
func TestSecretsServerAdapter_GetSecret_StoredPayloadReadError(t *testing.T) {
	ctx := tokenCallerContext("tenant-a")
	readErr := sdkerrors.NewNotFound("secrets.GetWithBytes", "secret has no data")
	client := newJSONSecretsClient()
	client.store["svc/secret"] = []byte(`{"value":"cm90YXRlZA=="}`)
	client.getWithBytesErr = readErr
	adapter := NewSecretsServerAdapter(client, slog.Default())

	resp, err := adapter.GetSecret(ctx, &pb.GetSecretRequest{SecretId: "svc/secret"})
	require.Error(t, err)
	assert.Nil(t, resp)
	assert.Equal(t, errclass.Code(readErr), status.Code(err))
	assert.Contains(t, err.Error(), "secret has no data")

	byPrefix, err := adapter.GetSecretsByPrefix(ctx, &pb.GetSecretsByPrefixRequest{Prefix: "svc/", IncludeData: true})
	require.Error(t, err)
	assert.Nil(t, byPrefix)
	assert.Equal(t, errclass.Code(readErr), status.Code(err))
}

func TestSecretsServerAdapter_ListSecrets_Pages(t *testing.T) {
	adapter := NewSecretsServerAdapter(newJSONSecretsClient(), slog.Default())
	storeTestSecrets(t, adapter, "c", "a", "b")
	ctx := tokenCallerContext("tenant-a")

	first, err := adapter.ListSecrets(ctx, &pb.ListSecretsRequest{Limit: 2})
	require.NoError(t, err)
	require.Len(t, first.GetSecrets(), 2)
	assert.Equal(t, "a", first.GetSecrets()[0].GetSecretId())
	assert.Equal(t, "b", first.GetSecrets()[1].GetSecretId())
	assert.True(t, first.GetHasMore())
	assert.Equal(t, int32(3), first.GetTotalCount())

	second, err := adapter.ListSecrets(ctx, &pb.ListSecretsRequest{Limit: 2, Cursor: first.GetNextCursor()})
	require.NoError(t, err)
	require.Len(t, second.GetSecrets(), 1)
	assert.Equal(t, "c", second.GetSecrets()[0].GetSecretId())
	assert.False(t, second.GetHasMore())
	assert.Empty(t, second.GetNextCursor())
}

func TestSecretsServerAdapter_ListSecrets_Errors(t *testing.T) {
	client := newJSONSecretsClient()
	adapter := NewSecretsServerAdapter(client, slog.Default())

	_, err := adapter.ListSecrets(tokenCallerContext("tenant-a"), &pb.ListSecretsRequest{Cursor: "not-a-number"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	client.listErr = errJSONSecretsList
	_, err = adapter.ListSecrets(tokenCallerContext("tenant-a"), &pb.ListSecretsRequest{})
	assert.Equal(t, codes.Internal, status.Code(err))
}

func TestSecretsServerAdapter_DeleteSecret_ReportsDeleted(t *testing.T) {
	client := newJSONSecretsClient()
	adapter := NewSecretsServerAdapter(client, slog.Default())
	storeTestSecrets(t, adapter, "gone")

	resp, err := adapter.DeleteSecret(tokenCallerContext("tenant-a"), &pb.DeleteSecretRequest{SecretId: "gone"})

	require.NoError(t, err)
	assert.True(t, resp.GetDeleted())
	assert.Equal(t, "gone", resp.GetSecretId())
	assert.NotContains(t, client.store, "gone")
}

func TestSecretsServerAdapter_DeleteSecret_MissingNameIsNotFound(t *testing.T) {
	client := newJSONSecretsClient()
	adapter := NewSecretsServerAdapter(client, slog.Default())
	storeTestSecrets(t, adapter, "kept")

	_, err := adapter.DeleteSecret(tokenCallerContext("tenant-a"), &pb.DeleteSecretRequest{SecretId: "missing"})

	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.Contains(t, client.store, "kept")
}

func TestSecretsServerAdapter_GetSecretsByPrefix(t *testing.T) {
	adapter := NewSecretsServerAdapter(newJSONSecretsClient(), slog.Default())
	storeTestSecrets(t, adapter, "app/a", "app/b", "other/c")
	ctx := tokenCallerContext("tenant-a")

	withData, err := adapter.GetSecretsByPrefix(ctx, &pb.GetSecretsByPrefixRequest{Prefix: "app/", IncludeData: true})
	require.NoError(t, err)
	require.Len(t, withData.GetSecrets(), 2)
	assert.Equal(t, int32(2), withData.GetTotalCount())
	entry := withData.GetSecrets()["app/a"]
	require.NotNil(t, entry)
	assert.Equal(t, []byte("value-app/a"), entry.GetData()[secretPrefixDataKey])
	assert.Equal(t, int64(3), entry.GetVersion())
	assert.Equal(t, "v", entry.GetMetadata()["k"])

	paged, err := adapter.GetSecretsByPrefix(ctx, &pb.GetSecretsByPrefixRequest{Prefix: "app/", Limit: 1})
	require.NoError(t, err)
	require.Len(t, paged.GetSecrets(), 1)
	assert.Empty(t, paged.GetSecrets()["app/a"].GetData())
	assert.True(t, paged.GetHasMore())
	assert.Equal(t, "1", paged.GetNextCursor())
}

// unservedSecretsClient refuses the secrets methods the pinned SDK's
// embedded transport does not route, the way that transport answers them.
type unservedSecretsClient struct {
	extSecretsClientMock
}

func unservedSecretsMethod(method string) error {
	return sdkerrors.NewUnimplemented(method, "embedded: unknown method: quicbaas.Secrets/"+method)
}

func (c *unservedSecretsClient) Rotate(context.Context, *secrets.RotateSecretRequest) (*secrets.RotateSecretResponse, error) {
	return nil, unservedSecretsMethod("Rotate")
}

func (c *unservedSecretsClient) UpdateStatus(context.Context, *secrets.UpdateSecretStatusRequest) error {
	return unservedSecretsMethod("UpdateStatus")
}

func (c *unservedSecretsClient) SetRotationPolicy(context.Context, *secrets.SetRotationPolicyRequest) error {
	return unservedSecretsMethod("SetRotationPolicy")
}

func (c *unservedSecretsClient) GetRotationPolicy(context.Context, string) (*secrets.RotationPolicy, error) {
	return nil, unservedSecretsMethod("GetRotationPolicy")
}

// An SDK that does not serve a secrets method answers Unimplemented on the
// wire, not Internal or NotFound, so a caller can tell the declared gap from
// a failure.
func TestSecretsServerAdapter_UnservedMethodsAnswerUnimplemented(t *testing.T) {
	ctx := tokenCallerContext("tenant-a")
	adapter := NewSecretsServerAdapter(&unservedSecretsClient{}, slog.Default())

	_, err := adapter.RotateSecret(ctx, &pb.RotateSecretRequest{SecretId: "db/pw", NewData: []byte("x")})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "rotate: %v", err)

	_, err = adapter.UpdateSecretStatus(ctx, &pb.UpdateSecretStatusRequest{SecretId: "db/pw", Status: pb.SecretStatus_SECRET_STATUS_DISABLED})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "update status: %v", err)

	_, err = adapter.SetRotationPolicy(ctx, &pb.SetRotationPolicyRequest{SecretId: "db/pw", Policy: &pb.SecretRotationPolicy{}})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "set policy: %v", err)

	_, err = adapter.GetRotationPolicy(ctx, &pb.GetRotationPolicyRequest{SecretId: "db/pw"})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "get policy: %v", err)
}

func TestSecretsServerAdapter_GetSecretsByPrefix_Errors(t *testing.T) {
	ctx := tokenCallerContext("tenant-a")

	_, err := NewSecretsServerAdapter(nil, slog.Default()).GetSecretsByPrefix(ctx, &pb.GetSecretsByPrefixRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err))

	client := newJSONSecretsClient()
	adapter := NewSecretsServerAdapter(client, slog.Default())
	storeTestSecrets(t, adapter, "app/a")

	_, err = adapter.GetSecretsByPrefix(ctx, &pb.GetSecretsByPrefixRequest{Cursor: "-1"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	client.getErr = errors.New("backend down")
	_, err = adapter.GetSecretsByPrefix(ctx, &pb.GetSecretsByPrefixRequest{Prefix: "app/", IncludeData: true})
	assert.Equal(t, codes.Internal, status.Code(err))

	client.getErr = nil
	client.store["app/bad"] = []byte(`{"_raw":7}`)
	_, err = adapter.GetSecretsByPrefix(ctx, &pb.GetSecretsByPrefixRequest{Prefix: "app/", IncludeData: true})
	assert.Equal(t, codes.DataLoss, status.Code(err))

	client.listErr = errJSONSecretsList
	_, err = adapter.GetSecretsByPrefix(ctx, &pb.GetSecretsByPrefixRequest{Prefix: "app/"})
	assert.Equal(t, codes.Internal, status.Code(err))
}
