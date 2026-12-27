package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/certlist/certlisttest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func caListService(f *certlisttest.Fixture) *CAGRPCService {
	return NewCAGRPCService(logging.DefaultLogger(), &configurableMockCA{
		trustedRoot: f.Root, trustedInter: f.Intermediate, certStore: f.Store,
	}, nil)
}

// caListClient serves svc over a gRPC connection.
func caListClient(t *testing.T, svc *CAGRPCService) platformv1.CAServiceClient {
	t.Helper()
	serverTLS, clientTLS := testGRPCTLSCredentials(t)
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.Creds(serverTLS))
	platformv1.RegisterCAServiceServer(server, svc)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///ca-list",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(clientTLS))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return platformv1.NewCAServiceClient(conn)
}

func TestCAList_ThreePagesOverGRPC(t *testing.T) {
	f := certlisttest.New(t)
	client := caListClient(t, caListService(f))
	f.CheckPages(t, func(page, pageSize uint32) *platformv1.ListCertificatesResponse {
		resp, err := client.ListCertificates(context.Background(), &platformv1.ListCertificatesRequest{
			Pagination: &platformv1.PaginationRequest{Page: page, PageSize: pageSize},
		})
		require.NoError(t, err)
		return resp
	})
}

func TestCAList_RefusalsOverGRPC(t *testing.T) {
	ctx := context.Background()
	f := certlisttest.New(t)
	client := caListClient(t, caListService(f))

	_, err := client.ListCertificates(ctx, &platformv1.ListCertificatesRequest{
		Selector: &platformv1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	require.ErrorContains(t, err, "selector")

	f.Store.Err = errors.New("disk gone")
	_, err = client.ListCertificates(ctx, &platformv1.ListCertificatesRequest{})
	assert.Equal(t, codes.Internal, status.Code(err))
	require.ErrorContains(t, err, "disk gone")
}

// caListTool calls ca_list with the JSON arguments args.
func caListTool(t *testing.T, svc *CAGRPCService, args string) (*platformv1.ListCertificatesResponse, error) {
	t.Helper()
	registry := mcp.NewToolRegistry(NewMCPServiceProvider(&MCPServiceProviderConfig{
		CAService: svc, Logger: slog.Default(),
	}), logging.DefaultLogger())
	var arguments map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(args), &arguments))
	result, err := registry.ExecuteTool(context.Background(), "ca_list", arguments)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(result)
	require.NoError(t, err)
	// The SDK decodes the tool result with encoding/json too.
	resp := &platformv1.ListCertificatesResponse{}
	require.NoError(t, json.Unmarshal(data, resp))
	return resp, nil
}

func TestCAList_ThreePagesOverMCP(t *testing.T) {
	f := certlisttest.New(t)
	svc := caListService(f)
	f.CheckPages(t, func(page, pageSize uint32) *platformv1.ListCertificatesResponse {
		args, err := json.Marshal(map[string]uint32{"page": page, "limit": pageSize})
		require.NoError(t, err)
		resp, err := caListTool(t, svc, string(args))
		require.NoError(t, err)
		return resp
	})
}

func TestCAList_FiltersAndRefusalsOverMCP(t *testing.T) {
	f := certlisttest.New(t)
	svc := caListService(f)

	resp, err := caListTool(t, svc, `{"type":"ca","status":"valid","issuer":"List Root CA","limit":10}`)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), resp.GetPagination().GetTotalItems())

	for args, name := range map[string]string{
		`{"cursor":"abc"}`:            "cursor",
		`{"page":-1}`:                 "page",
		`{"limit":1.5}`:               "limit",
		`{"status":"great"}`:          "status_filter",
		`{"type":"great"}`:            "type_filter",
		`{"selector":{"env":"prod"}}`: "selector",
	} {
		_, err := caListTool(t, svc, args)
		require.ErrorContains(t, err, name, args)
	}

	f.Store.Err = errors.New("disk gone")
	_, err = caListTool(t, svc, `{}`)
	require.ErrorContains(t, err, "disk gone")
}
