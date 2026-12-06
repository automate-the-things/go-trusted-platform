package daemon

import (
	"context"
	"crypto/x509"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// A certificate holder bound to the target tenant still needs the method's
// catalog permission (tenant:write) before a barrier mutation dispatches.
func TestMTLSUnaryInterceptorBarrierMutationNeedsTenantWrite(t *testing.T) {
	for _, method := range mtlsPermissionCheckedMethods {
		for _, tc := range []struct {
			name    string
			allowed bool
			pep     bool
			want    codes.Code
		}{
			{name: "lacks tenant:write", allowed: false, pep: true, want: codes.PermissionDenied},
			{name: "holds tenant:write", allowed: true, pep: true, want: codes.OK},
			{name: "no decision point", pep: false, want: codes.PermissionDenied},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				var gotReq *sdkiam.CheckRequest
				cfg := &MTLSInterceptorConfig{
					Authenticator: &mockAuthenticator{
						authenticateFunc: func(context.Context, *x509.Certificate) (*auth.Identity, error) {
							return &auth.Identity{ID: "client-a", TenantID: "tenant-a"}, nil
						},
					},
					Logger: logging.DefaultLogger(),
				}
				if tc.pep {
					cfg.PEP = &mockSDKPEPClient{checkFunc: func(_ context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
						gotReq = req
						return &sdkiam.CheckResponse{Allowed: tc.allowed}, nil
					}}
				}
				called := false
				handler := func(context.Context, interface{}) (interface{}, error) {
					called = true
					return "ok", nil
				}
				_, err := MTLSUnaryInterceptor(cfg)(createTLSPeerContext(generateTestCert("client-a")), "req",
					&grpc.UnaryServerInfo{FullMethod: method}, handler)
				if got := status.Code(err); got != tc.want {
					t.Fatalf("code = %v, want %v (err %v)", got, tc.want, err)
				}
				if called != (tc.want == codes.OK) {
					t.Fatalf("handler called = %v, want %v", called, tc.want == codes.OK)
				}
				if tc.pep {
					if gotReq == nil {
						t.Fatal("PEP not consulted")
					}
					if gotReq.Resource != "tenant" || gotReq.Action != "write" ||
						gotReq.Subject.ID != "client-a" || gotReq.Subject.TenantID != "tenant-a" {
						t.Fatalf("check request = %+v", gotReq)
					}
				}
			})
		}
	}
	if len(mtlsPermissionCheckedMethods) != 3 {
		t.Fatalf("checked methods = %v, want the three barrier mutations", mtlsPermissionCheckedMethods)
	}
}
