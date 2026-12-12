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

package backends

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	pbiam "github.com/jeremyhahn/go-quicbaas/api/proto/iam"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport"
	grpctransport "github.com/jeremyhahn/go-quicbaas/sdk/go/transport/grpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
)

// grpcIAMServer is an in-memory IAMService gRPC server: the methods the
// admin role binder can reach over the pinned SDK gRPC transport, and no
// others (an unimplemented call fails the test with codes.Unimplemented).
type grpcIAMServer struct {
	pbiam.UnimplementedIAMServiceServer
	mu      sync.Mutex
	roles   []*pbiam.Role
	users   []*pbiam.User
	creates int
	assigns int
}

func (s *grpcIAMServer) ListRoles(_ context.Context, req *pbiam.ListRolesRequest) (*pbiam.ListRolesResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &pbiam.ListRolesResponse{Roles: s.roles, Total: int32(len(s.roles))}, nil
}

func (s *grpcIAMServer) ListUsers(_ context.Context, req *pbiam.ListUsersRequest) (*pbiam.ListUsersResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	start := min(int(req.GetOffset()), len(s.users))
	end := len(s.users)
	if l := int(req.GetLimit()); l > 0 && start+l < end {
		end = start + l
	}
	return &pbiam.ListUsersResponse{Users: s.users[start:end], Total: int32(len(s.users))}, nil
}

func (s *grpcIAMServer) CreateUser(_ context.Context, req *pbiam.CreateUserRequest) (*pbiam.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creates++
	u := &pbiam.User{
		Id:       "u-created",
		TenantId: req.GetTenantId(),
		Username: req.GetUsername(),
		Email:    req.GetEmail(),
		Roles:    slices.Clone(req.GetRoles()),
	}
	s.users = append(s.users, u)
	return u, nil
}

func (s *grpcIAMServer) AssignRole(_ context.Context, req *pbiam.AssignRoleRequest) (*pbiam.AssignRoleResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.assigns++
	for _, u := range s.users {
		if u.GetId() == req.GetUserId() && !slices.Contains(u.Roles, req.GetRole()) {
			u.Roles = append(u.Roles, req.GetRole())
		}
	}
	return &pbiam.AssignRoleResponse{}, nil
}

func (s *grpcIAMServer) user(username string) *pbiam.User {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.GetUsername() == username {
			return u
		}
	}
	return nil
}

// newGRPCBinder serves srv on a loopback listener and returns a binder whose
// IAM client runs over the pinned go-quicbaas SDK gRPC transport.
// loopbackTLS returns a server TLS config with a fresh self-signed
// 127.0.0.1 certificate and a client config that trusts it: the SDK gRPC
// transport refuses plaintext connections.
func loopbackTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	server := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}},
		MinVersion:   tls.VersionTLS13,
	}
	client := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13}
	return server, client
}

func newGRPCBinder(t *testing.T, srv *grpcIAMServer) *iamAdminRoleBinder {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serverTLS, clientTLS := loopbackTLS(t)
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	pbiam.RegisterIAMServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	tr, err := grpctransport.New(&transport.Config{
		Address:     lis.Addr().String(),
		AddressType: transport.AddressTypeTCP,
		Timeout:     10 * time.Second,
		TLSConfig:   clientTLS,
	})
	if err != nil {
		t.Fatalf("gRPC transport: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return &iamAdminRoleBinder{iam: iamsdk.NewClient(tr), email: grpcAdminEmail}
}

const (
	grpcAdminRoleID = "role-admin"
	grpcAdminEmail  = "admin@example.test"
)

func newGRPCIAMServer(users ...*pbiam.User) *grpcIAMServer {
	return &grpcIAMServer{
		roles: []*pbiam.Role{
			{Id: "role-viewer", TenantId: "system", Name: "viewer"},
			{Id: grpcAdminRoleID, TenantId: "system", Name: common.ROLE_ADMIN},
		},
		users: users,
	}
}

func TestIAMAdminRoleBinder_GRPCTransport(t *testing.T) {
	ctx := context.Background()

	t.Run("absent user is created with the admin role", func(t *testing.T) {
		srv := newGRPCIAMServer(&pbiam.User{Id: "u-other", TenantId: "system", Username: "other"})
		if err := newGRPCBinder(t, srv).BindAdminRole(ctx, "system", "admin"); err != nil {
			t.Fatalf("BindAdminRole: %v", err)
		}
		u := srv.user("admin")
		if u == nil || !slices.Contains(u.GetRoles(), grpcAdminRoleID) {
			t.Fatalf("admin user = %v, want created with role %q", u, grpcAdminRoleID)
		}
		if u.GetEmail() != grpcAdminEmail {
			t.Errorf("admin email = %q, want %q", u.GetEmail(), grpcAdminEmail)
		}
		if srv.creates != 1 || srv.assigns != 0 {
			t.Errorf("creates=%d assigns=%d, want 1 and 0", srv.creates, srv.assigns)
		}
	})

	t.Run("present user without the role gets AssignRole", func(t *testing.T) {
		srv := newGRPCIAMServer(
			&pbiam.User{Id: "u-other", TenantId: "system", Username: "other"},
			&pbiam.User{Id: "u-admin", TenantId: "system", Username: "admin", Roles: []string{"role-viewer"}},
		)
		if err := newGRPCBinder(t, srv).BindAdminRole(ctx, "system", "admin"); err != nil {
			t.Fatalf("BindAdminRole: %v", err)
		}
		if u := srv.user("admin"); !slices.Contains(u.GetRoles(), grpcAdminRoleID) {
			t.Fatalf("admin roles = %v, want %q assigned", u.GetRoles(), grpcAdminRoleID)
		}
		if srv.creates != 0 || srv.assigns != 1 {
			t.Errorf("creates=%d assigns=%d, want 0 and 1", srv.creates, srv.assigns)
		}
	})

	t.Run("user already holding the role is left alone", func(t *testing.T) {
		srv := newGRPCIAMServer(
			&pbiam.User{Id: "u-admin", TenantId: "system", Username: "admin", Roles: []string{grpcAdminRoleID}},
		)
		if err := newGRPCBinder(t, srv).BindAdminRole(ctx, "system", "admin"); err != nil {
			t.Fatalf("BindAdminRole: %v", err)
		}
		if srv.creates != 0 || srv.assigns != 0 {
			t.Errorf("creates=%d assigns=%d, want no change", srv.creates, srv.assigns)
		}
	})

	// The pinned SDK gRPC transport refuses a User Create without an
	// email before it reaches the server, which is why the binder carries
	// the configured AdminEmail.
	t.Run("absent user without a configured email is refused by the transport", func(t *testing.T) {
		srv := newGRPCIAMServer()
		b := newGRPCBinder(t, srv)
		b.email = ""
		err := b.BindAdminRole(ctx, "system", "admin")
		if err == nil || !strings.Contains(err.Error(), "email") {
			t.Fatalf("err = %v, want the transport's email-required refusal", err)
		}
		if srv.creates != 0 {
			t.Errorf("creates = %d, want the refusal before the server", srv.creates)
		}
	})
}
