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

package tenant

import (
	"bytes"
	"context"
	"testing"

	"google.golang.org/grpc"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// barrierSecretClient records the secret it is sent and keeps the buffer, as
// an embedded server does.
type barrierSecretClient struct {
	platformv1.TenantServiceClient
	got  string
	sent []byte
}

func (c *barrierSecretClient) InitTenantBarrier(_ context.Context, req *platformv1.InitTenantBarrierRequest, _ ...grpc.CallOption) (*platformv1.InitTenantBarrierResponse, error) {
	c.got, c.sent = string(req.GetPassphrase()), req.GetPassphrase()
	return &platformv1.InitTenantBarrierResponse{Status: &platformv1.Status{Success: true}}, nil
}

func (c *barrierSecretClient) UnsealTenantBarrier(_ context.Context, req *platformv1.UnsealTenantBarrierRequest, _ ...grpc.CallOption) (*platformv1.UnsealTenantBarrierResponse, error) {
	c.got, c.sent = string(req.GetKey()), req.GetKey()
	return &platformv1.UnsealTenantBarrierResponse{Status: &platformv1.Status{Success: true}}, nil
}

// TestClientBarrier_Passphrase: the passphrase is sent byte for byte, the
// buffer the client sent is wiped, and the caller's own is left alone.
func TestClientBarrier_Passphrase(t *testing.T) {
	const passphrase = "p\x00ss\xffphrase"
	calls := map[string]func(c *Client, secret []byte) error{
		"init": func(c *Client, secret []byte) error {
			return c.InitTenantBarrier(context.Background(), "acme", secret, 0, 0)
		},
		"unseal": func(c *Client, secret []byte) error {
			return c.UnsealTenantBarrier(context.Background(), "acme", secret)
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			server := &barrierSecretClient{}
			secret := []byte(passphrase)
			if err := call(NewClientFromGRPC(server), secret); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if server.got != passphrase {
				t.Errorf("sent %q, want %q", server.got, passphrase)
			}
			if string(secret) != passphrase {
				t.Error("the caller's passphrase was changed")
			}
			if !bytes.Equal(server.sent, make([]byte, len(passphrase))) {
				t.Error("the sent buffer was not wiped")
			}
		})
	}
}
