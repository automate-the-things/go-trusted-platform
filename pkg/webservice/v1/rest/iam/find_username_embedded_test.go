//go:build raft

package iam_test

import (
	"context"
	"testing"
	"time"

	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// TestFindUserByUsernameOverEmbedded pins the go-quicbaas SDK gap over a real
// embedded QuicBaaS: its pinned transport routes no IAM.User/FindByUsername,
// and FindUserByUsername reports that as an unknown-method error, never as a
// user found or not found by a local scan. The gap closes with the
// v0.16.0-alpha adoption (#906/#937); this test then fails and is replaced by
// a lookup of the seeded admin.
func TestFindUserByUsernameOverEmbedded(t *testing.T) {
	ctx := context.Background()
	f, err := quicbaas.NewFactory(quicbaas.MemoryTestConfig(t), logging.DefaultLogger(), nil)
	if err != nil {
		t.Fatalf("NewFactory: %v", err)
	}
	if err := f.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	users := f.SDK().Identity().IAM().User()

	for _, name := range []string{"admin", "no-such-user"} {
		user, err := iam.FindUserByUsername(ctx, users, "system", name)
		if user != nil || !iam.IsUnknownMethod(err) || sdkerrors.IsNotFound(err) {
			t.Fatalf("FindUserByUsername(system, %s) = %+v, %v; want the transport's unknown-method error", name, user, err)
		}
	}
}
