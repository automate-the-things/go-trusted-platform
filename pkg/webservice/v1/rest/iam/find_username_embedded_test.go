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

// TestFindUserByUsernameOverEmbedded resolves the system tenant's seeded
// admin by username over a real embedded QuicBaaS, whose pinned transport
// routes no IAM.User/FindByUsername, and answers not-found for an unknown
// username. The owner-invitation inviter and the integration harness both
// depend on this lookup.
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

	user, err := iam.FindUserByUsername(ctx, users, "system", "admin")
	if err != nil {
		t.Fatalf("FindUserByUsername(system, admin): %v", err)
	}
	if user.Username != "admin" || user.TenantID != "system" || user.ID == "" {
		t.Fatalf("got %+v, want the system tenant's admin", user)
	}

	// The pinned embedded transport has no FindByUsername: the listing
	// fallback cannot prove a username absent, so it answers unavailable.
	_, err = iam.FindUserByUsername(ctx, users, "system", "no-such-user")
	if !sdkerrors.IsUnavailable(err) || sdkerrors.IsNotFound(err) {
		t.Fatalf("unknown username: got %v, want an SDK unavailable error", err)
	}
}
