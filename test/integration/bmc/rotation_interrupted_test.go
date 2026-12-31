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

//go:build integration

package bmc_integration

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

const (
	rotationTestSlot = uint8(9)
	rotationTestUser = "rotation-test"
)

// lostAnswerManager sends the new password to the controller and loses the
// answer, as a connection that breaks after the command does.
type lostAnswerManager struct {
	bmc.ManagedUserManager
}

func (m lostAnswerManager) SetUserPassword(ctx context.Context, slot uint8, password bmc.Secret) error {
	if err := m.ManagedUserManager.SetUserPassword(ctx, slot, password); err != nil {
		return err
	}
	return bmc.ErrUDPRecv{Cause: errors.New("the answer is lost")}
}

// vbmcSession opens an IPMI session with the vBMC as username.
func vbmcSession(ctx context.Context, cfg *bmc.Config, username, password string) (bmc.ManagedUserManager, error) {
	signIn := *cfg
	signIn.Username, signIn.Password = username, password
	return bmc.NewUserManager(ctx, &signIn, slog.Default())
}

// TestRotationInterrupted_NextContactSettles rotates the password of an
// account of its own on the vBMC, loses the controller's answer, and checks
// that the next contact finds the password the controller has.
func TestRotationInterrupted_NextContactSettles(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	t.Cleanup(cancel)

	host, port := IPMIEndpoint(VBMCFlavorDell)
	cfg := &bmc.Config{Address: host, Port: port, Protocol: bmc.ProtocolIPMI}
	name := bmc.ConfigCredentialName(cfg)

	admin, err := vbmcSession(ctx, cfg, getEnvOrDefault("VBMC_IPMI_USER", "ADMIN"), getEnvOrDefault("VBMC_IPMI_PASSWORD", "ADMIN"))
	if err != nil {
		t.Fatalf("sign in to the vBMC: %v", err)
	}
	t.Cleanup(func() {
		if err := admin.DeleteUser(context.WithoutCancel(ctx), rotationTestSlot); err != nil {
			t.Errorf("delete the test account: %v", err)
		}
		if err := admin.Close(); err != nil {
			t.Errorf("close the session: %v", err)
		}
	})
	first, err := bmc.GenerateRandomPassword(bmc.DefaultPasswordLength)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Destroy)
	if err := admin.CreateUser(ctx, bmc.User{
		Slot: rotationTestSlot, Username: rotationTestUser, Enabled: true, Privilege: bmc.PrivilegeAdministrator, Channel: 1,
	}, first); err != nil {
		t.Fatalf("create the test account: %v", err)
	}

	store := bmc.NewMemoryStore()
	t.Cleanup(store.DestroyAll)
	if err := store.Put(ctx, name, bmc.NewCredentialsFromStrings(rotationTestUser, string(first.Bytes()))); err != nil {
		t.Fatal(err)
	}
	engine, err := bmc.NewRotationEngine(bmc.RotationOptions{
		Store: store,
		Factory: func(ctx context.Context, cfg *bmc.Config, creds *bmc.Credentials) (bmc.ManagedUserManager, error) {
			mgr, err := vbmcSession(ctx, cfg, creds.Username, string(creds.Password.Bytes()))
			if err != nil {
				return nil, err
			}
			return lostAnswerManager{mgr}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.RotateOnce(ctx, name, cfg, rotationTestSlot); !errors.As(err, new(bmc.ErrCredentialUncertain)) {
		t.Fatalf("RotateOnce = %v, want ErrCredentialUncertain", err)
	}

	var states []bmc.CredentialState
	settler, err := bmc.NewCredentialSettler(bmc.SettlerOptions{
		Store:  store,
		Notify: func(e bmc.CredentialEvent) { states = append(states, e.State) },
	})
	if err != nil {
		t.Fatal(err)
	}
	settled, err := settler.Settle(ctx, DefaultTestProfileID, name, cfg)
	if err != nil {
		t.Fatalf("Settle: %v", err)
	}
	t.Cleanup(settled.Destroy)
	if len(states) != 2 || states[0] != bmc.CredentialUncertain || states[1] != bmc.CredentialSettled {
		t.Errorf("states = %v, want uncertain and settled", states)
	}
	if string(settled.Password.Bytes()) == string(first.Bytes()) {
		t.Error("the settled password is the one the controller no longer has")
	}

	stored, err := store.Get(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stored.Destroy)
	if stored.Pending != nil {
		t.Error("the record still holds a pending password")
	}
	next, err := vbmcSession(ctx, cfg, stored.Username, string(stored.Password.Bytes()))
	if err != nil {
		t.Fatalf("operation after the settling: %v", err)
	}
	t.Cleanup(func() {
		if err := next.Close(); err != nil {
			t.Errorf("close the session: %v", err)
		}
	})
	if _, err := next.ListUsers(ctx); err != nil {
		t.Errorf("operation after the settling: %v", err)
	}
}
