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
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/rmcpsim"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const credFixturePendingPassword = "pending-password-of-the-rotation"

// uncertainMachine is a daemon's credential path for profile 3: an IPMI
// controller, the stored record of an unfinished rotation of its account, and
// a subscriber of the daemon's events.
type uncertainMachine struct {
	sim      *rmcpsim.Simulator
	profiles *mockProfileService
	raw      *bmc.MemoryStore
	store    bmc.CredentialStore
	name     string
	events   chan *platformv1.Event
	log      *bytes.Buffer
}

// newUncertainMachine makes t a parallel test: the simulator leaves the first
// message of a sign-in unanswered, so each sign-in waits for its timeout.
func newUncertainMachine(t *testing.T, controllerPassword string) *uncertainMachine {
	t.Helper()
	t.Parallel()
	sim, err := rmcpsim.New(rmcpsim.Options{Addr: "127.0.0.1:0", Username: credFixtureStoredUser, Password: controllerPassword})
	if err != nil {
		t.Fatal(err)
	}
	if err := sim.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sim.Stop)

	m := &uncertainMachine{
		sim:      sim,
		profiles: profileSvcWithBMCAccount(3),
		raw:      bmc.NewMemoryStore(),
		events:   make(chan *platformv1.Event, 16),
		log:      &bytes.Buffer{},
	}
	t.Cleanup(m.raw.DestroyAll)
	profile := m.profiles.profiles[3].BMC
	profile.Address, profile.Port = sim.LocalAddr().IP.String(), sim.LocalAddr().Port
	profile.Protocol = entities.BMCProtocolIPMI
	m.name = bmc.ConfigCredentialName(profileBMCToConfig(m.profiles.profiles[3], nil))

	creds := bmc.NewCredentialsFromStrings(credFixtureStoredUser, credFixtureStoredPassword)
	creds.Pending = bmc.NewSecretFromString(credFixturePendingPassword)
	if err := m.raw.Put(context.Background(), m.name, creds); err != nil {
		t.Fatal(err)
	}

	service, err := NewService(nil)
	if err != nil {
		t.Fatal(err)
	}
	service.subMu.Lock()
	service.eventSubs["test"] = m.events
	service.subMu.Unlock()
	m.store, err = settlingCredentialStore(m.raw, service.PublishEvent, slog.New(slog.NewTextHandler(m.log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// wantEvents fails unless exactly these states were reported since the last
// call, each naming the machine and none, nor the log, holding a password.
func (m *uncertainMachine) wantEvents(t *testing.T, states ...bmc.CredentialState) {
	t.Helper()
	texts := m.log.String()
	for _, state := range states {
		select {
		case event := <-m.events:
			if event.Source != BMCCredentialEventSource || event.Metadata["state"] != string(state) {
				t.Errorf("event = %v, want state %q", event, state)
			}
			if event.Id == "" || event.Timestamp == nil || event.Type == platformv1.EventType_EVENT_TYPE_UNSPECIFIED ||
				event.Severity == platformv1.EventSeverity_EVENT_SEVERITY_UNSPECIFIED {
				t.Errorf("event is incomplete: %v", event)
			}
			if !strings.Contains(event.Message, m.name) || event.Metadata["credential"] != m.name ||
				event.Metadata["address"] != m.sim.LocalAddr().IP.String() || event.Metadata["profile_id"] != "3" {
				t.Errorf("event does not name the machine: %v", event)
			}
			text, err := protojson.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			texts += string(text)
		default:
			t.Fatalf("no event for state %q", state)
		}
	}
	if len(m.events) != 0 {
		t.Errorf("%d events too many", len(m.events))
	}
	for _, pw := range []string{credFixtureStoredPassword, credFixturePendingPassword, credFixtureProfilePassword} {
		if strings.Contains(texts, pw) {
			t.Errorf("an event or a log line holds a password: %s", texts)
		}
	}
}

func TestCredentialEvents_NameTheMachineAndNoPassword(t *testing.T) {
	t.Run("settled", func(t *testing.T) {
		m := newUncertainMachine(t, credFixturePendingPassword)
		cfg, err := newDeviceProfileStore(m.profiles, nil, m.store).Get(context.Background(), 3)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		assertAccount(t, cfg, credFixtureStoredUser, credFixturePendingPassword)
		m.wantEvents(t, bmc.CredentialUncertain, bmc.CredentialSettled)
	})
	t.Run("neither works", func(t *testing.T) {
		m := newUncertainMachine(t, "a-password-of-nobody")
		if _, err := newDeviceProfileStore(m.profiles, nil, m.store).Get(context.Background(), 3); err == nil {
			t.Fatal("Get succeeded with two refused passwords")
		}
		m.wantEvents(t, bmc.CredentialUncertain, bmc.CredentialRefused)
	})
}

// Every place that turns a profile into a sign-in answers the same typed error
// once the controller refused both passwords, and none asks it again.
func TestStoredAccount_EveryPathSettlesTheSameWay(t *testing.T) {
	ctx := context.Background()
	m := newUncertainMachine(t, "a-password-of-nobody")
	svc := &BMCGRPCService{logger: slog.New(slog.DiscardHandler)}
	paths := map[string]func() (*bmc.Config, error){
		"operation": func() (*bmc.Config, error) {
			return newDeviceProfileStore(m.profiles, nil, m.store).Get(ctx, 3)
		},
		"REST enroll and restore": func() (*bmc.Config, error) {
			return (&profileLookupAdapter{profileSvc: m.profiles, credStore: m.store}).BMCConfig(ctx, 3, nil)
		},
		"gRPC enroll":  func() (*bmc.Config, error) { return loadBMCConfig(ctx, m.profiles, 3, nil, m.store) },
		"gRPC restore": func() (*bmc.Config, error) { return loadBMCConfigForRestorer(ctx, m.profiles, 3, nil, m.store) },
	}
	// The controller takes the pending password from the second contact on. A
	// path that signed in again would succeed.
	first := true
	for name, path := range paths {
		cfg, err := path()
		if cfg != nil || !errors.As(err, new(bmc.ErrCredentialUncertain)) || !errors.As(err, new(bmc.ErrPasswordsRefused)) {
			t.Errorf("%s = %v, %v, want ErrCredentialUncertain", name, cfg != nil, err)
		}
		if code := status.Code(svc.toGRPCError("test", err)); code != codes.FailedPrecondition {
			t.Errorf("%s: gRPC code = %v, want FailedPrecondition", name, code)
		}
		if first {
			first = false
			m.sim.SetCredentials(credFixtureStoredUser, credFixturePendingPassword)
		}
	}
}

// failingPutStore is a store that can be read and not written.
type failingPutStore struct {
	*bmc.MemoryStore
	err error
}

func (f failingPutStore) Put(context.Context, string, *bmc.Credentials) error { return f.err }

func TestStoredAccount_UncertainFailsClosed(t *testing.T) {
	ctx := context.Background()
	t.Run("store cannot settle", func(t *testing.T) {
		m := newUncertainMachine(t, credFixtureStoredPassword)
		cfg, err := newDeviceProfileStore(m.profiles, nil, m.raw).Get(ctx, 3)
		if cfg != nil || !errors.As(err, new(bmc.ErrCredentialUncertain)) {
			t.Errorf("Get = %v, %v, want ErrCredentialUncertain", cfg != nil, err)
		}
	})
	t.Run("store cannot be written", func(t *testing.T) {
		m := newUncertainMachine(t, credFixtureStoredPassword)
		fault := errors.New("secrets service unavailable")
		store, err := settlingCredentialStore(failingPutStore{m.raw, fault}, func(*platformv1.Event) {}, nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := newDeviceProfileStore(m.profiles, nil, store).Get(ctx, 3)
		if cfg != nil {
			t.Error("config returned although the store failed")
		}
		assertStoreFailure(t, err, 3, fault)
	})
	t.Run("no store", func(t *testing.T) {
		store, err := settlingCredentialStore(nil, nil, nil)
		if store != nil || err != nil {
			t.Errorf("settlingCredentialStore(nil) = %v, %v", store, err)
		}
	})
}
