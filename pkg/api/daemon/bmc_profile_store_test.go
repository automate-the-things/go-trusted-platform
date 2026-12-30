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
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	bmcwebsvc "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// Fixture accounts: the profile's own (which may be an old one) and the one
// enrollment stored for the profile's BMC address.
const (
	credFixtureAddress         = "192.0.2.10"
	credFixtureProfileUser     = "profile-admin"
	credFixtureProfilePassword = "profile-old-password"
	credFixtureStoredUser      = "stored-admin"
	credFixtureStoredPassword  = "stored-new-password"
)

// profileSvcWithBMCAccount returns a profile service holding profile id with
// a BMC at the fixture address and the profile's own account.
func profileSvcWithBMCAccount(id uint64) *mockProfileService {
	svc := newMockProfileService()
	svc.profiles[id] = &entities.DeviceProfile{
		ID: id,
		BMC: &entities.BMCConfig{
			Address:  credFixtureAddress,
			Port:     443,
			Username: credFixtureProfileUser,
			Password: credFixtureProfilePassword,
			Protocol: entities.BMCProtocolRedfish,
		},
	}
	return svc
}

// storeWithFixtureAccount returns a MemoryStore holding the stored account
// under the fixture BMC address.
func storeWithFixtureAccount(t *testing.T) *bmc.MemoryStore {
	t.Helper()
	store := bmc.NewMemoryStore()
	t.Cleanup(store.DestroyAll)
	creds := bmc.NewCredentialsFromStrings(credFixtureStoredUser, credFixtureStoredPassword)
	if err := store.Put(context.Background(), credFixtureAddress, creds); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return store
}

// failingCredStore is a CredentialStore whose Get always fails with err, as
// a secrets service that cannot answer does.
type failingCredStore struct {
	bmc.MemoryStore
	err error
}

func (f *failingCredStore) Get(context.Context, string) (*bmc.Credentials, error) {
	return nil, f.err
}

// assertAccount fails unless cfg carries the wanted account.
func assertAccount(t *testing.T, cfg *bmc.Config, user, password string) {
	t.Helper()
	if cfg == nil {
		t.Fatal("config is nil")
	}
	if cfg.Username != user || cfg.Password != password {
		t.Errorf("account = %q/%q, want %q/%q", cfg.Username, cfg.Password, user, password)
	}
}

// assertStoreFailure fails unless err is the ErrProfileLookup for id wrapping
// cause, and its text holds neither password.
func assertStoreFailure(t *testing.T, err error, id uint64, cause error) {
	t.Helper()
	var lookup bmc.ErrProfileLookup
	if !errors.As(err, &lookup) || lookup.ProfileID != id {
		t.Fatalf("err = %v (%T), want ErrProfileLookup for profile %d", err, err, id)
	}
	if !errors.Is(err, cause) {
		t.Errorf("err = %v, want it to wrap %v", err, cause)
	}
	for _, pw := range []string{credFixtureProfilePassword, credFixtureStoredPassword} {
		if strings.Contains(err.Error(), pw) {
			t.Errorf("error text holds a password: %q", err.Error())
		}
	}
}

func TestDeviceProfileStore_Get_UsesStoredCredential(t *testing.T) {
	store := newDeviceProfileStore(profileSvcWithBMCAccount(3), nil, storeWithFixtureAccount(t))

	cfg, err := store.Get(context.Background(), 3)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	assertAccount(t, cfg, credFixtureStoredUser, credFixtureStoredPassword)
	if cfg.Address != credFixtureAddress {
		t.Errorf("Address = %q, want %q", cfg.Address, credFixtureAddress)
	}
}

func TestDeviceProfileStore_Get_NoRecordKeepsProfile(t *testing.T) {
	empty := bmc.NewMemoryStore()
	store := newDeviceProfileStore(profileSvcWithBMCAccount(3), nil, empty)

	cfg, err := store.Get(context.Background(), 3)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	assertAccount(t, cfg, credFixtureProfileUser, credFixtureProfilePassword)
}

func TestDeviceProfileStore_Get_NilStoreKeepsProfile(t *testing.T) {
	store := newDeviceProfileStore(profileSvcWithBMCAccount(3), nil, nil)

	cfg, err := store.Get(context.Background(), 3)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	assertAccount(t, cfg, credFixtureProfileUser, credFixtureProfilePassword)
}

// A secrets service that cannot answer fails the lookup: the profile's own
// password, which can be an old one, is never used in its place.
func TestDeviceProfileStore_Get_StoreErrorFails(t *testing.T) {
	fault := errors.New("secrets service unavailable")
	store := newDeviceProfileStore(profileSvcWithBMCAccount(3), nil, &failingCredStore{err: fault})

	cfg, err := store.Get(context.Background(), 3)
	if cfg != nil {
		t.Errorf("config = %+v, want nil on a store failure", cfg)
	}
	assertStoreFailure(t, err, 3, fault)
}

// fixedCredStore is a CredentialStore whose Get always answers creds.
type fixedCredStore struct {
	bmc.MemoryStore
	creds *bmc.Credentials
}

func (f *fixedCredStore) Get(context.Context, string) (*bmc.Credentials, error) {
	return f.creds, nil
}

// A record that lacks a part of the account fails the lookup: neither an
// empty value nor the profile's own password is used in its place.
func TestDeviceProfileStore_Get_IncompleteRecordFails(t *testing.T) {
	for name, creds := range map[string]*bmc.Credentials{
		"no record":      nil,
		"no password":    {Username: credFixtureStoredUser},
		"empty password": bmc.NewCredentialsFromStrings(credFixtureStoredUser, ""),
		"no user name":   bmc.NewCredentialsFromStrings("", credFixtureStoredPassword),
	} {
		t.Run(name, func(t *testing.T) {
			store := newDeviceProfileStore(profileSvcWithBMCAccount(3), nil, &fixedCredStore{creds: creds})
			cfg, err := store.Get(context.Background(), 3)
			if cfg != nil {
				t.Error("config returned for an incomplete record, want nil")
			}
			assertStoreFailure(t, err, 3, errStoredAccountIncomplete{})
		})
	}
}

// Two controllers behind one host on different ports: the account stored for
// one is never used for the other.
func TestDeviceProfileStore_Get_AccountPerPort(t *testing.T) {
	for _, address := range []string{credFixtureAddress, "2001:db8::10"} {
		for _, tc := range []struct{ storedPort, otherPort int }{{8443, 8444}, {8443, 443}, {443, 8443}} {
			profiles := profileSvcWithBMCAccount(3)
			profiles.profiles[4] = profileSvcWithBMCAccount(4).profiles[4]
			for id, port := range map[uint64]int{3: tc.storedPort, 4: tc.otherPort} {
				profiles.profiles[id].BMC.Address = address
				profiles.profiles[id].BMC.Port = port
			}

			creds := bmc.NewMemoryStore()
			t.Cleanup(creds.DestroyAll)
			if err := creds.Put(context.Background(), bmc.CredentialName(address, tc.storedPort),
				bmc.NewCredentialsFromStrings(credFixtureStoredUser, credFixtureStoredPassword)); err != nil {
				t.Fatalf("Put: %v", err)
			}
			store := newDeviceProfileStore(profiles, nil, creds)

			stored, err := store.Get(context.Background(), 3)
			if err != nil {
				t.Fatalf("Get(%s, port %d): %v", address, tc.storedPort, err)
			}
			assertAccount(t, stored, credFixtureStoredUser, credFixtureStoredPassword)
			other, err := store.Get(context.Background(), 4)
			if err != nil {
				t.Fatalf("Get(%s, port %d): %v", address, tc.otherPort, err)
			}
			assertAccount(t, other, credFixtureProfileUser, credFixtureProfilePassword)
		}
	}
}

// Redfish on TCP port 623 is another controller than the one on 443. The
// server of each gets the password of its own account and never the other's,
// whichever of the two has a stored account.
func TestBMCService_RedfishOn443And623KeepTheirPasswords(t *testing.T) {
	ctx := context.Background()
	names := map[int]string{443: credFixtureAddress, 623: credFixtureAddress + ":623"}
	for _, stored := range [][]int{{443, 623}, {443}, {623}} {
		profiles := newMockProfileService()
		creds := bmc.NewMemoryStore()
		t.Cleanup(creds.DestroyAll)
		want := map[int]string{}
		for port := range names {
			profile := profileSvcWithBMCAccount(uint64(port)).profiles[uint64(port)]
			profile.BMC.Port = port
			profile.BMC.Password = fmt.Sprintf("profile-password-of-%d", port)
			profiles.profiles[uint64(port)] = profile
			want[port] = profile.BMC.Password
		}
		for _, port := range stored {
			want[port] = fmt.Sprintf("stored-password-of-%d", port)
			if err := creds.Put(ctx, names[port], bmc.NewCredentialsFromStrings(credFixtureStoredUser, want[port])); err != nil {
				t.Fatalf("Put: %v", err)
			}
		}
		// seen holds the passwords each server got, by the endpoint dialed.
		seen := map[string][]string{}
		svc, err := bmc.NewService(bmc.ServiceParams{
			Factory: &bmc.MockClientFactory{ClientFn: func(cfg *bmc.Config) (bmc.Client, error) {
				endpoint := bmc.HTTPSEndpoint(cfg)
				seen[endpoint] = append(seen[endpoint], cfg.Password)
				return bmc.NewMockClient(), nil
			}},
			Profiles: newDeviceProfileStore(profiles, nil, creds),
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		for port := range names {
			if _, err := svc.PowerStatus(ctx, uint64(port)); err != nil {
				t.Fatalf("PowerStatus of port %d: %v", port, err)
			}
			endpoint := fmt.Sprintf("%s:%d", credFixtureAddress, port)
			if got := seen[endpoint]; len(got) != 1 || got[0] != want[port] {
				t.Errorf("stored for %v: the server on %d got %q, want only %q", stored, port, got, want[port])
			}
		}
		if err := svc.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}
}

// A BMC operation reads the stored account again before it uses the client of
// the one before: a record that lost its password stops it, and a record with
// a new password gives a client built from that.
func TestBMCService_StoredAccountIsReadForEveryOperation(t *testing.T) {
	ctx := context.Background()
	store := &fixedCredStore{creds: bmc.NewCredentialsFromStrings(credFixtureStoredUser, credFixtureStoredPassword)}
	var clients []*bmc.MockClient
	var configs []bmc.Config
	svc, err := bmc.NewService(bmc.ServiceParams{
		Factory: &bmc.MockClientFactory{ClientFn: func(cfg *bmc.Config) (bmc.Client, error) {
			client := bmc.NewMockClient()
			clients, configs = append(clients, client), append(configs, *cfg)
			return client, nil
		}},
		Profiles: newDeviceProfileStore(profileSvcWithBMCAccount(3), nil, store),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := svc.PowerStatus(ctx, 3); err != nil {
		t.Fatalf("PowerStatus: %v", err)
	}

	store.creds = &bmc.Credentials{Username: credFixtureStoredUser}
	assertStoreFailure(t, svc.PowerOn(ctx, 3), 3, errStoredAccountIncomplete{})
	if len(clients) != 1 || clients[0].PowerOnCalls() != 0 {
		t.Fatalf("clients = %d, want 1 with no PowerOn", len(clients))
	}

	store.creds = bmc.NewCredentialsFromStrings(credFixtureStoredUser, "changed-password")
	if err := svc.PowerOn(ctx, 3); err != nil {
		t.Fatalf("PowerOn with a complete record: %v", err)
	}
	if len(clients) != 2 {
		t.Fatalf("clients = %d, want a second one for the changed account", len(clients))
	}
	assertAccount(t, &configs[1], credFixtureStoredUser, "changed-password")
	if clients[0].PowerOnCalls() != 0 || clients[0].CloseCalls() != 1 || clients[1].PowerOnCalls() != 1 {
		t.Errorf("old client: %d PowerOn, %d Close; new client: %d PowerOn; want 0, 1, 1",
			clients[0].PowerOnCalls(), clients[0].CloseCalls(), clients[1].PowerOnCalls())
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestProfileLookupAdapter_BMCConfig_StoredCredential(t *testing.T) {
	lookup := &profileLookupAdapter{profileSvc: profileSvcWithBMCAccount(4), credStore: storeWithFixtureAccount(t)}
	cfg, err := lookup.BMCConfig(context.Background(), 4, nil)
	if err != nil {
		t.Fatalf("BMCConfig: %v", err)
	}
	assertAccount(t, cfg, credFixtureStoredUser, credFixtureStoredPassword)

	fault := errors.New("secrets service unavailable")
	failing := &profileLookupAdapter{profileSvc: profileSvcWithBMCAccount(4), credStore: &failingCredStore{err: fault}}
	_, err = failing.BMCConfig(context.Background(), 4, nil)
	assertStoreFailure(t, err, 4, fault)
}

// REST enrollment: the enroller receives the stored account.
func TestRESTEnrollBMC_UsesStoredCredential(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	h, err := bmcwebsvc.NewHandler(bmcwebsvc.HandlerParams{
		BMCService:     &fakeBMCService{},
		ResponseWriter: response.NewResponseWriter(logger, nil),
		Logger:         logger,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	enroller := &fakeBMCEnroller{enrollResult: goodEnrollResult()}
	h.SetEnroller(newRESTBMCEnrollerAdapter(enroller),
		&profileLookupAdapter{profileSvc: profileSvcWithBMCAccount(5), credStore: storeWithFixtureAccount(t)})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/bmc/5/enroll", strings.NewReader("{}"))
	req = mux.SetURLVars(req, map[string]string{"profileID": "5"})
	rec := httptest.NewRecorder()
	h.EnrollBMC(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	assertAccount(t, enroller.calls().lastBMCCfg, credFixtureStoredUser, credFixtureStoredPassword)
}

// gRPC enrollment and restore: the enroller and restorer receive the stored
// account, and a store failure reaches neither.
func TestBMCGRPCEnrollAndRestore_UseStoredCredential(t *testing.T) {
	profiles := profileSvcWithBMCAccount(6)
	enroller := &fakeBMCEnroller{enrollResult: goodEnrollResult()}
	restorer := &fakeBMCRestorer{restoreResult: goodRestoreResult()}
	svc := NewBMCGRPCService(&fakeBMCService{}, nil, slog.Default())
	svc.SetEnroller(enroller, profiles)
	svc.SetRestorer(restorer, profiles)
	svc.SetCredentialStore(storeWithFixtureAccount(t))

	if _, err := svc.EnrollBMC(context.Background(), &platformv1.BMCEnrollRequest{ProfileId: 6}); err != nil {
		t.Fatalf("EnrollBMC: %v", err)
	}
	assertAccount(t, enroller.calls().lastBMCCfg, credFixtureStoredUser, credFixtureStoredPassword)

	if _, err := svc.RestoreFactoryCert(context.Background(), &platformv1.BMCRestoreRequest{ProfileId: 6}); err != nil {
		t.Fatalf("RestoreFactoryCert: %v", err)
	}
	assertAccount(t, restorer.calls().lastBMCCfg, credFixtureStoredUser, credFixtureStoredPassword)
}

// The store's own text does not reach the client; the operator finds it in
// the log and code finds it in the chain.
func TestBMCGRPCEnrollBMC_StoreErrorTextIsNotExposed(t *testing.T) {
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	const storeText = "dial secrets-backend.internal.test: refused"
	fault := errors.New(storeText)
	dead := bmc.NewCredentialsFromStrings(credFixtureStoredUser, credFixtureStoredPassword)
	dead.Password.Destroy()
	for name, tc := range map[string]struct {
		store bmc.CredentialStore
		cause error
		text  string
	}{
		"store refuses":       {&failingCredStore{err: fault}, fault, storeText},
		"password not opened": {&fixedCredStore{creds: dead}, bmc.ErrSecretDestroyed, bmc.ErrSecretDestroyed.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			logged.Reset()
			svc := NewBMCGRPCService(&fakeBMCService{}, nil, slog.Default())
			svc.SetEnroller(&fakeBMCEnroller{enrollResult: goodEnrollResult()}, profileSvcWithBMCAccount(6))
			svc.SetCredentialStore(tc.store)

			_, err := svc.EnrollBMC(context.Background(), &platformv1.BMCEnrollRequest{ProfileId: 6})
			if status.Code(err) != codes.Internal {
				t.Errorf("code = %v, want Internal (err = %v)", status.Code(err), err)
			}
			if err != nil && strings.Contains(err.Error(), tc.text) {
				t.Errorf("client error holds the store's text: %q", err.Error())
			}
			if !strings.Contains(logged.String(), tc.text) {
				t.Errorf("log lacks the store's error: %q", logged.String())
			}

			_, err = newDeviceProfileStore(profileSvcWithBMCAccount(6), nil, tc.store).Get(context.Background(), 6)
			assertStoreFailure(t, err, 6, tc.cause)
			if err != nil && strings.Contains(err.Error(), tc.text) {
				t.Errorf("lookup error holds the store's text: %q", err.Error())
			}
		})
	}
}

func TestBMCGRPCEnrollBMC_StoreErrorFails(t *testing.T) {
	enroller := &fakeBMCEnroller{enrollResult: goodEnrollResult()}
	svc := NewBMCGRPCService(&fakeBMCService{}, nil, slog.Default())
	svc.SetEnroller(enroller, profileSvcWithBMCAccount(6))
	svc.SetCredentialStore(&failingCredStore{err: errors.New("secrets service unavailable")})

	_, err := svc.EnrollBMC(context.Background(), &platformv1.BMCEnrollRequest{ProfileId: 6})
	if err == nil {
		t.Fatal("EnrollBMC succeeded with a failing credential store")
	}
	if enroller.calls().lastBMCCfg != nil {
		t.Error("enroller was called after the credential lookup failed")
	}
	for _, pw := range []string{credFixtureProfilePassword, credFixtureStoredPassword} {
		if strings.Contains(err.Error(), pw) {
			t.Errorf("error text holds a password: %q", err.Error())
		}
	}
}
