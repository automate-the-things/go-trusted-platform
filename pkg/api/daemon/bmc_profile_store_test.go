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

// Two controllers behind one host on different ports: the account stored for
// one is never used for the other.
func TestDeviceProfileStore_Get_AccountPerPort(t *testing.T) {
	for _, tc := range []struct{ storedPort, otherPort int }{{8443, 8444}, {8443, 443}, {443, 8443}} {
		profiles := profileSvcWithBMCAccount(3)
		profiles.profiles[3].BMC.Port = tc.storedPort
		profiles.profiles[4] = profileSvcWithBMCAccount(4).profiles[4]
		profiles.profiles[4].BMC.Port = tc.otherPort

		creds := bmc.NewMemoryStore()
		t.Cleanup(creds.DestroyAll)
		if err := creds.Put(context.Background(), bmc.CredentialName(credFixtureAddress, tc.storedPort),
			bmc.NewCredentialsFromStrings(credFixtureStoredUser, credFixtureStoredPassword)); err != nil {
			t.Fatalf("Put: %v", err)
		}
		store := newDeviceProfileStore(profiles, nil, creds)

		stored, err := store.Get(context.Background(), 3)
		if err != nil {
			t.Fatalf("Get(port %d): %v", tc.storedPort, err)
		}
		assertAccount(t, stored, credFixtureStoredUser, credFixtureStoredPassword)
		other, err := store.Get(context.Background(), 4)
		if err != nil {
			t.Fatalf("Get(port %d): %v", tc.otherPort, err)
		}
		assertAccount(t, other, credFixtureProfileUser, credFixtureProfilePassword)
	}
}

// answeringCredStore is a CredentialStore whose Get answers creds and no
// error, whatever creds is.
type answeringCredStore struct {
	bmc.MemoryStore
	creds *bmc.Credentials
}

func (a *answeringCredStore) Get(context.Context, string) (*bmc.Credentials, error) {
	return a.creds, nil
}

// An answer with no record or no password is a broken record, not a miss:
// neither the profile's password nor an empty one is used.
func TestDeviceProfileStore_Get_IncompleteRecordFails(t *testing.T) {
	for name, creds := range map[string]*bmc.Credentials{
		"nil record":   nil,
		"nil password": {Username: credFixtureStoredUser},
	} {
		t.Run(name, func(t *testing.T) {
			store := newDeviceProfileStore(profileSvcWithBMCAccount(3), nil, &answeringCredStore{creds: creds})

			cfg, err := store.Get(context.Background(), 3)
			if cfg != nil {
				t.Error("a config was returned for an incomplete record")
			}
			assertStoreFailure(t, err, 3, errStoredAccountIncomplete{})
		})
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
	svc.setCredentialStore(storeWithFixtureAccount(t))

	if _, err := svc.EnrollBMC(context.Background(), &platformv1.BMCEnrollRequest{ProfileId: 6}); err != nil {
		t.Fatalf("EnrollBMC: %v", err)
	}
	assertAccount(t, enroller.calls().lastBMCCfg, credFixtureStoredUser, credFixtureStoredPassword)

	if _, err := svc.RestoreFactoryCert(context.Background(), &platformv1.BMCRestoreRequest{ProfileId: 6}); err != nil {
		t.Fatalf("RestoreFactoryCert: %v", err)
	}
	assertAccount(t, restorer.calls().lastBMCCfg, credFixtureStoredUser, credFixtureStoredPassword)
}

// The text of a store's error, which a backend chooses, reaches neither the
// client nor the log; the error itself stays reachable for errors.Is.
func TestBMCGRPCEnrollBMC_StoreErrorTextIsNotExposed(t *testing.T) {
	fault := errors.New("backend refused record " + credFixtureStoredPassword)
	profiles := profileSvcWithBMCAccount(6)
	credStore := &failingCredStore{err: fault}

	_, err := newDeviceProfileStore(profiles, nil, credStore).Get(context.Background(), 6)
	assertStoreFailure(t, err, 6, fault)

	var logged bytes.Buffer
	enroller := &fakeBMCEnroller{enrollResult: goodEnrollResult()}
	svc := NewBMCGRPCService(&fakeBMCService{}, nil, slog.New(slog.NewTextHandler(&logged, nil)))
	svc.SetEnroller(enroller, profiles)
	svc.setCredentialStore(credStore)

	_, err = svc.EnrollBMC(context.Background(), &platformv1.BMCEnrollRequest{ProfileId: 6})
	if status.Code(err) != codes.Internal {
		t.Fatalf("code = %v, want Internal (err %v)", status.Code(err), err)
	}
	if logged.Len() == 0 {
		t.Error("the failed lookup was not logged")
	}
	for _, text := range []string{credFixtureStoredPassword, "backend refused record"} {
		if msg := status.Convert(err).Message(); strings.Contains(msg, text) {
			t.Errorf("status message holds the store's text: %q", msg)
		}
		if strings.Contains(logged.String(), text) {
			t.Errorf("log holds the store's text: %q", logged.String())
		}
	}
}

func TestBMCGRPCEnrollBMC_StoreErrorFails(t *testing.T) {
	enroller := &fakeBMCEnroller{enrollResult: goodEnrollResult()}
	svc := NewBMCGRPCService(&fakeBMCService{}, nil, slog.Default())
	svc.SetEnroller(enroller, profileSvcWithBMCAccount(6))
	svc.setCredentialStore(&failingCredStore{err: errors.New("secrets service unavailable")})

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
