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

package app

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	bmccredentials "github.com/jeremyhahn/go-trusted-platform/pkg/bmc/credentials"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenantbind"
)

const sharedBMCHost = "192.0.2.10"

func enrolledAt(id uint64, host string, port int) *entities.Device {
	return &entities.Device{ID: id, BMCEnrollment: &entities.BMCEnrollment{Host: host, Port: port}}
}

func bmcProfile(id uint64, host string, port int) *entities.DeviceProfile {
	return &entities.DeviceProfile{ID: id, Name: "bmc", BMC: &entities.BMCConfig{
		Address: host, Port: port, Protocol: entities.BMCProtocolRedfish,
		Username: "profile", Password: "profile-password",
	}}
}

func fixedControllers(devs []*entities.Device, profiles []*entities.DeviceProfile) bmcControllers {
	return bmcControllers{
		devices:  func(context.Context) ([]*entities.Device, error) { return devs, nil },
		profiles: func(context.Context) ([]*entities.DeviceProfile, error) { return profiles, nil },
	}
}

func assertCallerPrecondition(t *testing.T, err error) {
	t.Helper()
	var p interface {
		error
		BMCCallerPrecondition() bool
	}
	if !errors.As(err, &p) || !p.BMCCallerPrecondition() {
		t.Errorf("err = %v, want a caller precondition", err)
	}
}

func TestBMCControllers_EnrolledDevice(t *testing.T) {
	const host = sharedBMCHost
	alone := []*entities.DeviceProfile{nil, {ID: 9}, bmcProfile(1, host, 443), bmcProfile(2, "192.0.2.11", 8443)}
	shared := append([]*entities.DeviceProfile{bmcProfile(3, host, 8443)}, alone...)
	for name, tc := range map[string]struct {
		devs      []*entities.Device
		profiles  []*entities.DeviceProfile
		port      int
		want      uint64
		ambiguous bool
	}{
		"each port has its own device, 443":  {devs: []*entities.Device{enrolledAt(1, host, 8443), enrolledAt(2, host, 443)}, port: 443, want: 2},
		"each port has its own device, 8443": {devs: []*entities.Device{enrolledAt(2, host, 443), enrolledAt(1, host, 8443)}, port: 8443, want: 1},
		"only another port is enrolled":      {devs: []*entities.Device{enrolledAt(1, host, 8443)}, port: 443},
		"only another host is enrolled":      {devs: []*entities.Device{nil, {ID: 3}, enrolledAt(1, "192.0.2.11", 443)}, port: 443},
		"no port, one controller":            {devs: []*entities.Device{enrolledAt(1, host, 0)}, profiles: alone, port: 443, want: 1},
		"no port, shared host":               {devs: []*entities.Device{enrolledAt(1, host, 0)}, profiles: shared, port: 443, ambiguous: true},
		"no port, other controller":          {devs: []*entities.Device{enrolledAt(1, host, 0)}, profiles: shared, port: 8443, ambiguous: true},
		"no port, two devices":               {devs: []*entities.Device{enrolledAt(1, host, 0), enrolledAt(2, host, 0)}, profiles: alone, port: 443, ambiguous: true},
		"an exact match wins over no port":   {devs: []*entities.Device{enrolledAt(1, host, 0), enrolledAt(2, host, 8443)}, profiles: shared, port: 8443, want: 2},
	} {
		t.Run(name, func(t *testing.T) {
			dev, err := fixedControllers(tc.devs, tc.profiles).enrolledDevice(context.Background(), host, tc.port)
			var ambiguous errBMCDeviceAmbiguous
			if errors.As(err, &ambiguous) != tc.ambiguous || (err != nil && !tc.ambiguous) {
				t.Fatalf("err = %v, want ambiguous = %t", err, tc.ambiguous)
			}
			if tc.ambiguous {
				assertCallerPrecondition(t, err)
			}
			var got uint64
			if dev != nil {
				got = dev.ID
			}
			if got != tc.want {
				t.Errorf("device = %d, want %d", got, tc.want)
			}
		})
	}
}

// A listing that fails refuses the match and the account.
func TestBMCControllers_ListErrorsRefuse(t *testing.T) {
	ctx := context.Background()
	down := errors.New("store down")
	noProfiles := fixedControllers([]*entities.Device{enrolledAt(1, sharedBMCHost, 0)}, nil)
	noProfiles.profiles = func(context.Context) ([]*entities.DeviceProfile, error) { return nil, down }
	if dev, err := noProfiles.enrolledDevice(ctx, sharedBMCHost, 443); !errors.Is(err, down) || dev != nil {
		t.Errorf("enrolledDevice = %v, %v; want the profile error", dev, err)
	}
	if err := noProfiles.checkBareAccount(ctx, sharedBMCHost, nil); !errors.Is(err, down) {
		t.Errorf("checkBareAccount = %v, want the profile error", err)
	}
	noDevices := fixedControllers(nil, []*entities.DeviceProfile{bmcProfile(1, sharedBMCHost, 8443)})
	noDevices.devices = func(context.Context) ([]*entities.Device, error) { return nil, down }
	if err := noDevices.checkBareAccount(ctx, sharedBMCHost, nil); !errors.Is(err, down) {
		t.Errorf("checkBareAccount = %v, want the device error", err)
	}
}

// A device named by ID keeps its controller: another port at the same host
// is another controller, and a record without a port is settled by the name.
func TestResolveEnrollDevice_NamedDevicePort(t *testing.T) {
	devs := map[uint64]*entities.Device{1: enrolledAt(1, sharedBMCHost, 8443), 2: enrolledAt(2, sharedBMCHost, 0)}
	load := func(_ context.Context, id uint64) (*entities.Device, error) { return devs[id], nil }

	_, err := resolveEnrollDevice(context.Background(), load, bmcControllers{}, 1, sharedBMCHost, 443)
	var mismatch bmc.ErrEnrollDeviceHostMismatch
	if !errors.As(err, &mismatch) || mismatch.EnrolledHost != sharedBMCHost+":8443" || mismatch.Host != sharedBMCHost+":443" {
		t.Fatalf("err = %v, want ErrEnrollDeviceHostMismatch from port 8443 to 443", err)
	}
	for id, port := range map[uint64]int{1: 8443, 2: 8443} {
		dev, err := resolveEnrollDevice(context.Background(), load, bmcControllers{}, id, sharedBMCHost, port)
		if err != nil || dev.ID != id {
			t.Errorf("device %d: dev = %v, err = %v", id, dev, err)
		}
	}
}

// A web certificate replace whose enrollment is ambiguous is refused before
// the BMC changes, with or without DANE.
func TestBMCCertTrust_AmbiguousEnrollmentRefusedBeforeReplace(t *testing.T) {
	rec := &trustTestRecorder{}
	core := newTrustTestCore(rec, nil)
	core.controllers = fixedControllers(
		[]*entities.Device{enrolledAt(1, sharedBMCHost, 0)},
		[]*entities.DeviceProfile{bmcProfile(1, sharedBMCHost, 8443)})
	cfg := &bmc.Config{Address: sharedBMCHost, Port: 443}
	for _, dane := range []bool{true, false} {
		if !dane {
			core.prePublish = nil
		}
		err := core.BeforeReplace(context.Background(), 7, cfg, trustTestLeaf(t))
		if !errors.As(err, new(errBMCDeviceAmbiguous)) {
			t.Errorf("dane=%t: err = %v, want errBMCDeviceAmbiguous", dane, err)
		}
	}
	if len(rec.prePublished) != 0 {
		t.Errorf("pre-published = %v, want none", rec.prePublished)
	}
}

// lostCreateStore answers "not found" to the first Get, and Create finds the
// account winner that another writer stored in between.
type lostCreateStore struct {
	bmc.CredentialStore
	winner    *bmc.Credentials
	winnerErr error
	gets      int
}

func (s *lostCreateStore) Get(_ context.Context, name string) (*bmc.Credentials, error) {
	s.gets++
	if s.gets == 1 {
		return nil, bmc.ErrCredentialsNotFound{Name: name}
	}
	return s.winner, s.winnerErr
}

func (s *lostCreateStore) Create(_ context.Context, name string, _ *bmc.Credentials) error {
	return bmc.ErrCredentialsExist{Name: name}
}

func TestEnrollCredentials_CreateConflictChecksTheWinner(t *testing.T) {
	down := errors.New("store down")
	for name, tc := range map[string]struct {
		store   *lostCreateStore
		wantErr error
	}{
		"complete":     {store: &lostCreateStore{winner: bmc.NewCredentialsFromStrings("other", "other-password")}},
		"no password":  {store: &lostCreateStore{winner: &bmc.Credentials{Username: "other"}}, wantErr: errStoredAccountIncomplete{}},
		"no user name": {store: &lostCreateStore{winner: bmc.NewCredentialsFromStrings("", "other-password")}, wantErr: errStoredAccountIncomplete{}},
		"no record":    {store: &lostCreateStore{}, wantErr: errStoredAccountIncomplete{}},
		"unreadable":   {store: &lostCreateStore{winnerErr: down}, wantErr: down},
	} {
		t.Run(name, func(t *testing.T) {
			detail, err := enrollCredentials(context.Background(), "host", &enrollCore{credStore: tc.store, initialCreds: profileCreds()})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && detail != "already stored" {
				t.Errorf("detail = %q, want %q", detail, "already stored")
			}
			if tc.wantErr != nil && detail != "" {
				t.Errorf("detail = %q with an error, want none", detail)
			}
		})
	}
}

// sharedHostHarness is a platform with a profile for the controllers on 443
// and 8443 of sharedBMCHost and devices 1 and 2, not enrolled.
func sharedHostHarness(t *testing.T) *App {
	t.Helper()
	ctx := context.Background()
	a := newStoresHarness(t)
	a.trustResolver = &fakeResolver{}
	sr, err := a.ServiceRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for id, port := range map[uint64]int{11: 443, 12: 8443} {
		if err := sr.ProfileService().Save(ctx, bmcProfile(id, sharedBMCHost, port)); err != nil {
			t.Fatalf("save profile %d: %v", id, err)
		}
	}
	for _, id := range []uint64{1, 2} {
		if err := a.saveDeviceForEnroll(ctx, &entities.Device{ID: id}); err != nil {
			t.Fatalf("save device %d: %v", id, err)
		}
	}
	return a
}

func enrollShared(a *App, port int, deviceID uint64) error {
	off := false
	_, err := a.EnrollBMC(context.Background(), 99, &bmc.Config{
		Address: sharedBMCHost, Port: port, Protocol: bmc.ProtocolRedfish,
		Username: accountOf(port), Password: enrollTestPassword,
	}, &BMCEnrollOptions{DeviceID: deviceID, DNSRegister: &off, DANEPublish: &off})
	return err
}

func accountOf(port int) string { return "admin@" + bmc.CredentialName(sharedBMCHost, port) }

func assertAccount(t *testing.T, store bmc.CredentialStore, port int) {
	t.Helper()
	creds, err := store.Get(context.Background(), bmc.CredentialName(sharedBMCHost, port))
	if err != nil {
		t.Errorf("port %d: Get: %v", port, err)
		return
	}
	defer creds.Destroy()
	if creds.Username != accountOf(port) {
		t.Errorf("port %d: account = %q, want %q", port, creds.Username, accountOf(port))
	}
}

// Two controllers at one address have a device each. Enrolling, enrolling
// again without naming the device, the restore lookup and the renewal's DNS
// name each reach the device of their own controller.
func TestEnrollBMC_DevicePerController(t *testing.T) {
	ctx := context.Background()
	a := sharedHostHarness(t)
	devices := map[int]uint64{8443: 1, 443: 2}
	for _, port := range []int{8443, 443} {
		if err := enrollShared(a, port, devices[port]); err != nil {
			t.Fatalf("enroll port %d: %v", port, err)
		}
	}
	for port, id := range devices {
		if err := enrollShared(a, port, 0); err != nil {
			t.Fatalf("enroll port %d again: %v", port, err)
		}
		dev, err := a.loadDeviceForEnroll(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if e := dev.BMCEnrollment; e == nil || e.Host != sharedBMCHost || e.Port != port {
			t.Fatalf("device %d enrollment = %+v, want port %d", id, e, port)
		}
		dev.BMCEnrollment.DNSName = accountOf(port) + "."
		if err := a.saveDeviceForEnroll(ctx, dev); err != nil {
			t.Fatal(err)
		}
		restored, err := restoreDeviceForHost(a.bmcControllers(), sharedBMCHost, port)(ctx, 99)
		if err != nil || restored.ID != id {
			t.Errorf("port %d: restore device = %v, %v; want %d", port, restored, err, id)
		}
		if got := a.buildBMCDNSNameLoader(sharedBMCHost, port)(ctx); got != accountOf(port) {
			t.Errorf("port %d: DNS name = %q, want %q", port, got, accountOf(port))
		}
		assertAccount(t, a.BMCCredentialStore(), port)
	}
	if got := a.buildBMCDNSNameLoader(sharedBMCHost, 8444)(ctx); got != "" {
		t.Errorf("DNS name of a controller that is not enrolled = %q, want none", got)
	}
}

// Redfish on TCP port 623 is another controller than the one on 443: each
// enrollment stores the account of its own under a name of its own, and
// Redfish on 623 is not the IPMI service that shares the account of 443.
func TestEnrollBMC_RedfishOnTheIPMIPortHasItsOwnAccount(t *testing.T) {
	ctx := context.Background()
	a := sharedHostHarness(t)
	sr, err := a.ServiceRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := sr.ProfileService().Save(ctx, bmcProfile(13, sharedBMCHost, 623)); err != nil {
		t.Fatal(err)
	}
	off := false
	for port, device := range map[int]uint64{443: 1, 623: 2} {
		_, err := a.EnrollBMC(ctx, 99, &bmc.Config{
			Address: sharedBMCHost, Port: port, Protocol: bmc.ProtocolRedfish,
			Username: fmt.Sprintf("admin-of-%d", port), Password: enrollTestPassword,
		}, &BMCEnrollOptions{DeviceID: device, DNSRegister: &off, DANEPublish: &off})
		if err != nil {
			t.Fatalf("enroll port %d: %v", port, err)
		}
	}
	for name, want := range map[string]string{sharedBMCHost: "admin-of-443", sharedBMCHost + ":623": "admin-of-623"} {
		creds, err := a.BMCCredentialStore().Get(ctx, name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if creds.Username != want {
			t.Errorf("%s: account = %q, want %q", name, creds.Username, want)
		}
		creds.Destroy()
	}
}

// An account under the bare address can be the one of Redfish on 623 as well
// as the one of 443, so neither gets it. IPMI on 623 is the controller on 443.
func TestBMCControllers_RedfishOnTheIPMIPortSharesTheHost(t *testing.T) {
	ctx := context.Background()
	redfish := fixedControllers(nil, []*entities.DeviceProfile{bmcProfile(1, sharedBMCHost, 443), bmcProfile(2, sharedBMCHost, 623)})
	if err := redfish.checkBareAccount(ctx, sharedBMCHost, nil); !errors.As(err, new(errBMCAccountOwnerUnknown)) {
		t.Errorf("Redfish on 443 and 623: err = %v, want errBMCAccountOwnerUnknown", err)
	}
	ipmi := fixedControllers(nil, []*entities.DeviceProfile{bmcProfile(1, sharedBMCHost, 443), ipmiProfile(2, sharedBMCHost)})
	if err := ipmi.checkBareAccount(ctx, sharedBMCHost, nil); err != nil {
		t.Errorf("Redfish on 443 and IPMI: %v", err)
	}
}

// Before the upgrade the controller on 8443 stored its account under the
// bare address and its device recorded no port. Neither controller gets that
// account, and nothing is enrolled, until the operator deletes the account
// and enrolls both controllers with their devices named.
func TestBMCCredentialStore_AccountStoredBeforeTheUpgrade(t *testing.T) {
	ctx := context.Background()
	a := sharedHostHarness(t)
	if err := a.saveDeviceForEnroll(ctx, enrolledAt(1, sharedBMCHost, 0)); err != nil {
		t.Fatal(err)
	}
	raw, err := bmccredentials.NewQuicBaaSStore(a.Secrets())
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Create(tenantbind.System(ctx), sharedBMCHost, bmc.NewCredentialsFromStrings(accountOf(8443), "old")); err != nil {
		t.Fatal(err)
	}
	store := a.BMCCredentialStore()

	for port, id := range map[int]uint64{8443: 1, 443: 2} {
		creds, err := store.Get(ctx, bmc.CredentialName(sharedBMCHost, port))
		if creds != nil || !errors.As(err, new(errBMCAccountOwnerUnknown)) {
			t.Errorf("port %d: Get = %v, %v; want errBMCAccountOwnerUnknown", port, creds, err)
		}
		assertCallerPrecondition(t, err)
		if err := enrollShared(a, port, id); !errors.As(err, new(errBMCAccountOwnerUnknown)) {
			t.Errorf("port %d: enroll = %v, want errBMCAccountOwnerUnknown", port, err)
		}
		if dev, err := a.loadDeviceForEnroll(ctx, id); err != nil || (dev.BMCEnrollment != nil && dev.BMCEnrollment.Port != 0) {
			t.Errorf("device %d = %+v, %v; want no port recorded by a refused enrollment", id, dev, err)
		}
	}

	// The procedure of docs/bmc/user.md.
	if err := a.QuicBaaSSDKClient().Security().Secrets().Delete(tenantbind.System(ctx), bmc.CredentialPath(sharedBMCHost)); err != nil {
		t.Fatalf("delete the old account as `platformctl kms secrets delete` does: %v", err)
	}
	for _, step := range []struct {
		port int
		id   uint64
	}{{443, 2}, {8443, 1}} {
		if err := enrollShared(a, step.port, step.id); err != nil {
			t.Fatalf("enroll port %d after the delete: %v", step.port, err)
		}
	}
	assertAccount(t, store, 443)
	assertAccount(t, store, 8443)
}

// An enrollment whose credentials step was skipped records the port of its
// controller and stores no account. The account that the other controller
// stored under the bare address before is released to neither.
func TestBMCCredentialStore_SkippedCredentialStepReleasesNothing(t *testing.T) {
	ctx := context.Background()
	a := sharedHostHarness(t)
	raw, err := bmccredentials.NewQuicBaaSStore(a.Secrets())
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Create(tenantbind.System(ctx), sharedBMCHost, bmc.NewCredentialsFromStrings(accountOf(8443), "old")); err != nil {
		t.Fatal(err)
	}
	result, err := runEnrollCore(ctx, 2, sharedBMCHost, sharedBMCHost+":443", "", enrollmentFlags{}, &enrollCore{
		resolver:     &fakeResolver{},
		deviceLoader: a.loadDeviceForEnroll,
		deviceSaver:  a.saveDeviceForEnroll,
	})
	if err != nil {
		t.Fatalf("enroll without a credential store: %v", err)
	}
	for _, step := range result.Steps {
		if step.Name == "credentials" && step.Detail != "skipped (no credential store available)" {
			t.Fatalf("credentials step = %+v, want it skipped", step)
		}
	}
	dev, err := a.loadDeviceForEnroll(ctx, 2)
	if err != nil || dev.BMCEnrollment == nil || dev.BMCEnrollment.Port != 443 {
		t.Fatalf("device = %+v, %v; want port 443 recorded", dev, err)
	}
	for _, port := range []int{443, 8443} {
		creds, err := a.BMCCredentialStore().Get(ctx, bmc.CredentialName(sharedBMCHost, port))
		if creds != nil || !errors.As(err, new(errBMCAccountOwnerUnknown)) {
			t.Errorf("port %d: Get = %v, %v; want errBMCAccountOwnerUnknown", port, creds, err)
		}
	}
}

// The owner recorded with an account settles it: a power-status poll reads
// the account and lists no profile and no device. An account recorded for
// another controller is refused.
func TestBMCCredentialStore_RecordedOwnerListsNothing(t *testing.T) {
	ctx := context.Background()
	a := sharedHostHarness(t)
	for port, id := range map[int]uint64{8443: 1, 443: 2} {
		if err := enrollShared(a, port, id); err != nil {
			t.Fatalf("enroll port %d: %v", port, err)
		}
	}
	store, ok := a.BMCCredentialStore().(*ownedCredentialStore)
	if !ok {
		t.Fatal("the platform's store does not check the owner")
	}
	lists := 0
	devices, profiles := store.controllers.devices, store.controllers.profiles
	store.controllers = bmcControllers{
		devices: func(ctx context.Context) ([]*entities.Device, error) { lists++; return devices(ctx) },
		profiles: func(ctx context.Context) ([]*entities.DeviceProfile, error) {
			lists++
			return profiles(ctx)
		},
	}
	assertAccount(t, store, 443)
	assertAccount(t, store, 8443)
	if _, err := store.Get(ctx, bmc.CredentialName(sharedBMCHost, 8444)); !errors.As(err, new(bmc.ErrCredentialsNotFound)) {
		t.Errorf("a controller without an account: err = %v, want ErrCredentialsNotFound", err)
	}
	if lists != 0 {
		t.Errorf("the reads listed records %d times, want 0", lists)
	}

	other := bmc.NewCredentialsFromStrings(accountOf(8443), "old")
	other.Controller = sharedBMCHost + ":8443"
	defer other.Destroy()
	err := fixedControllers(nil, nil).checkBareAccount(ctx, sharedBMCHost, other)
	if !errors.As(err, new(errBMCAccountOwnerUnknown)) {
		t.Errorf("an account of 8443: err = %v, want errBMCAccountOwnerUnknown", err)
	}
}

// An enrollment on another port puts another controller at the address, also
// when its profile is gone.
func TestBMCControllers_EnrollmentOnAnotherPortSharesTheHost(t *testing.T) {
	controllers := fixedControllers([]*entities.Device{nil, {ID: 3}, enrolledAt(1, sharedBMCHost, 8443)}, nil)
	if err := controllers.checkBareAccount(context.Background(), sharedBMCHost, nil); !errors.As(err, new(errBMCAccountOwnerUnknown)) {
		t.Errorf("err = %v, want errBMCAccountOwnerUnknown", err)
	}
}

// ipmiProfile is a profile of the IPMI service on UDP port 623 of host.
func ipmiProfile(id uint64, host string) *entities.DeviceProfile {
	p := bmcProfile(id, host, 623)
	p.BMC.Protocol = entities.BMCProtocolIPMI
	return p
}

// An address with one controller needs no upgrade step: the account stored
// under it stays in use.
func TestBMCCredentialStore_OneControllerKeepsItsAccount(t *testing.T) {
	ctx := context.Background()
	inner := newFakeCredStore()
	if err := inner.Put(ctx, sharedBMCHost, bmc.NewCredentialsFromStrings(accountOf(443), "old")); err != nil {
		t.Fatal(err)
	}
	store := &ownedCredentialStore{CredentialStore: inner, controllers: fixedControllers(
		[]*entities.Device{enrolledAt(1, sharedBMCHost, 0)},
		[]*entities.DeviceProfile{bmcProfile(1, sharedBMCHost, 443), ipmiProfile(2, sharedBMCHost)})}
	assertAccount(t, store, 443)
	assertAccount(t, store, 623)
}

// countingControllers is fixedControllers that counts its listings.
func countingControllers(lists *atomic.Int64, devs []*entities.Device, profiles *[]*entities.DeviceProfile) bmcControllers {
	return bmcControllers{
		devices: func(context.Context) ([]*entities.Device, error) { lists.Add(1); return devs, nil },
		profiles: func(context.Context) ([]*entities.DeviceProfile, error) {
			lists.Add(1)
			return *profiles, nil
		},
	}
}

// Polls that read an account stored without its owner list the devices and
// the profiles once, for the first poll. Another account under the address is
// checked again.
func TestBMCCredentialStore_LegacyAccountIsCheckedOnce(t *testing.T) {
	ctx := context.Background()
	const checked = 2 // one listing of the devices, one of the profiles
	inner := newFakeCredStore()
	put := func(user, password string) {
		t.Helper()
		if err := inner.Put(ctx, sharedBMCHost, bmc.NewCredentialsFromStrings(user, password)); err != nil {
			t.Fatal(err)
		}
	}
	put("admin", "old")
	var lists atomic.Int64
	profiles := []*entities.DeviceProfile{bmcProfile(1, sharedBMCHost, 443)}
	store := &ownedCredentialStore{CredentialStore: inner, controllers: countingControllers(&lists,
		[]*entities.Device{enrolledAt(1, sharedBMCHost, 0)}, &profiles)}
	poll := func(wantLists int64) {
		t.Helper()
		lists.Store(0)
		for range 3 {
			creds, err := store.Get(ctx, sharedBMCHost)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			creds.Destroy()
			// A controller without an account asks who owns the bare one.
			if _, err := store.Get(ctx, sharedBMCHost+":8443"); !errors.As(err, new(bmc.ErrCredentialsNotFound)) {
				t.Fatalf("Get of a controller without an account: err = %v, want ErrCredentialsNotFound", err)
			}
		}
		if got := lists.Load(); got != wantLists {
			t.Errorf("listings = %d, want %d", got, wantLists)
		}
	}
	poll(checked)
	poll(0)
	for _, changed := range [][2]string{{"admin", "new"}, {"admi", "nnew"}} {
		put(changed[0], changed[1])
		poll(checked)
	}

	// Another account under the address after a second controller came is
	// refused, and the refusal ends when that controller is gone.
	put("admin", "third")
	profiles = append(profiles, bmcProfile(2, sharedBMCHost, 8443))
	for range 2 {
		if creds, err := store.Get(ctx, sharedBMCHost); creds != nil || !errors.As(err, new(errBMCAccountOwnerUnknown)) {
			t.Fatalf("Get = %v, %v; want errBMCAccountOwnerUnknown", creds, err)
		}
	}
	profiles = profiles[:1]
	poll(checked)
}

// Concurrent polls of an account stored without its owner each get it.
func TestBMCCredentialStore_LegacyAccountConcurrentPolls(t *testing.T) {
	ctx := context.Background()
	inner := newFakeCredStore()
	if err := inner.Put(ctx, sharedBMCHost, bmc.NewCredentialsFromStrings(accountOf(443), "old")); err != nil {
		t.Fatal(err)
	}
	store := &ownedCredentialStore{CredentialStore: inner.inner, controllers: fixedControllers(nil, nil)}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { assertAccount(t, store, 443) })
	}
	wg.Wait()
}

// An account whose password cannot be read is never taken for a checked one.
func TestAccountFingerprint_Unreadable(t *testing.T) {
	destroyed := bmc.NewCredentialsFromStrings("admin", "password")
	destroyed.Destroy()
	owned := bmc.NewCredentialsFromStrings("admin", "password")
	owned.Controller = sharedBMCHost + ":443"
	defer owned.Destroy()
	for name, creds := range map[string]*bmc.Credentials{
		"none": nil, "no password": {Username: "admin"}, "destroyed": destroyed, "owner recorded": owned,
	} {
		if _, ok := accountFingerprint(creds); ok {
			t.Errorf("%s: a fingerprint was given", name)
		}
	}
}

// A store that cannot be read is reported as such, for the controller's own
// account and for the one under the bare address.
func TestBMCCredentialStore_ReadErrors(t *testing.T) {
	inner := newFakeCredStore()
	inner.getErr = errors.New("store down")
	store := &ownedCredentialStore{CredentialStore: inner, controllers: fixedControllers(nil, nil)}
	for _, port := range []int{443, 8443} {
		if _, err := store.Get(context.Background(), bmc.CredentialName(sharedBMCHost, port)); !errors.Is(err, inner.getErr) {
			t.Errorf("port %d: err = %v, want the store's", port, err)
		}
	}
}
