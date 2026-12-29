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

package device

import (
	"cmp"
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	sdkservice "github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// TestProfileService_FindBoundProfile proves that only the EK key binds: of two
// devices of one model, the profile bound to the first never reaches the
// second, by match rule or by an EK certificate with the same serial.
func TestProfileService_FindBoundProfile(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testServiceDatastore(t))
	require.NoError(t, err)
	ek := newEKCertForTest(t, 7001)
	sameSerial := newEKCertForTest(t, 7001)
	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 1, Name: "bound", Role: entities.DeviceRoleWorker,
		MatchRules: &entities.ProfileMatchRules{Model: "X10", SerialPrefix: "node-"}}))
	require.NoError(t, service.AssignToDeviceWithEK(ctx, 1, "7001", "", ek))

	owner := &entities.Device{ID: 11, Serial: "node-1", Model: "X10", EKCert: ek}
	profile, err := service.FindBoundProfile(ctx, owner)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), profile.ID)

	for name, ekCert := range map[string]string{
		"another EK":                    newEKCertForTest(t, 7002),
		"another EK of the same serial": sameSerial,
		"no EK":                         "",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := service.FindBoundProfile(ctx, &entities.Device{ID: 12, Serial: "node-2", Model: "X10", EKCert: ekCert})
			var unbound ErrNoProfileForDevice
			require.ErrorAs(t, err, &unbound)
			assert.Equal(t, "node-2", unbound.Serial)
		})
	}

	t.Run("the profile the enrollment recorded is served, else several are refused", func(t *testing.T) {
		require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 2, Name: "later", Role: entities.DeviceRoleWorker,
			EKCert: ek, Assigned: true, AssignedAt: time.Now().Add(time.Hour)}))
		require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 3, Name: "seeded", Role: entities.DeviceRoleWorker, EKCert: ek}))
		enrolled := *owner
		enrolled.ProfileID = 2
		profile, err := service.FindBoundProfile(ctx, &enrolled)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), profile.ID)

		_, err = service.FindBoundProfile(ctx, owner)
		var ambiguous ambiguousProfileError
		require.ErrorAs(t, err, &ambiguous)
		assert.ElementsMatch(t, []uint64{1, 2, 3}, ambiguous.ProfileIDs)
	})
	t.Run("a recorded EK certificate that does not parse is a fault", func(t *testing.T) {
		_, err := service.FindBoundProfile(ctx, &entities.Device{ID: 13, EKCert: "not a certificate"})
		require.ErrorIs(t, err, entities.ErrEKCertNotPEM{})
	})
	t.Run("a store that cannot be read is a fault", func(t *testing.T) {
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		_, err := service.FindBoundProfile(stopped, owner)
		require.ErrorIs(t, err, context.Canceled)
	})
	_, err = service.FindBoundProfile(ctx, nil)
	require.ErrorIs(t, err, ErrDeviceRequired{})
}

// TestProfileService_FindBoundProfile_ServesTheVerifiedProfile proves that
// the profile verified at enrollment is served whichever of two with one key
// was assigned last, and that the pick is not guessed once it is gone.
func TestProfileService_FindBoundProfile_ServesTheVerifiedProfile(t *testing.T) {
	ctx := context.Background()
	for name, order := range map[string][]uint64{"assigned first": {1, 2}, "assigned last": {2, 1}} {
		t.Run(name, func(t *testing.T) {
			ds := testServiceDatastore(t)
			service, err := NewProfileService(ds)
			require.NoError(t, err)
			devices, err := NewService(ds)
			require.NoError(t, err)
			ek := newEKCertForTest(t, 7501)
			for _, id := range order {
				require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: id, Name: "p" + strconv.FormatUint(id, 10), Role: entities.DeviceRoleWorker}))
				require.NoError(t, service.AssignToDeviceWithEK(ctx, id, "7501", "", ek))
				time.Sleep(time.Millisecond)
			}

			reg := Registration{Serial: "node-75", EKCertPEM: ek, ProfileID: 1}
			_, err = Register(ctx, devices, reg, time.Now())
			require.NoError(t, err)
			requireServed := func() {
				t.Helper()
				dev, err := devices.FindBySerial(ctx, "node-75")
				require.NoError(t, err)
				profile, err := service.FindBoundProfile(ctx, dev)
				require.NoError(t, err)
				assert.Equal(t, uint64(1), profile.ID)
			}
			requireServed()

			// Neither an operator's edit nor an enrollment that verified no
			// profile forgets the recorded one.
			dev, err := devices.FindBySerial(ctx, "node-75")
			require.NoError(t, err)
			require.NoError(t, devices.Update(ctx, &entities.Device{ID: dev.ID, Model: "edited"}))
			requireServed()
			reg.ProfileID = 0
			_, err = Register(ctx, devices, reg, time.Now())
			require.NoError(t, err)
			requireServed()

			_, err = service.FindBoundProfile(ctx, &entities.Device{ID: 76, Serial: "old", EKCert: ek})
			require.ErrorAs(t, err, new(ambiguousProfileError))

			// The recorded profile left the device: the other holder of the key
			// does not take its place, whether the record was unassigned or is
			// missing. It is bound to a device that records no profile.
			require.NoError(t, service.UnassignFromDevice(ctx, 1))
			for _, recorded := range []uint64{1, 99} {
				_, err := service.FindBoundProfile(ctx, &entities.Device{ID: 75, EKCert: ek, ProfileID: recorded})
				require.ErrorAs(t, err, new(ErrNoProfileForDevice))
			}
			profile, err := service.FindBoundProfile(ctx, &entities.Device{ID: 75, EKCert: ek})
			require.NoError(t, err)
			assert.Equal(t, uint64(2), profile.ID)
		})
	}
}

// passCountingProfiles counts the passes over the profile collection.
type passCountingProfiles struct {
	dao.DeviceProfileDAO
	passes int
}

func (p *passCountingProfiles) Page(ctx context.Context, query datastore.PageQuery) (datastore.PageResult[*entities.DeviceProfile], error) {
	p.passes++
	return p.DeviceProfileDAO.Page(ctx, query)
}

func (p *passCountingProfiles) ForEachPage(ctx context.Context, query datastore.PageQuery, fn datastore.PagerFunc[*entities.DeviceProfile]) error {
	p.passes++
	return p.DeviceProfileDAO.ForEachPage(ctx, query, fn)
}

// TestProfileService_FindBoundProfile_ReadsTheRecordedProfileByID proves that
// a device with a recorded profile costs no pass over the collection, and that
// the read by ID still compares the key.
func TestProfileService_FindBoundProfile_ReadsTheRecordedProfileByID(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testServiceDatastore(t))
	require.NoError(t, err)
	counting := &passCountingProfiles{DeviceProfileDAO: service.profileDAO}
	service.profileDAO = counting
	ek := newEKCertForTest(t, 7601)
	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 1, Name: "bound", Role: entities.DeviceRoleWorker, EKCert: ek}))

	counting.passes = 0
	profile, err := service.FindBoundProfile(ctx, &entities.Device{ID: 76, EKCert: ek, ProfileID: 1})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), profile.ID)
	assert.Zero(t, counting.passes, "passes for a recorded profile")

	profile, err = service.FindBoundProfile(ctx, &entities.Device{ID: 76, EKCert: ek})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), profile.ID)
	assert.Equal(t, 1, counting.passes, "passes without a recorded profile")

	_, err = service.FindBoundProfile(ctx, &entities.Device{ID: 77, EKCert: newEKCertForTest(t, 7601), ProfileID: 1})
	require.ErrorAs(t, err, new(ErrNoProfileForDevice))
}

// listCountingStorage counts the reads of a collection at the storage backend.
type listCountingStorage struct {
	*quicbaas.MockStorage
	lists int
}

func (s *listCountingStorage) List(ctx context.Context, entityType string, pageSize uint64, pageToken string, shardID uint64) ([]*sdkservice.Entity, string, error) {
	s.lists++
	return s.MockStorage.List(ctx, entityType, pageSize, pageToken, shardID)
}

// TestFindBoundProfile_ReadsTheStoreOnce proves that the search among all
// profiles reads each of them once from the storage backend, however many there
// are, and still sees the last one. The search for an IDevID uses the same pass.
func TestFindBoundProfile_ReadsTheStoreOnce(t *testing.T) {
	ctx := context.Background()
	storage := &listCountingStorage{MockStorage: quicbaas.NewMockStorage()}
	require.NoError(t, storage.Start(ctx))
	ds := NewDatastore(storage, logging.DefaultLogger())
	profiles, err := NewProfileService(ds)
	require.NoError(t, err)
	devices, err := NewService(ds)
	require.NoError(t, err)
	// More than two of the 1,000-record pages the storage backend is read in,
	// and as many of the passes' own pages.
	const count, backendPages = 2500, 3
	ek := newEKCertForTest(t, 7901)
	for id := uint64(1); id < count; id++ {
		require.NoError(t, profiles.profileDAO.Save(ctx, &entities.DeviceProfile{ID: id, Name: "p" + strconv.FormatUint(id, 10)}))
		require.NoError(t, devices.deviceDAO.Save(ctx, &entities.Device{ID: id, Serial: "sn-" + strconv.FormatUint(id, 10)}))
	}
	require.NoError(t, profiles.profileDAO.Save(ctx, &entities.DeviceProfile{ID: count, Name: "last", EKCert: ek}))
	require.NoError(t, devices.deviceDAO.Save(ctx, &entities.Device{ID: count, Serial: "sn-last", IDevIDCert: ek}))

	storage.lists = 0
	profile, err := profiles.FindBoundProfile(ctx, &entities.Device{ID: 79, EKCert: ek})
	require.NoError(t, err)
	assert.Equal(t, uint64(count), profile.ID)
	assert.Equal(t, backendPages, storage.lists, "reads of the profiles")

	leaf, err := entities.ParseEKCertPEM(ek)
	require.NoError(t, err)
	storage.lists = 0
	dev, err := devices.ResolveIDevID(ctx, "", leaf)
	require.NoError(t, err)
	assert.Equal(t, uint64(count), dev.ID)
	assert.Equal(t, backendPages, storage.lists, "reads of the devices")
}

// TestProfileService_ReassignmentMovesTheConfiguration proves that a profile
// moved to device B by its EK serial leaves device A at once, and that nobody
// has it until B's certificate is recorded.
func TestProfileService_ReassignmentMovesTheConfiguration(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testServiceDatastore(t))
	require.NoError(t, err)
	ekA, ekB := newEKCertForTest(t, 7301), newEKCertForTest(t, 7302)
	a := &entities.Device{ID: 31, Serial: "node-a", EKCert: ekA}
	b := &entities.Device{ID: 32, Serial: "node-b", EKCert: ekB}
	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 1, Name: "moving", Role: entities.DeviceRoleWorker}))
	requireBound := func(dev *entities.Device) {
		t.Helper()
		profile, err := service.FindBoundProfile(ctx, dev)
		require.NoError(t, err)
		assert.Equal(t, uint64(1), profile.ID)
	}
	requireUnbound := func(dev *entities.Device) {
		t.Helper()
		_, err := service.FindBoundProfile(ctx, dev)
		require.ErrorAs(t, err, new(ErrNoProfileForDevice))
	}

	require.NoError(t, service.AssignToDeviceWithEK(ctx, 1, "7301", "", ekA))
	require.NoError(t, service.AssignToDeviceWithEK(ctx, 1, "7301", "52:54:00:00:73:01", ""))
	requireBound(a)

	require.NoError(t, service.AssignToDeviceWithEK(ctx, 1, "7302", "", ""))
	requireUnbound(a)
	requireUnbound(b)
	stored, err := service.Get(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, "7302", stored.EKSerial, "the assignment by serial stands")
	assert.True(t, stored.Assigned)

	require.NoError(t, service.AssignToDeviceWithEK(ctx, 1, "7302", "", ekB))
	requireBound(b)
	requireUnbound(a)
}

// TestProfileService_AssignByMACAlone proves which stored EK certificate an
// assignment that names only a MAC address keeps.
func TestProfileService_AssignByMACAlone(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testServiceDatastore(t))
	require.NoError(t, err)
	ek := newEKCertForTest(t, 7401)
	rule := &entities.ProfileMatchRules{MACPrefix: "52:54:00:00:74:01"}
	shared := &entities.ProfileMatchRules{MACPrefix: "52:54:00"}
	for i, tc := range []struct {
		name, stored string
		rules        *entities.ProfileMatchRules
		mac          string
		keeps        bool
	}{
		{"no recorded address", "", nil, "52:54:00:00:74:01", false},
		{"no recorded address, inside the MAC rule", "", rule, "52-54-00-00-74-01", false},
		{"no recorded address, inside a rule two devices share", "", shared, "52:54:00:00:74:02", false},
		{"another address inside a rule two devices share", "52:54:00:00:74:01", shared, "52:54:00:00:74:02", false},
		{"first address outside the MAC rule", "", rule, "52:54:00:00:74:02", false},
		{"the same address in another spelling", "52:54:00:aa:74:01", nil, "52-54-00-AA-74-01", true},
		{"the same address without separators", "52:54:00:aa:74:01", nil, "525400AA7401", true},
		{"the same partial address", "52:54:00", nil, "52:54:00", false},
		{"the same partial address without separators", "525400", nil, "525400", false},
		{"the same address with a digit missing", "52:54:00:aa:74:1", nil, "52:54:00:aa:74:1", false},
		{"the same text that is no address", "node-1", nil, "node-1", false},
		{"the zero address", "00:00:00:00:00:00", nil, "00:00:00:00:00:00", false},
		{"the broadcast address", "ff:ff:ff:ff:ff:ff", nil, "ff:ff:ff:ff:ff:ff", false},
		{"another address", "52:54:00:00:74:01", nil, "52:54:00:00:74:02", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uint64(i + 1)
			require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: id, Name: tc.name, Role: entities.DeviceRoleWorker,
				MACAddress: tc.stored, MatchRules: tc.rules, EKCert: ek}))
			require.NoError(t, service.AssignToDeviceWithEK(ctx, id, "", tc.mac, ""))
			stored, err := service.Get(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, tc.mac, stored.MACAddress)
			assert.Equal(t, tc.keeps, stored.EKCert == ek)
			assert.Equal(t, tc.keeps, stored.EKCert != "")
		})
	}
}

// TestProfileService_UpdateChangesTheBinding proves that an edit of a profile
// keeps the stored EK certificate only for the device it belongs to: when the
// edit sends the whole record back, as a gRPC client may, and when it carries
// only the fields its request supplied, as the REST and MCP handlers send it.
func TestProfileService_UpdateChangesTheBinding(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testServiceDatastore(t))
	require.NoError(t, err)
	ekA, ekB := newEKCertForTest(t, 7801), newEKCertForTest(t, 7802)
	const macA, macB = "52:54:00:aa:78:01", "52:54:00:aa:78:02"
	for i, tc := range []struct {
		name        string
		serial, mac string
		edit        func(p *entities.DeviceProfile)
		want        string
	}{
		{"another serial alone", "7801", "", func(p *entities.DeviceProfile) { p.EKSerial = "7802" }, ""},
		{"another serial, address kept", "7801", macA, func(p *entities.DeviceProfile) { p.EKSerial = "7802" }, ""},
		{"another serial, the certificate with other white space", "7801", "", func(p *entities.DeviceProfile) {
			p.EKSerial = "7802"
			p.EKCert += "\n\n"
		}, ""},
		{"another address alone", "", macA, func(p *entities.DeviceProfile) { p.MACAddress = macB }, ""},
		{"a first address without a serial", "", "", func(p *entities.DeviceProfile) { p.MACAddress = macB }, ""},
		{"another serial with its own certificate", "7801", "", func(p *entities.DeviceProfile) { p.EKSerial, p.EKCert = "7802", ekB }, ekB},
		{"another address, the certificate's serial stored", "7801", macA, func(p *entities.DeviceProfile) { p.MACAddress = macB }, ""},
		{"a first address, the certificate's serial stored", "7801", "", func(p *entities.DeviceProfile) { p.MACAddress = macB }, ""},
		{"another address with the certificate's own serial", "", macA, func(p *entities.DeviceProfile) { p.EKSerial, p.MACAddress = "7801", macB }, ekA},
		{"the certificate's own serial, recorded late", "", "", func(p *entities.DeviceProfile) { p.EKSerial = "7801" }, ekA},
		{"serial omitted", "7801", macA, func(p *entities.DeviceProfile) { p.EKSerial = "" }, ekA},
		{"address omitted", "7801", macA, func(p *entities.DeviceProfile) { p.MACAddress = "" }, ekA},
		{"the address in another spelling", "", macA, func(p *entities.DeviceProfile) { p.MACAddress = "52-54-00-AA-78-01" }, ekA},
		{"a serial that is not the certificate's, unchanged", "other", "", func(p *entities.DeviceProfile) { p.Name = "renamed" }, ekA},
		{"neither serial nor address", "", "", func(p *entities.DeviceProfile) { p.Name = "renamed" }, ekA},
	} {
		for form, supplied := range map[string]bool{"whole record": false, "supplied fields": true} {
			t.Run(tc.name+", "+form, func(t *testing.T) {
				id := uint64(i + 1)
				require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: id, Name: tc.name, Role: entities.DeviceRoleWorker,
					EKSerial: tc.serial, MACAddress: tc.mac, EKCert: ekA}))
				edited, err := service.Get(ctx, id)
				require.NoError(t, err)
				tc.edit(edited)
				wantSerial, wantMAC := cmp.Or(edited.EKSerial, tc.serial), cmp.Or(edited.MACAddress, tc.mac)
				if supplied {
					omitUnchangedBinding(edited, tc.serial, tc.mac, ekA)
				}
				require.NoError(t, service.Update(ctx, edited))
				stored, err := service.Get(ctx, id)
				require.NoError(t, err)
				assert.True(t, tc.want == stored.EKCert, "stored certificate: %q", stored.EKCert)
				assert.Equal(t, wantSerial, stored.EKSerial)
				assert.Equal(t, wantMAC, stored.MACAddress)
				assert.Equal(t, stored.EKCert, edited.EKCert, "the caller answers with the stored certificate")
			})
		}
	}
}

// omitUnchangedBinding empties the binding fields that an edit did not change,
// as a handler does for the fields its request leaves out.
func omitUnchangedBinding(edited *entities.DeviceProfile, serial, mac, ekCert string) {
	if edited.EKSerial == serial {
		edited.EKSerial = ""
	}
	if edited.MACAddress == mac {
		edited.MACAddress = ""
	}
	if edited.EKCert == ekCert {
		edited.EKCert = ""
	}
}

// TestProfileService_UpdateAppliesToTheCurrentRecord proves that an edit that
// omits the binding is applied to the binding stored when it saves, whatever
// changed since its caller read the profile.
func TestProfileService_UpdateAppliesToTheCurrentRecord(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testServiceDatastore(t))
	require.NoError(t, err)
	ekA := newEKCertForTest(t, 7811)
	for i, tc := range []struct {
		name   string
		before entities.DeviceProfile
		change func(id uint64) error
		want   entities.DeviceProfile
	}{
		{"an assignment cleared the certificate", entities.DeviceProfile{EKSerial: "7811", EKCert: ekA},
			func(id uint64) error { return service.AssignToDeviceWithEK(ctx, id, "7812", "", "") },
			entities.DeviceProfile{EKSerial: "7812"}},
		{"an operator prestaged a certificate", entities.DeviceProfile{EKFirstUse: true},
			func(id uint64) error { return service.AssignToDeviceWithEK(ctx, id, "7811", "", ekA) },
			entities.DeviceProfile{EKSerial: "7811", EKCert: ekA}},
		{"the certificate was prestaged and cleared", entities.DeviceProfile{EKFirstUse: true},
			func(id uint64) error {
				return errors.Join(service.AssignToDeviceWithEK(ctx, id, "7811", "", ekA), service.UnassignFromDevice(ctx, id))
			}, entities.DeviceProfile{}},
		{"nothing changed, the profile is armed", entities.DeviceProfile{EKFirstUse: true},
			func(uint64) error { return nil }, entities.DeviceProfile{EKFirstUse: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.before
			before.ID, before.Name, before.Role = uint64(i+1), "before", entities.DeviceRoleWorker
			require.NoError(t, service.Save(ctx, &before))
			edit, err := service.Get(ctx, before.ID)
			require.NoError(t, err)
			require.NoError(t, tc.change(before.ID))
			edit.Name = "renamed"
			edit.EKSerial, edit.MACAddress, edit.EKCert, edit.EKFirstUse = "", "", "", false
			require.NoError(t, service.Update(ctx, edit))
			stored, err := service.Get(ctx, before.ID)
			require.NoError(t, err)
			assert.Equal(t, "renamed", stored.Name)
			assert.Equal(t, tc.want.EKSerial, stored.EKSerial)
			assert.Equal(t, tc.want.EKCert, stored.EKCert)
			assert.Equal(t, tc.want.EKFirstUse, stored.EKFirstUse)
		})
	}
}

// pausedProfiles holds one Get, after it has read the record, until released.
type pausedProfiles struct {
	dao.DeviceProfileDAO
	read    chan struct{}
	release chan struct{}
	once    sync.Once
}

func (p *pausedProfiles) Get(ctx context.Context, id uint64) (*entities.DeviceProfile, error) {
	profile, err := p.DeviceProfileDAO.Get(ctx, id)
	p.once.Do(func() {
		close(p.read)
		<-p.release
	})
	return profile, err
}

// TestProfileService_ChangesDoNotOverlap proves that an assignment waits for an
// edit that has read the record and not saved it yet, so the edit cannot put
// back the certificate the assignment clears.
func TestProfileService_ChangesDoNotOverlap(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testServiceDatastore(t))
	require.NoError(t, err)
	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 1, Name: "before", Role: entities.DeviceRoleWorker,
		EKSerial: "7821", EKCert: newEKCertForTest(t, 7821)}))
	paused := &pausedProfiles{DeviceProfileDAO: service.profileDAO, read: make(chan struct{}), release: make(chan struct{})}
	service.profileDAO = paused

	edited, assigned := make(chan error, 1), make(chan error, 1)
	go func() {
		edited <- service.Update(ctx, &entities.DeviceProfile{ID: 1, Name: "renamed", Role: entities.DeviceRoleWorker})
	}()
	<-paused.read
	go func() { assigned <- service.AssignToDeviceWithEK(ctx, 1, "7822", "", "") }()
	select {
	case err := <-assigned:
		t.Errorf("the assignment did not wait for the edit: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(paused.release)
	require.NoError(t, <-edited)
	if !t.Failed() {
		require.NoError(t, <-assigned)
	}
	stored, err := service.Get(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, "renamed", stored.Name)
	assert.Equal(t, "7822", stored.EKSerial)
	assert.Empty(t, stored.EKCert)
}

// TestProfileService_FindBoundProfile_SeededShapes covers the records the
// bootstrap seeder writes: a MAC rule with the node's EK certificate, or with
// the first-use flag until the EK is pinned. Neither has an EK serial.
func TestProfileService_FindBoundProfile_SeededShapes(t *testing.T) {
	ctx := context.Background()
	service, err := NewProfileService(testServiceDatastore(t))
	require.NoError(t, err)
	known, pinned := newEKCertForTest(t, 7101), newEKCertForTest(t, 7102)
	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 1, Name: "known", Role: entities.DeviceRoleWorker,
		MatchRules: &entities.ProfileMatchRules{MACPrefix: "52:54:00:00:00:01"}, EKCert: known}))
	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 2, Name: "first use", Role: entities.DeviceRoleWorker,
		MatchRules: &entities.ProfileMatchRules{MACPrefix: "52:54:00:00:00:02"}, EKFirstUse: true}))

	profile, err := service.FindBoundProfile(ctx, &entities.Device{ID: 21, Serial: "node-1", EKCert: known})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), profile.ID)

	second := &entities.Device{ID: 22, Serial: "node-2", EKCert: pinned}
	_, err = service.FindBoundProfile(ctx, second)
	require.ErrorAs(t, err, new(ErrNoProfileForDevice), "nothing is bound before the pin")

	// What PinFirstUseEK saves.
	require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 2, Name: "first use", Role: entities.DeviceRoleWorker,
		MatchRules: &entities.ProfileMatchRules{MACPrefix: "52:54:00:00:00:02"}, EKCert: pinned}))
	profile, err = service.FindBoundProfile(ctx, second)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), profile.ID)
}

// TestService_ResolveIDevID proves that the certificate finds the device, and
// that a record which shares its name neither answers nor hides it.
func TestService_ResolveIDevID(t *testing.T) {
	ctx := context.Background()
	service, err := NewService(testServiceDatastore(t))
	require.NoError(t, err)
	record := func(id uint64, serial, hostname, certPEM string) {
		t.Helper()
		require.NoError(t, service.Save(ctx, &entities.Device{ID: id, Serial: serial, Hostname: hostname, IDevIDCert: certPEM}))
	}
	certs := make([]string, 5)
	for i := range certs {
		certs[i] = newEKCertForTest(t, int64(7200+i))
	}
	record(1, "sn-1", "shared.example", certs[0])
	record(2, "sn-2", "shared.example", certs[1])
	record(3, "sn-3", "sn-1", certs[2])
	record(4, "sn-4", "no-certificate.example", "")

	for name, tc := range map[string]struct {
		identity string
		cert     string
		want     uint64
	}{
		"by serial":                           {"sn-1", certs[0], 1},
		"first of a shared hostname":          {"shared.example", certs[0], 1},
		"second of a shared hostname":         {"shared.example", certs[1], 2},
		"hostname is another device's serial": {"sn-1", certs[2], 3},
		"a certificate that names nothing":    {"", certs[1], 2},
		"a certificate no record holds":       {"shared.example", certs[3], 0},
		"the name of a record without one":    {"no-certificate.example", certs[4], 0},
	} {
		t.Run(name, func(t *testing.T) {
			leaf, err := entities.ParseEKCertPEM(tc.cert)
			require.NoError(t, err)
			got, err := service.ResolveIDevID(ctx, tc.identity, leaf)
			if tc.want == 0 {
				var unknown *IdentityNotFoundError
				require.ErrorAs(t, err, &unknown)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.ID)
		})
	}

	_, err = service.ResolveIDevID(ctx, "sn-1", nil)
	require.ErrorIs(t, err, ErrIdentityRequired)

	leaf, err := entities.ParseEKCertPEM(certs[0])
	require.NoError(t, err)
	ds, storage := testServiceDatastoreWithMock(t)
	faulty, err := NewService(ds)
	require.NoError(t, err)
	require.NoError(t, storage.Stop(ctx))
	for _, identity := range []string{"sn-1", ""} {
		_, err = faulty.ResolveIDevID(ctx, identity, leaf)
		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		var unknown *IdentityNotFoundError
		require.False(t, errors.As(err, &unknown), "a storage fault is no unknown device: %v", err)
	}
}
