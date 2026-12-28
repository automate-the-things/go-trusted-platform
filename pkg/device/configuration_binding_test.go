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
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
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

	t.Run("the last assignment wins", func(t *testing.T) {
		require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 2, Name: "later", Role: entities.DeviceRoleWorker,
			EKCert: ek, Assigned: true, AssignedAt: time.Now().Add(time.Hour)}))
		require.NoError(t, service.Save(ctx, &entities.DeviceProfile{ID: 3, Name: "seeded", Role: entities.DeviceRoleWorker, EKCert: ek}))
		profile, err := service.FindBoundProfile(ctx, owner)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), profile.ID)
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
