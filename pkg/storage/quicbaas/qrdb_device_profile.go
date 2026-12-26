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

package quicbaas

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	devicedao "github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// QRDBDeviceProfileDAO serves device profiles from the qrdb facade.
// GetByModel and ListByTenant use the Model and TenantID indexes. The boot
// lookups (MAC prefix, serial prefix, match rules, EK serial, DICE device id,
// MAC address) have no index and take no tenant, because a device does not
// know its tenant at boot: each reads the profile type in one pass and stops
// at the first match. The matching rules are those of DeviceProfileDAO.
type QRDBDeviceProfileDAO struct {
	*QRDBGenericDAO[*entities.DeviceProfile]
}

var _ devicedao.DeviceProfileDAO = (*QRDBDeviceProfileDAO)(nil)

// NewQRDBDeviceProfileDAO builds the device profile DAO on the qrdb facade.
func NewQRDBDeviceProfileDAO(store quicbaassdk.QRDBKVStore) (*QRDBDeviceProfileDAO, error) {
	dao, err := NewQRDBGenericDAO(store, entityTypeDeviceProfile, func() *entities.DeviceProfile { return &entities.DeviceProfile{} })
	if err != nil {
		return nil, err
	}
	return &QRDBDeviceProfileDAO{QRDBGenericDAO: dao}, nil
}

// GetByModel returns a profile of the given model. When several profiles
// share the model, which one is returned is not specified. An empty model is
// not found without a read.
func (d *QRDBDeviceProfileDAO) GetByModel(ctx context.Context, model string) (*entities.DeviceProfile, error) {
	if model == "" {
		return nil, profileNotFoundBy("Model", model)
	}
	profiles, err := d.dao.QueryByIndex(ctx, "Model", model)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, profileNotFoundBy("Model", model)
		}
		return nil, fmt.Errorf("qrdb device profile dao: get by model: %w", err)
	}
	profiles, err = d.exact(ctx, profiles, func(p *entities.DeviceProfile) bool { return p.Model == model })
	if err != nil {
		return nil, fmt.Errorf("qrdb device profile dao: get by model: %w", err)
	}
	if len(profiles) == 0 {
		return nil, profileNotFoundBy("Model", model)
	}
	return profiles[0], nil
}

// ListByTenant returns one page of tenantID's profiles, in storage-key order.
// Like GetByModel it re-reads the profiles it found so numbers in Config are
// exact. A profile deleted or moved to another tenant during the read is left
// out, so the page may hold fewer profiles than its size and Total say.
func (d *QRDBDeviceProfileDAO) ListByTenant(ctx context.Context, tenantID string, query quicbaassdk.QRDBPageQuery) (quicbaassdk.QRDBPageResult[*entities.DeviceProfile], error) {
	res, err := d.dao.PageByIndex(ctx, "TenantID", tenantID, query)
	if err != nil {
		return res, fmt.Errorf("qrdb device profile dao: list by tenant: %w", err)
	}
	res.Entities, err = d.exact(ctx, res.Entities, func(p *entities.DeviceProfile) bool { return p.TenantID == tenantID })
	if err != nil {
		return quicbaassdk.QRDBPageResult[*entities.DeviceProfile]{}, fmt.Errorf("qrdb device profile dao: list by tenant: %w", err)
	}
	return res, nil
}

// FindByMACPrefix finds a profile whose MAC prefix rule is a prefix of
// macAddr, compared in lower case.
func (d *QRDBDeviceProfileDAO) FindByMACPrefix(ctx context.Context, macAddr string) (*entities.DeviceProfile, error) {
	if macAddr == "" {
		return nil, profileNotFoundBy("MACPrefix", macAddr)
	}
	macAddr = strings.ToLower(macAddr)
	return d.findFirst(ctx, "MACPrefix", macAddr, func(p *entities.DeviceProfile) bool {
		if p.MatchRules == nil || p.MatchRules.MACPrefix == "" {
			return false
		}
		return strings.HasPrefix(macAddr, strings.ToLower(p.MatchRules.MACPrefix))
	})
}

// FindBySerialPrefix finds a profile whose serial prefix rule is a prefix of
// serial, compared in upper case.
func (d *QRDBDeviceProfileDAO) FindBySerialPrefix(ctx context.Context, serial string) (*entities.DeviceProfile, error) {
	if serial == "" {
		return nil, profileNotFoundBy("SerialPrefix", serial)
	}
	serial = strings.ToUpper(serial)
	return d.findFirst(ctx, "SerialPrefix", serial, func(p *entities.DeviceProfile) bool {
		if p.MatchRules == nil || p.MatchRules.SerialPrefix == "" {
			return false
		}
		return strings.HasPrefix(serial, strings.ToUpper(p.MatchRules.SerialPrefix))
	})
}

// FindMatchingProfile returns the first profile whose match rules fit the MAC
// prefix, the serial prefix or the model (ProfileMatchRules.Matches on the
// normalized rules). The read order is the store's, so overlapping rules make
// the result arbitrary, as in DeviceProfileDAO.
func (d *QRDBDeviceProfileDAO) FindMatchingProfile(ctx context.Context, macAddr, serial, model string) (*entities.DeviceProfile, error) {
	macAddr = strings.ToLower(macAddr)
	serial = strings.ToUpper(serial)
	return d.findFirst(ctx, "MatchRules", "no match", func(p *entities.DeviceProfile) bool {
		return p.MatchRules != nil && normalizedMatchRules(p.MatchRules).Matches(macAddr, serial, model)
	})
}

// FindByEKSerial finds a profile by exact TPM EK certificate serial number,
// compared case-insensitively.
func (d *QRDBDeviceProfileDAO) FindByEKSerial(ctx context.Context, ekSerial string) (*entities.DeviceProfile, error) {
	if ekSerial == "" {
		return nil, profileNotFoundBy("EKSerial", ekSerial)
	}
	return d.findFirst(ctx, "EKSerial", ekSerial, func(p *entities.DeviceProfile) bool {
		return strings.EqualFold(p.EKSerial, ekSerial)
	})
}

// FindByDICEDeviceID finds a profile by exact DICE device id, compared
// case-insensitively (the id is hex).
func (d *QRDBDeviceProfileDAO) FindByDICEDeviceID(ctx context.Context, diceDeviceID string) (*entities.DeviceProfile, error) {
	if diceDeviceID == "" {
		return nil, profileNotFoundBy("DICEDeviceID", diceDeviceID)
	}
	return d.findFirst(ctx, "DICEDeviceID", diceDeviceID, func(p *entities.DeviceProfile) bool {
		return strings.EqualFold(p.DICEDeviceID, diceDeviceID)
	})
}

// FindByExactMAC finds a profile by exact MAC address, compared
// case-insensitively.
func (d *QRDBDeviceProfileDAO) FindByExactMAC(ctx context.Context, mac string) (*entities.DeviceProfile, error) {
	if mac == "" {
		return nil, profileNotFoundBy("MACAddress", mac)
	}
	return d.findFirst(ctx, "MACAddress", mac, func(p *entities.DeviceProfile) bool {
		return strings.EqualFold(p.MACAddress, mac)
	})
}

// FindConfigForDevice finds a profile for a booting device: exact EK serial,
// then exact MAC address, then the prefix match rules on the MAC. The next
// step is tried only when the last one found no record; any other error, a
// record that does not decode included, is returned as is.
func (d *QRDBDeviceProfileDAO) FindConfigForDevice(ctx context.Context, ekSerial, mac string) (*entities.DeviceProfile, error) {
	if ekSerial != "" {
		profile, err := d.FindByEKSerial(ctx, ekSerial)
		if err == nil {
			return profile, nil
		}
		if !isProfileNotFound(err) {
			return nil, err
		}
	}
	if mac != "" {
		profile, err := d.FindByExactMAC(ctx, mac)
		if err == nil {
			return profile, nil
		}
		if !isProfileNotFound(err) {
			return nil, err
		}
		profile, err = d.FindMatchingProfile(ctx, mac, "", "")
		if err == nil {
			return profile, nil
		}
		if !isProfileNotFound(err) {
			return nil, err
		}
	}
	return nil, profileNotFoundBy("ConfigForDevice", "no match")
}

// errProfileScanStop ends findFirst's scan at the first match.
var errProfileScanStop = errors.New("qrdb device profile dao: match found")

// findFirst reads the profile type in one pass and returns the first profile
// match accepts. A record that does not decode may be the profile asked for,
// so a pass that matched nothing returns the first decode failure rather
// than ErrNotFoundByIndex{field, value}.
func (d *QRDBDeviceProfileDAO) findFirst(ctx context.Context, field, value string, match func(*entities.DeviceProfile) bool) (*entities.DeviceProfile, error) {
	var found *entities.DeviceProfile
	var decodeErr error
	err := d.store.Scan(ctx, d.prefix, func(key string, data []byte) error {
		if !strings.HasPrefix(key, d.prefix) {
			return nil
		}
		if _, perr := strconv.ParseUint(strings.TrimPrefix(key, d.prefix), 10, 64); perr != nil {
			return nil
		}
		profile := &entities.DeviceProfile{}
		if err := datastore.DecodeEntity(data, profile); err != nil {
			if decodeErr == nil {
				decodeErr = ErrDeserializationFailed{EntityType: entityTypeDeviceProfile, Cause: fmt.Errorf("%s: %w", key, err)}
			}
			return nil
		}
		if match(profile) {
			found = profile
			return errProfileScanStop
		}
		return nil
	})
	if err != nil && !errors.Is(err, errProfileScanStop) {
		return nil, fmt.Errorf("qrdb device profile dao: find by %s: %w", field, err)
	}
	if found != nil {
		return found, nil
	}
	if decodeErr != nil {
		return nil, decodeErr
	}
	return nil, profileNotFoundBy(field, value)
}

func profileNotFoundBy(field, value string) error {
	return ErrNotFoundByIndex{EntityType: entityTypeDeviceProfile, IndexField: field, Value: value}
}
