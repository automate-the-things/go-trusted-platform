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

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// TenantRecords reads and guards the stored records of some tenants. "" names
// the records stored without a tenant. The storage factory's DAOs implement
// it.
type TenantRecords[E any] interface {
	// Exclusive runs fn while nobody else writes a record of this type. The
	// writes fn makes with the context it receives are part of it.
	Exclusive(ctx context.Context, fn func(ctx context.Context) error) error

	// LookupTenant reads one record. A record of another tenant is reported
	// as quicbaas.TenantLookupForeign and is not returned, and a store that
	// does not answer is an error, never a miss.
	LookupTenant(ctx context.Context, id uint64, tenantIDs ...string) (E, quicbaas.TenantLookup, error)

	// LookupAlias reads the record of tenantIDs whose AliasID is aliasID. One
	// that is stored and cannot be read is an error, never a miss.
	LookupAlias(ctx context.Context, aliasID uint64, tenantIDs ...string) (E, quicbaas.TenantLookup, error)

	// ListTenant reads every record of tenantIDs in ascending ID order.
	ListTenant(ctx context.Context, tenantIDs ...string) ([]E, error)
}

var (
	_ TenantRecords[*entities.DeviceTemplate] = (*quicbaas.DeviceTemplateDAO)(nil)
	_ TenantRecords[*entities.DeviceTemplate] = (*quicbaas.QRDBDeviceTemplateDAO)(nil)
	_ TenantRecords[*entities.DeviceProfile]  = (*quicbaas.DeviceProfileDAO)(nil)
	_ TenantRecords[*entities.DeviceProfile]  = (*quicbaas.QRDBDeviceProfileDAO)(nil)
)

// TenantRecords returns the templates as the store holds them per tenant, or
// nil when the DAO behind the service cannot tell tenants apart.
func (s *TemplateService) TenantRecords() TenantRecords[*entities.DeviceTemplate] {
	records, _ := s.templateDAO.(TenantRecords[*entities.DeviceTemplate])
	return records
}

// TenantRecords returns the profiles as the store holds them per tenant, or
// nil when the DAO behind the service cannot tell tenants apart.
func (s *ProfileService) TenantRecords() TenantRecords[*entities.DeviceProfile] {
	records, _ := s.profileDAO.(TenantRecords[*entities.DeviceProfile])
	return records
}

// TemplateProfileSaver is a template service that decides where a profile
// built from its templates may be stored.
type TemplateProfileSaver interface {
	SaveProfile(ctx context.Context, profiles DeviceProfileService, profile *entities.DeviceProfile) error
}

// SaveProfileFromTemplate stores a profile templates built. A template service
// held to its caller's tenant refuses to write over another tenant's profile
// with ErrProfileIDTaken; any other one has no caller to hold.
func SaveProfileFromTemplate(
	ctx context.Context,
	templates DeviceTemplateService,
	profiles DeviceProfileService,
	profile *entities.DeviceProfile,
) error {
	if saver, ok := templates.(TemplateProfileSaver); ok {
		return saver.SaveProfile(ctx, profiles, profile)
	}
	return profiles.Save(ctx, profile)
}
