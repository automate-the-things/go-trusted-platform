// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed under:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package quicbaas

import (
	"context"
	"fmt"
	"reflect"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// QRDBTenantStoreOpener returns the qrdb store of one tenant's own database
// (row 1, #2412). Tenant isolation comes from that database, not from a key
// prefix, so the ACME entity sets keep the same names in every tenant.
type QRDBTenantStoreOpener func(tenantID string) (quicbaassdk.QRDBKVStore, error)

// QRDBTenantAwareFactory is the qrdb counterpart of TenantAwareFactory: the
// root factory serves the root store, and ForTenant serves a QRDBFactory over
// the tenant's own database. Nonces, EAB credentials (row 5, #2416) and the
// tenant registry stay on the object store until their own rows move them.
type QRDBTenantAwareFactory struct {
	*QRDBFactory

	objects *TenantAwareFactory
	open    QRDBTenantStoreOpener
}

// NewQRDBTenantAwareFactory returns a tenant-aware qrdb factory. root is the
// store of the deployment's root database, objects supplies the object-store
// DAOs not yet on qrdb, and open resolves each tenant's database.
func NewQRDBTenantAwareFactory(root quicbaassdk.QRDBKVStore, objects *TenantAwareFactory, open QRDBTenantStoreOpener) (*QRDBTenantAwareFactory, error) {
	if objects == nil || open == nil {
		return nil, NilStorageError{}
	}
	base, err := NewQRDBFactory(root, &objects.Factory)
	if err != nil {
		return nil, err
	}
	return &QRDBTenantAwareFactory{QRDBFactory: base, objects: objects, open: open}, nil
}

// TenantDAO returns the tenant registry DAO, still on the object store.
func (f *QRDBTenantAwareFactory) TenantDAO() (trustedca.GenericDAO[*trustedca.ACMETenant], error) {
	return f.objects.TenantDAO()
}

// ForTenant returns a QRDBFactory over tenantID's own database.
func (f *QRDBTenantAwareFactory) ForTenant(tenantID string) (trustedca.ACMEStorageFactory, error) {
	q, _, err := f.tenantFactories(tenantID)
	if err != nil {
		return nil, err
	}
	return q, nil
}

// tenantFactories returns tenantID's qrdb factory and the tenant-scoped
// object-store factory it delegates to.
func (f *QRDBTenantAwareFactory) tenantFactories(tenantID string) (*QRDBFactory, trustedca.ACMEStorageFactory, error) {
	if tenantID == "" {
		return nil, nil, InvalidTenantIDError{}
	}
	store, err := f.open(tenantID)
	if err != nil {
		return nil, nil, fmt.Errorf("open ACME database of tenant %q: %w", tenantID, err)
	}
	objects, err := f.objects.ForTenant(tenantID)
	if err != nil {
		return nil, nil, err
	}
	q, err := NewQRDBFactory(store, objects)
	if err != nil {
		return nil, nil, err
	}
	return q, objects, nil
}

// MigrateTenant copies tenantID's ACME objects, read through the
// tenant-scoped object-store layout, into tenantID's own database. It is the
// one-time per-tenant migration: entities already present are skipped, so a
// second run copies nothing.
func (f *QRDBTenantAwareFactory) MigrateTenant(ctx context.Context, tenantID string) (MigrationResult, error) {
	dst, src, err := f.tenantFactories(tenantID)
	if err != nil {
		return MigrationResult{}, err
	}
	return MigrateObjectsToQRDB(ctx, src, dst)
}

// GetTenantID returns the empty string: the root factory has no tenant.
func (f *QRDBTenantAwareFactory) GetTenantID() string {
	return ""
}

// isNilFactory reports whether f is nil or an interface holding a nil pointer.
func isNilFactory(f trustedca.ACMEStorageFactory) bool {
	if f == nil {
		return true
	}
	v := reflect.ValueOf(f)
	return v.Kind() == reflect.Pointer && v.IsNil()
}
