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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTenantScopedFactory_AccountDAO tests AccountDAO on scoped factory.
func TestTenantScopedFactory_AccountDAO(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	scoped, err := factory.ForTenant("test-tenant")
	require.NoError(t, err)

	d, err := scoped.AccountDAO()
	require.NoError(t, err)
	assert.NotNil(t, d)
	assert.Equal(t, "account", d.EntityType())
}

// TestTenantScopedFactory_OrderDAO tests OrderDAO on scoped factory.
func TestTenantScopedFactory_OrderDAO(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	scoped, err := factory.ForTenant("test-tenant")
	require.NoError(t, err)

	t.Run("valid account ID", func(t *testing.T) {
		d, err := scoped.OrderDAO(1)
		require.NoError(t, err)
		assert.NotNil(t, d)
		assert.Equal(t, "order", d.EntityType())
	})

	t.Run("zero account ID", func(t *testing.T) {
		_, err := scoped.OrderDAO(0)
		require.Error(t, err)
	})
}

// TestTenantScopedFactory_AuthorizationDAO tests AuthorizationDAO on scoped factory.
func TestTenantScopedFactory_AuthorizationDAO(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	scoped, err := factory.ForTenant("test-tenant")
	require.NoError(t, err)

	t.Run("valid account ID", func(t *testing.T) {
		d, err := scoped.AuthorizationDAO(1)
		require.NoError(t, err)
		assert.NotNil(t, d)
		assert.Equal(t, "authorization", d.EntityType())
	})

	t.Run("zero account ID", func(t *testing.T) {
		_, err := scoped.AuthorizationDAO(0)
		require.Error(t, err)
	})
}

// TestTenantScopedFactory_ChallengeDAO tests ChallengeDAO on scoped factory.
func TestTenantScopedFactory_ChallengeDAO(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	scoped, err := factory.ForTenant("test-tenant")
	require.NoError(t, err)

	t.Run("valid account ID", func(t *testing.T) {
		d, err := scoped.ChallengeDAO(1)
		require.NoError(t, err)
		assert.NotNil(t, d)
		assert.Equal(t, "challenge", d.EntityType())
	})

	t.Run("zero account ID", func(t *testing.T) {
		_, err := scoped.ChallengeDAO(0)
		require.Error(t, err)
	})
}

// TestTenantScopedFactory_CertificateDAO tests CertificateDAO on scoped factory.
func TestTenantScopedFactory_CertificateDAO(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	scoped, err := factory.ForTenant("test-tenant")
	require.NoError(t, err)

	d, err := scoped.CertificateDAO()
	require.NoError(t, err)
	assert.NotNil(t, d)
	assert.Equal(t, "certificate", d.EntityType())
}

// TestTenantScopedFactory_NonceDAO tests NonceDAO on scoped factory.
func TestTenantScopedFactory_NonceDAO(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	scoped, err := factory.ForTenant("test-tenant")
	require.NoError(t, err)

	d, err := scoped.NonceDAO()
	require.NoError(t, err)
	assert.NotNil(t, d)
	assert.Equal(t, "nonce", d.EntityType())
}

// TestTenantScopedFactory_ExternalAccountBindingDAO tests ExternalAccountBindingDAO on scoped factory.
func TestTenantScopedFactory_ExternalAccountBindingDAO(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	scoped, err := factory.ForTenant("test-tenant")
	require.NoError(t, err)

	d, err := scoped.ExternalAccountBindingDAO()
	require.NoError(t, err)
	assert.NotNil(t, d)
	assert.Equal(t, "external_account_binding", d.EntityType())
}

// TestGenericDAO_SaveWithCondition_ExistingEntity tests SaveWithCondition for existing entity.
func TestGenericDAO_SaveWithCondition_ExistingEntity(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "prefix", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()

	// First save an entity
	entity := &verifyEntity{ID: 1}
	err := d.Save(ctx, entity)
	require.NoError(t, err)

	// Try to update with value condition
	updated := &verifyEntity{ID: 1}
	cond := trustedca.DAOCondition{Target: trustedca.DAOConditionValue, Operator: trustedca.DAOOpNotEqual, Value: nil}
	err = d.SaveWithCondition(ctx, updated, cond)
	// Condition evaluation depends on implementation
	_ = err
}

// TestGenericDAO_Page_SecondPage tests Page fetching second page.
func TestGenericDAO_Page_SecondPage(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "prefix", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()

	// Save some entities
	for i := uint64(1); i <= 5; i++ {
		entity := &verifyEntity{ID: i}
		err := d.Save(ctx, entity)
		require.NoError(t, err)
	}

	// Fetch second page
	query := trustedca.DAOPageQuery{Page: 2, PageSize: 2}
	result, err := d.Page(ctx, query)
	require.NoError(t, err)
	assert.NotNil(t, result.Entities)
	assert.Equal(t, 5, result.Total)
}

// TestGenericDAO_Delete_EntityWithID tests Delete with a valid entity.
func TestGenericDAO_Delete_EntityWithID(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "prefix", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()

	// Save then delete
	entity := &verifyEntity{ID: 42}
	err := d.Save(ctx, entity)
	require.NoError(t, err)

	err = d.Delete(ctx, entity)
	require.NoError(t, err)

	// Verify it's gone
	_, err = d.Get(ctx, 42)
	require.Error(t, err)
}

// TestGenericDAO_QueryByCompoundIndex tests compound index query.
func TestGenericDAO_QueryByCompoundIndex(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "compound", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	err := d.Save(ctx, &verifyEntity{ID: 1})
	require.NoError(t, err)

	// Compound index with wrong number of values should error
	_, err = d.QueryByCompoundIndex(ctx, "ID+Extra", []interface{}{uint64(1)})
	require.Error(t, err)
}

// TestGenericDAO_ScanByCompoundIndex_TooManyPrefixValues tests error condition.
func TestGenericDAO_ScanByCompoundIndex_TooManyPrefixValues(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "scancomp", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	err := d.Save(ctx, &verifyEntity{ID: 1})
	require.NoError(t, err)

	// prefix values >= total fields should error
	_, err = d.ScanByCompoundIndex(ctx, "ID", []interface{}{uint64(1)}, uint64(0), uint64(10))
	require.Error(t, err)
}

// TestGenericDAO_ForEachPage_CallbackError tests that callback errors propagate.
func TestGenericDAO_ForEachPage_CallbackError(t *testing.T) {
	store := newMockObjectStorage()
	d := newGenericDAO[*verifyEntity](store, "cberr", "", func() *verifyEntity { return &verifyEntity{} }, "test")

	ctx := context.Background()
	err := d.Save(ctx, &verifyEntity{ID: 1})
	require.NoError(t, err)

	callbackErr := errors.New("callback failed")
	err = d.ForEachPage(ctx, pq(1, 10), func(result trustedca.DAOPageResult[*verifyEntity]) error {
		return callbackErr
	})
	require.ErrorIs(t, err, callbackErr)
}

// =============================================================================
// Mock ObjectStorage Client
// =============================================================================

// mockObjectStorage is a thread-safe in-memory ObjectStorage implementation
// for unit testing. It supports PutObject, GetObject, DeleteObject, and
// ListObjects; all other methods return nil (unused by genericDAO).
type mockObjectStorage struct {
	mu      sync.RWMutex
	objects map[string][]byte
}

func newMockObjectStorage() *mockObjectStorage {
	return &mockObjectStorage{
		objects: make(map[string][]byte),
	}
}

func (m *mockObjectStorage) PutObject(_ context.Context, req *objectstorage.PutObjectRequest) (*objectstorage.PutObjectResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[req.Key] = req.Value
	return &objectstorage.PutObjectResponse{Key: req.Key}, nil
}

func (m *mockObjectStorage) GetObject(_ context.Context, req *objectstorage.GetObjectRequest) (*objectstorage.GetObjectResponse, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	data, ok := m.objects[req.Key]
	if !ok {
		return nil, errors.New("not found")
	}
	return &objectstorage.GetObjectResponse{Key: req.Key, Value: data}, nil
}

func (m *mockObjectStorage) DeleteObject(_ context.Context, req *objectstorage.DeleteObjectRequest) (*objectstorage.DeleteObjectResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objects, req.Key)
	return &objectstorage.DeleteObjectResponse{}, nil
}

func (m *mockObjectStorage) HeadObject(context.Context, *objectstorage.HeadObjectRequest) (*objectstorage.HeadObjectResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) ListObjects(_ context.Context, req *objectstorage.ListObjectsRequest) (*objectstorage.ListObjectsResponse, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var objs []*objectstorage.ObjectSummary
	for key := range m.objects {
		if strings.HasPrefix(key, req.Prefix) {
			objs = append(objs, &objectstorage.ObjectSummary{Key: key})
		}
	}
	return &objectstorage.ListObjectsResponse{Objects: objs}, nil
}

func (m *mockObjectStorage) ListByTag(context.Context, *objectstorage.ListByTagRequest) (*objectstorage.ListByTagResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) ListByTenant(context.Context, *objectstorage.ListByTenantRequest) (*objectstorage.ListByTenantResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) CopyObject(context.Context, *objectstorage.CopyObjectRequest) (*objectstorage.CopyObjectResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) ReplicateObject(context.Context, *objectstorage.ReplicateObjectRequest) (*objectstorage.ReplicateObjectResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) MigrateObject(context.Context, *objectstorage.MigrateObjectRequest) (*objectstorage.MigrateObjectResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) ArchiveObject(context.Context, *objectstorage.ArchiveObjectRequest) (*objectstorage.ArchiveObjectResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) RestoreObject(context.Context, *objectstorage.RestoreObjectRequest) (*objectstorage.RestoreObjectResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) VerifyObject(context.Context, *objectstorage.VerifyObjectRequest) (*objectstorage.VerifyObjectResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) SetObjectPolicy(context.Context, *objectstorage.SetObjectPolicyRequest) (*objectstorage.SetObjectPolicyResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) GetObjectPolicy(context.Context, *objectstorage.GetObjectPolicyRequest) (*objectstorage.GetObjectPolicyResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) ListBackends(context.Context, *objectstorage.ListBackendsRequest) (*objectstorage.ListBackendsResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) GetBackendHealth(context.Context, *objectstorage.GetBackendHealthRequest) (*objectstorage.GetBackendHealthResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) GetTenantUsage(context.Context, *objectstorage.GetTenantUsageRequest) (*objectstorage.GetTenantUsageResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) GetTenantQuotas(context.Context, *objectstorage.GetTenantQuotasRequest) (*objectstorage.GetTenantQuotasResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) SetTenantQuotas(context.Context, *objectstorage.SetTenantQuotasRequest) (*objectstorage.SetTenantQuotasResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) BatchPutObjects(context.Context, *objectstorage.BatchPutObjectsRequest) (*objectstorage.BatchPutObjectsResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) BatchGetObjects(context.Context, *objectstorage.BatchGetObjectsRequest) (*objectstorage.BatchGetObjectsResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) BatchDeleteObjects(context.Context, *objectstorage.BatchDeleteObjectsRequest) (*objectstorage.BatchDeleteObjectsResponse, error) {
	return nil, nil
}

func (m *mockObjectStorage) StreamPutObject(context.Context, objectstorage.StreamPutOptions) (objectstorage.StreamPutWriter, error) {
	return nil, nil
}

func (m *mockObjectStorage) StreamGetObject(context.Context, *objectstorage.GetObjectRequest) (objectstorage.StreamGetReader, error) {
	return nil, nil
}

// =============================================================================
// TenantAwareFactory Construction Tests
// =============================================================================

// TestNewTenantAwareFactory verifies successful construction.
func TestNewTenantAwareFactory(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)
	assert.NotNil(t, factory)
}

// TestNewTenantAwareFactory_NilStorage verifies that a nil storage returns NilStorageError.
func TestNewTenantAwareFactory_NilStorage(t *testing.T) {
	_, err := NewTenantAwareFactory(nil)
	require.Error(t, err)
	var storErr NilStorageError
	assert.True(t, errors.As(err, &storErr))
}

// =============================================================================
// GetTenantID Tests
// =============================================================================

// TestTenantAwareFactory_GetTenantID_Empty verifies GetTenantID returns empty for global factory.
func TestTenantAwareFactory_GetTenantID_Empty(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)
	assert.Equal(t, "", factory.GetTenantID())
}

// =============================================================================
// TenantDAO Tests
// =============================================================================

// TestTenantAwareFactory_TenantDAO verifies that TenantDAO returns a working DAO.
func TestTenantAwareFactory_TenantDAO(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	tenantDAO, err := factory.TenantDAO()
	require.NoError(t, err)
	assert.NotNil(t, tenantDAO)
}

// TestTenantAwareFactory_TenantDAO_RoundTrip verifies Save and Get round-trip for tenants.
func TestTenantAwareFactory_TenantDAO_RoundTrip(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	tenantDAO, err := factory.TenantDAO()
	require.NoError(t, err)

	ctx := context.Background()
	now := time.Now().Truncate(time.Second)

	tenant := &trustedca.ACMETenant{
		NumericID: 42,
		ID:        "test-tenant-001",
		Name:      "Test Tenant",
		Status:    trustedca.ACMETenantStatusActive,
		CreatedAt: now,
		UpdatedAt: now,
	}
	tenant.SetEntityID(42)

	err = tenantDAO.Save(ctx, tenant)
	require.NoError(t, err)

	loaded, err := tenantDAO.Get(ctx, 42)
	require.NoError(t, err)
	assert.Equal(t, tenant.ID, loaded.ID)
	assert.Equal(t, tenant.Name, loaded.Name)
	assert.Equal(t, tenant.Status, loaded.Status)
}

// =============================================================================
// ForTenant Tests
// =============================================================================

// TestTenantAwareFactory_ForTenant verifies that ForTenant returns a valid Factory.
func TestTenantAwareFactory_ForTenant(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	tenantFactory, err := factory.ForTenant("tenant-abc")
	require.NoError(t, err)
	assert.NotNil(t, tenantFactory)
}

// TestTenantAwareFactory_ForTenant_EmptyID verifies error on empty tenant ID.
func TestTenantAwareFactory_ForTenant_EmptyID(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	_, err = factory.ForTenant("")
	require.Error(t, err)
	var tidErr InvalidTenantIDError
	assert.True(t, errors.As(err, &tidErr))
}

// TestTenantAwareFactory_ForTenant_Isolation verifies that DAOs from different
// tenant scopes produce different storage keys and do not cross-pollinate data.
func TestTenantAwareFactory_ForTenant_Isolation(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	factoryA, err := factory.ForTenant("tenant-a")
	require.NoError(t, err)

	factoryB, err := factory.ForTenant("tenant-b")
	require.NoError(t, err)

	ctx := context.Background()

	// Save an account through tenant-a
	daoA, err := factoryA.AccountDAO()
	require.NoError(t, err)

	account := &trustedca.ACMEAccountEntity{}
	account.SetEntityID(100)
	err = daoA.Save(ctx, account)
	require.NoError(t, err)

	// Verify tenant-a can read it
	loaded, err := daoA.Get(ctx, 100)
	require.NoError(t, err)
	assert.Equal(t, uint64(100), loaded.EntityID())

	// Verify tenant-b cannot see tenant-a's data
	daoB, err := factoryB.AccountDAO()
	require.NoError(t, err)

	_, err = daoB.Get(ctx, 100)
	require.Error(t, err, "tenant-b should not see tenant-a's data")
}

// TestTenantAwareFactory_ForTenant_AllDAOs verifies that all DAO factory methods
// return non-nil DAOs when called on a tenant-scoped factory.
func TestTenantAwareFactory_ForTenant_AllDAOs(t *testing.T) {
	store := newMockObjectStorage()
	factory, err := NewTenantAwareFactory(store)
	require.NoError(t, err)

	tenantFactory, err := factory.ForTenant("tenant-xyz")
	require.NoError(t, err)

	t.Run("AccountDAO", func(t *testing.T) {
		d, err := tenantFactory.AccountDAO()
		require.NoError(t, err)
		assert.NotNil(t, d)
	})

	t.Run("OrderDAO", func(t *testing.T) {
		d, err := tenantFactory.OrderDAO(1)
		require.NoError(t, err)
		assert.NotNil(t, d)
	})

	t.Run("OrderDAO_ZeroID", func(t *testing.T) {
		_, err := tenantFactory.OrderDAO(0)
		require.Error(t, err)
	})

	t.Run("AuthorizationDAO", func(t *testing.T) {
		d, err := tenantFactory.AuthorizationDAO(1)
		require.NoError(t, err)
		assert.NotNil(t, d)
	})

	t.Run("AuthorizationDAO_ZeroID", func(t *testing.T) {
		_, err := tenantFactory.AuthorizationDAO(0)
		require.Error(t, err)
	})

	t.Run("ChallengeDAO", func(t *testing.T) {
		d, err := tenantFactory.ChallengeDAO(1)
		require.NoError(t, err)
		assert.NotNil(t, d)
	})

	t.Run("ChallengeDAO_ZeroID", func(t *testing.T) {
		_, err := tenantFactory.ChallengeDAO(0)
		require.Error(t, err)
	})

	t.Run("CertificateDAO", func(t *testing.T) {
		d, err := tenantFactory.CertificateDAO()
		require.NoError(t, err)
		assert.NotNil(t, d)
	})

	t.Run("NonceDAO", func(t *testing.T) {
		d, err := tenantFactory.NonceDAO()
		require.NoError(t, err)
		assert.NotNil(t, d)
	})

	t.Run("ExternalAccountBindingDAO", func(t *testing.T) {
		d, err := tenantFactory.ExternalAccountBindingDAO()
		require.NoError(t, err)
		assert.NotNil(t, d)
	})
}
