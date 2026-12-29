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

package tenant

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TenantBarrierClient defines the interface for per-tenant barrier operations.
// This interface is satisfied by the QRDB TenantClient
// (quicbaassdk.QRDBTenantClient) from the go-quicbaas SDK and gives the
// platform tenant manager full lifecycle control over per-tenant barriers
// (init, unseal, seal, status) across every QRDB transport (REST, gRPC, QUIC,
// MCP, Unix).
type TenantBarrierClient interface {
	// TenantBarrierInit initializes a per-tenant barrier.
	TenantBarrierInit(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierInitRequest) error

	// TenantBarrierUnseal unseals a per-tenant barrier.
	TenantBarrierUnseal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierUnsealRequest) error

	// TenantBarrierSeal seals a per-tenant barrier, refusing further reads
	// and writes against the tenant namespace until unsealed again.
	TenantBarrierSeal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierSealRequest) error

	// TenantBarrierStatus reports the current sealed/initialized state and
	// active strategy metadata of a per-tenant barrier.
	TenantBarrierStatus(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierStatusRequest) (*quicbaassdk.QRDBTenantBarrierStatusResponse, error)
}

// TenantBarrierState describes the current state of a per-tenant barrier as
// returned by Manager.TenantBarrierStatus. It mirrors the SDK's
// QRDBTenantBarrierStatusResponse without exposing the wire-level type to
// platform callers.
type TenantBarrierState struct {
	// TenantID is the tenant whose barrier is being reported on.
	TenantID string

	// Sealed is true when the tenant barrier is in sealed state.
	Sealed bool

	// Initialized is true when the tenant barrier has been registered and
	// initialized at least once via TenantBarrierInit.
	Initialized bool

	// Strategy identifies the active sealing strategy (e.g. "software",
	// "shamir", "pkcs11").
	Strategy string

	// HardwareBacked is true when the active strategy uses dedicated
	// cryptographic hardware (HSM, TPM, etc.).
	HardwareBacked bool
}

// DEKStatus represents the status of a tenant's DEK.
type DEKStatus struct {
	Path              string
	Algorithm         string
	Version           uint64
	Status            string
	IsDefault         bool
	CreatedAt         time.Time
	RotatedAt         time.Time
	UsageCount        uint64
	BytesUsed         uint64
	MaxUsageCount     uint64
	MaxBytesUsed      uint64
	WarningPercent    int32
	UsagePercent      float64
	NeedsRotation     bool
	ReencryptProgress *ReencryptionProgress
}

// ReencryptionProgress tracks DEK rotation re-encryption progress.
type ReencryptionProgress struct {
	InProgress          bool
	TotalKeys           int32
	ProcessedKeys       int32
	FailedKeys          int32
	StartedAt           time.Time
	EstimatedCompletion time.Time
}

// DEKRotationResult represents the result of a DEK rotation operation.
type DEKRotationResult struct {
	TenantID   string
	OldVersion uint32
	NewVersion uint32
	Timestamp  time.Time
}

// RoleReconciler provisions an IAM tenant's built-in roles. It is satisfied by
// the quicbaas SDK's iam.RoleClient: Reconcile seeds every absent built-in
// role, re-permissions drifted ones, never touches custom roles, and writes
// nothing on a tenant that already matches.
type RoleReconciler interface {
	Reconcile(ctx context.Context, tenantID string) (*iam.ReconcileRolesResponse, error)
}

// Manager coordinates all tenant lifecycle operations.
// It wraps QuicBaaS IAM operations and adds platform-specific orchestration
// for quota enforcement, DEK isolation, and per-tenant barrier management.
//
// A tenant's routing domain is a VRF. The manager attaches one through its
// NetworkIdentity when it creates a tenant and detaches it when it deletes the
// tenant; it neither allocates the VRF nor programs it, and it never caches
// it.
type Manager struct {
	// QuicBaaS IAM SDK tenant client for tenant CRUD
	iamTenantClient iam.TenantClient

	// QuicBaaS IAM SDK role client that provisions each tenant's default roles
	iamRoleClient RoleReconciler

	// Tenant DEK client for per-tenant DEK isolation
	dekClient TenantDEKClient

	// Per-tenant barrier client for barrier init/unseal
	tenantBarrierClient TenantBarrierClient

	// Platform barrier manager for global barrier awareness
	barrierManager *barrier.Manager

	// Assigns each tenant its VRF; nil means tenants have none
	network NetworkIdentity

	// Component managers
	quotaEnforcer *quota.Enforcer
	usageTracker  *quota.Tracker

	// Stored quota records; nil keeps the limits in memory only
	quotaStore quota.RecordStore

	// Isolation classes a creation may name
	isolationClasses []IsolationClass

	// Configuration
	config *Config
	logger *slog.Logger

	// Runtime state - using sync.Map for lock-free concurrent access
	cache sync.Map // map[string]*TenantEntity

	// Tenants already logged as having no VRF, so reads do not repeat it
	vrfWarned sync.Map // map[string]struct{}

	// uncacheable holds the ID of every tenant whose create is in progress
	// or was rolled back. A read never caches such a tenant, so a read that
	// overlaps a rollback cannot keep the deleted record. IDs are random and
	// never reused, so the entry of a rolled-back create stays.
	uncacheable sync.Map // map[string]struct{}
}

// ManagerConfig holds manager dependencies.
type ManagerConfig struct {
	IAMTenantClient     iam.TenantClient
	IAMRoleClient       RoleReconciler
	DEKClient           TenantDEKClient
	TenantBarrierClient TenantBarrierClient
	BarrierManager      *barrier.Manager
	// Network assigns each tenant its VRF; nil means tenants have none.
	Network       NetworkIdentity
	QuotaEnforcer *quota.Enforcer
	UsageTracker  *quota.Tracker
	// QuotaStore keeps each tenant's limits across restarts and shares them
	// between nodes. Without it they live in this manager's memory.
	QuotaStore quota.RecordStore
	// IsolationClasses lists the classes this deployment gives; CreateTenant
	// refuses any other. No class can be enforced yet, so NewManager refuses
	// a list that is not empty.
	IsolationClasses []IsolationClass
	Config           *Config
	Logger           *slog.Logger
}

// CreateTenantRequest contains parameters for creating a new tenant.
type CreateTenantRequest struct {
	Name        string
	DisplayName string
	Labels      map[string]string
	Annotations map[string]string

	// IsolationClass is the class the tenant is created with. Empty creates a
	// tenant that shows no class.
	IsolationClass IsolationClass

	// Optional custom quotas (use defaults if nil)
	ComputeQuota *ComputeQuota
	NetworkQuota *NetworkQuota
	StorageQuota *StorageQuota
}

// UpdateTenantRequest contains parameters for updating a tenant.
type UpdateTenantRequest struct {
	DisplayName *string
	Labels      map[string]string
	Annotations map[string]string
}

// TenantQuotas holds all quota types for a tenant.
type TenantQuotas struct {
	Compute ComputeQuota
	Network NetworkQuota
	Storage StorageQuota
}

// NewManager creates a new tenant manager with the provided configuration.
func NewManager(cfg *ManagerConfig) (*Manager, error) {
	if cfg == nil {
		return nil, ErrInvalidRequest{Reason: "manager config is required"}
	}

	if cfg.IAMTenantClient == nil {
		return nil, ErrInvalidRequest{Reason: "IAM tenant client is required"}
	}

	if cfg.IAMRoleClient == nil {
		return nil, ErrInvalidRequest{Reason: "IAM role client is required"}
	}

	if cfg.Config == nil {
		cfg.Config = DefaultConfig()
	}

	if err := cfg.Config.Validate(); err != nil {
		return nil, err
	}

	// An interface holding a nil pointer is no client. Dropping it here keeps
	// the typed refusal of every operation that needs the client.
	if isNilPointer(cfg.DEKClient) {
		cfg.DEKClient = nil
	}
	if isNilPointer(cfg.TenantBarrierClient) {
		cfg.TenantBarrierClient = nil
	}

	// Validate DEK client is provided when DEK isolation is enabled
	if cfg.Config.EnableDEKIsolation && cfg.DEKClient == nil {
		return nil, ErrInvalidRequest{Reason: "DEK client is required when EnableDEKIsolation is true"}
	}

	// CreateTenant has no way to apply a class, so a listed one would create a
	// tenant that silently has none.
	if len(cfg.IsolationClasses) > 0 {
		return nil, ErrConfigValidation{
			Field:  "IsolationClasses",
			Reason: fmt.Sprintf("class %q cannot be enforced", cfg.IsolationClasses[0]),
		}
	}

	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	m := &Manager{
		isolationClasses:    cfg.IsolationClasses,
		iamTenantClient:     cfg.IAMTenantClient,
		iamRoleClient:       cfg.IAMRoleClient,
		dekClient:           cfg.DEKClient,
		tenantBarrierClient: cfg.TenantBarrierClient,
		barrierManager:      cfg.BarrierManager,
		network:             cfg.Network,
		quotaEnforcer:       cfg.QuotaEnforcer,
		usageTracker:        cfg.UsageTracker,
		quotaStore:          cfg.QuotaStore,
		config:              cfg.Config,
		logger:              cfg.Logger,
	}

	return m, nil
}

// isNilPointer reports whether v is an interface holding a nil pointer.
func isNilPointer(v any) bool {
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

// rollbackTimeout bounds the undo of a failed CreateTenant or DeleteTenant.
const rollbackTimeout = 30 * time.Second

// CreateTenant creates a new tenant with full resource provisioning.
// A failed create is undone even when ctx is already cancelled or expired.
// Steps:
// 1. Create in QuicBaaS IAM
// 2. Initialize quotas
// 3. Create DEK (if enabled)
// 4. Attach the VRF (if a network identity is configured)
// 5. Initialize per-tenant barrier (if barrier client configured)
// 6. Store the requested quotas (if a quota store is configured)
func (m *Manager) CreateTenant(ctx context.Context, req *CreateTenantRequest) (*TenantEntity, error) {
	if req == nil {
		return nil, ErrInvalidRequest{Reason: "create request is required"}
	}

	if req.Name == "" {
		return nil, ErrInvalidRequest{Reason: "tenant name is required"}
	}

	if req.IsolationClass != "" {
		class, err := ParseIsolationClass(string(req.IsolationClass))
		if err != nil {
			return nil, err
		}
		if !slices.Contains(m.isolationClasses, class) {
			return nil, ErrIsolationClassUnavailable{Class: class}
		}
	}

	m.logger.Info("creating tenant",
		slog.String("name", req.Name),
		slog.String("display_name", req.DisplayName),
	)

	// Check if tenant already exists by name
	existingTenant, err := m.loadTenantByName(ctx, req.Name)
	if err == nil && existingTenant != nil {
		return nil, ErrTenantExists{Name: req.Name}
	}

	// Generate tenant ID
	tenantID := uuid.New().String()

	// Track resources for rollback
	var rollbackActions []func(context.Context)
	defer func() {
		if len(rollbackActions) == 0 {
			return
		}
		// The undo must not end with the request: a create cancelled after
		// step 1 would leave its IAM tenant holding the name.
		undoCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		// Execute rollback actions in reverse order if any remain
		for i := len(rollbackActions) - 1; i >= 0; i-- {
			rollbackActions[i](undoCtx)
		}
	}()

	// Step 1: Create tenant in QuicBaaS IAM. The mark precedes the record,
	// so every read that can see the record also sees the mark.
	m.uncacheable.Store(tenantID, struct{}{})
	iamTenant, err := m.createInIAM(ctx, tenantID, req.Name)
	if err != nil {
		m.uncacheable.Delete(tenantID)
		m.logger.Error("failed to create tenant in IAM",
			slog.String("name", req.Name),
			slog.Any("error", err),
		)
		return nil, ErrStorageFailed{Operation: "CreateTenant", Err: err}
	}

	rollbackActions = append(rollbackActions, func(ctx context.Context) {
		m.logger.Warn("rolling back IAM tenant creation",
			slog.String("tenant_id", tenantID),
		)
		if delErr := m.deleteFromIAM(ctx, tenantID); delErr != nil {
			m.logger.Error("failed to rollback IAM tenant",
				slog.String("tenant_id", tenantID),
				slog.Any("error", delErr),
			)
		}
		m.cache.Delete(tenantID)
	})

	// Step 1b: Provision the tenant's default roles. Users are mirrored
	// into IAM by role name, so a tenant without them cannot hold a user.
	if err := m.EnsureDefaultRoles(ctx, tenantID); err != nil {
		return nil, err
	}

	// Create entity from IAM response
	entity := FromIAM(iamTenant)
	entity.ID = tenantID
	entity.DisplayName = req.DisplayName
	if entity.DisplayName == "" {
		entity.DisplayName = req.Name
	}
	entity.State = StateCreated
	entity.Labels = req.Labels
	entity.Annotations = req.Annotations

	// Step 2: Initialize quotas
	entity.ComputeQuota = m.config.DefaultComputeQuota
	entity.NetworkQuota = m.config.DefaultNetworkQuota
	entity.StorageQuota = m.config.DefaultStorageQuota

	if req.ComputeQuota != nil {
		entity.ComputeQuota = *req.ComputeQuota
	}
	if req.NetworkQuota != nil {
		entity.NetworkQuota = *req.NetworkQuota
	}
	if req.StorageQuota != nil {
		entity.StorageQuota = *req.StorageQuota
	}

	// Step 3: Create DEK (if enabled)
	if m.config.EnableDEKIsolation {
		dekPath, err := m.ensureTenantDEK(ctx, tenantID)
		if err != nil {
			m.logger.Error("failed to create DEK",
				slog.String("tenant_id", tenantID),
				slog.Any("error", err),
			)
			return nil, ErrDEKOperationFailed{
				TenantID:  tenantID,
				Operation: "create",
				Err:       err,
			}
		}
		entity.DEKPath = dekPath

		m.logger.Info("DEK created for tenant",
			slog.String("tenant_id", tenantID),
			slog.String("dek_path", dekPath),
		)

		rollbackActions = append(rollbackActions, func(ctx context.Context) {
			m.logger.Warn("rolling back DEK creation",
				slog.String("tenant_id", tenantID),
			)
			if delErr := m.deleteTenantDEK(ctx, tenantID); delErr != nil {
				m.logger.Error("failed to rollback DEK",
					slog.String("tenant_id", tenantID),
					slog.Any("error", delErr),
				)
			}
		})
	}

	// Step 4: Attach the VRF. It goes on the returned copy only: the cache
	// never holds it.
	var vrf *VRFInfo
	if m.network != nil {
		// The undo is registered before the attach: an attach that is cut
		// off can fail with its record already written. Detaching a tenant
		// without a VRF passes.
		rollbackActions = append(rollbackActions, func(ctx context.Context) {
			m.logger.Warn("rolling back VRF attachment",
				slog.String("tenant_id", tenantID),
			)
			if detachErr := m.detachVRF(ctx, tenantID); detachErr != nil {
				m.logger.Error("failed to rollback VRF",
					slog.String("tenant_id", tenantID),
					slog.Any("error", detachErr),
				)
			}
		})

		info, err := m.network.Attach(ctx, tenantID)
		if err != nil {
			m.logger.Error("failed to attach VRF",
				slog.String("tenant_id", tenantID),
				slog.Any("error", err),
			)
			return nil, ErrVRFOperationFailed{TenantID: tenantID, Operation: "attach", Err: err}
		}
		vrf = &info

		m.logger.Info("VRF attached to tenant",
			slog.String("tenant_id", tenantID),
			slog.String("vrf", info.Name),
			slog.Uint64("l3vni", uint64(info.L3VNI)),
		)
	}

	// Step 5: Initialize per-tenant barrier (non-fatal on failure)
	if m.tenantBarrierClient != nil {
		if barrierErr := m.initTenantBarrierInternal(ctx, tenantID); barrierErr != nil {
			m.logger.Warn("failed to initialize per-tenant barrier during creation; barrier can be initialized later",
				slog.String("tenant_id", tenantID),
				slog.Any("error", barrierErr),
			)
		} else {
			m.logger.Info("per-tenant barrier initialized",
				slog.String("tenant_id", tenantID),
			)
		}
	}

	// Step 6: Store the quotas the request carries. A tenant with none keeps
	// no record and has the defaults. Last, so an undone create leaves none.
	if req.ComputeQuota != nil || req.NetworkQuota != nil || req.StorageQuota != nil {
		if err := m.storeLimits(ctx, entity); err != nil {
			return nil, err
		}
	}

	// Transition to active state
	if err := entity.SetState(StateActive); err != nil {
		return nil, err
	}

	// Store in cache, then let reads cache the tenant: they keep the entry
	// they find.
	m.cache.Store(tenantID, entity)
	m.uncacheable.Delete(tenantID)

	// Clear rollback actions since we succeeded
	rollbackActions = nil

	m.logger.Info("tenant created successfully",
		slog.String("tenant_id", tenantID),
		slog.String("name", req.Name),
		slog.String("dek_path", entity.DEKPath),
	)

	created := entity.Clone()
	created.VRF = vrf
	return created, nil
}

// cacheRead caches a tenant read from IAM and returns the record to answer
// with. held reports that the manager already had a record: that one is the
// richer (IAM carries no lifecycle state, quotas, labels or annotations), so
// it is returned and never replaced.
func (m *Manager) cacheRead(entity *TenantEntity) (record *TenantEntity, held bool) {
	if cached, ok := m.cache.Load(entity.ID); ok {
		return cached.(*TenantEntity), true
	}
	if _, ok := m.uncacheable.Load(entity.ID); ok {
		return entity, false
	}
	cached, held := m.cache.LoadOrStore(entity.ID, entity)
	return cached.(*TenantEntity), held
}

// GetTenant retrieves a tenant by ID, with its VRF. An ID that IAM does not
// hold is ErrTenantNotFound; an IAM that cannot answer is ErrStorageFailed.
func (m *Manager) GetTenant(ctx context.Context, id string) (*TenantEntity, error) {
	entity, err := m.loadTenant(ctx, id)
	if err != nil {
		return nil, err
	}
	return m.withVRF(ctx, entity)
}

// loadTenant retrieves a tenant by ID without its VRF, so an operation that
// does not need the VRF does not depend on the network identity.
func (m *Manager) loadTenant(ctx context.Context, id string) (*TenantEntity, error) {
	if id == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	// Check cache first
	if cached, ok := m.cache.Load(id); ok {
		entity := cached.(*TenantEntity)
		return entity.Clone(), nil
	}

	// Fetch from IAM
	iamTenant, err := m.getFromIAM(ctx, id)
	if err != nil {
		if isTenantAbsent(err) {
			return nil, ErrTenantNotFound{ID: id}
		}
		return nil, ErrStorageFailed{Operation: "get tenant from IAM", Err: err}
	}

	entity := FromIAM(iamTenant)

	// Enrich with DEK path
	if m.config.EnableDEKIsolation {
		entity.DEKPath = BuildDEKPath(id)
	}

	record, _ := m.cacheRead(entity)

	return record.Clone(), nil
}

// GetTenantByName retrieves a tenant by name, with its VRF.
func (m *Manager) GetTenantByName(ctx context.Context, name string) (*TenantEntity, error) {
	entity, err := m.loadTenantByName(ctx, name)
	if err != nil {
		return nil, err
	}
	return m.withVRF(ctx, entity)
}

// loadTenantByName retrieves a tenant by name without its VRF.
func (m *Manager) loadTenantByName(ctx context.Context, name string) (*TenantEntity, error) {
	if name == "" {
		return nil, ErrInvalidRequest{Reason: "tenant name is required"}
	}

	// Search cache first
	var found *TenantEntity
	m.cache.Range(func(key, value any) bool {
		entity := value.(*TenantEntity)
		if entity.Name == name {
			found = entity
			return false
		}
		return true
	})

	if found != nil {
		return found.Clone(), nil
	}

	// Fetch from IAM. Only a walk that finds no such name is not-found; a
	// failing IAM (an outage) is reported as the backend failure it is.
	iamTenant, err := m.getFromIAMByName(ctx, name)
	if err != nil {
		var notFound ErrTenantNotFound
		if errors.As(err, &notFound) {
			return nil, ErrTenantNotFound{Name: name}
		}
		return nil, ErrStorageFailed{Operation: "get tenant by name from IAM", Err: err}
	}

	entity := FromIAM(iamTenant)

	// Enrich with DEK path
	if m.config.EnableDEKIsolation {
		entity.DEKPath = BuildDEKPath(entity.ID)
	}

	// The IAM record holds no lifecycle state, and the SDK rewrites its
	// name to the DisplayName on update, so a by-name hit on a tenant this
	// manager already holds is answered from the cached record and never
	// replaces it. A name the cached record does not carry is a display
	// name, not the tenant's name.
	record, held := m.cacheRead(entity)
	if held && record.Name != name {
		return nil, ErrTenantNotFound{Name: name}
	}

	return record.Clone(), nil
}

// ListTenants lists all tenants with pagination.
func (m *Manager) ListTenants(ctx context.Context, limit, offset int) ([]*TenantEntity, int, error) {
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	// List from IAM
	tenants, total, err := m.listFromIAM(ctx, limit, offset)
	if err != nil {
		return nil, 0, ErrStorageFailed{Operation: "ListTenants", Err: err}
	}

	entities := make([]*TenantEntity, 0, len(tenants))
	for _, t := range tenants {
		entity := FromIAM(&t)

		// Enrich with DEK path
		if m.config.EnableDEKIsolation {
			entity.DEKPath = BuildDEKPath(entity.ID)
		}

		record, _ := m.cacheRead(entity)
		entities = append(entities, record.Clone())
	}

	for _, entity := range entities {
		if _, err := m.withVRF(ctx, entity); err != nil {
			return nil, 0, err
		}
	}

	return entities, total, nil
}

// UpdateTenant updates tenant metadata.
func (m *Manager) UpdateTenant(ctx context.Context, id string, req *UpdateTenantRequest) (*TenantEntity, error) {
	if id == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}
	if req == nil {
		return nil, ErrInvalidRequest{Reason: "update request is required"}
	}

	entity, err := m.GetTenant(ctx, id)
	if err != nil {
		return nil, err
	}

	// The VRF goes back on the returned copy only: the cache never holds it.
	vrf := entity.VRF
	entity.VRF = nil

	m.logger.Info("updating tenant",
		slog.String("tenant_id", id),
	)

	// Apply updates
	if req.DisplayName != nil {
		entity.DisplayName = *req.DisplayName
	}

	if req.Labels != nil {
		entity.Labels = req.Labels
	}

	if req.Annotations != nil {
		entity.Annotations = req.Annotations
	}

	entity.UpdatedAt = time.Now()

	// Update in IAM
	if err := m.updateInIAM(ctx, entity); err != nil {
		return nil, ErrStorageFailed{Operation: "UpdateTenant", Err: err}
	}

	// Update cache
	m.cache.Store(id, entity)

	m.logger.Info("tenant updated successfully",
		slog.String("tenant_id", id),
	)

	updated := entity.Clone()
	updated.VRF = vrf
	return updated, nil
}

// DeleteTenant deletes a tenant and all its resources.
// Steps:
// 1. Set state to deleting
// 2. Detach the VRF
// 3. Delete DEK
// 4. Seal the per-tenant barrier
// 5. Delete from QuicBaaS IAM
//
// When step 5 fails and the tenant still exists, a VRF is attached again,
// even when ctx is already cancelled or expired. Its number can differ from
// the one step 2 freed. If that fails too, the returned error holds both.
func (m *Manager) DeleteTenant(ctx context.Context, id string) error {
	if id == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	entity, err := m.loadTenant(ctx, id)
	if err != nil {
		return err
	}

	m.logger.Info("deleting tenant",
		slog.String("tenant_id", id),
		slog.String("name", entity.Name),
	)

	// Step 1: Set state to deleting
	if err := entity.SetState(StateDeleting); err != nil {
		return err
	}
	m.cache.Store(id, entity)

	// Step 2: Detach the VRF. A failure stops the delete before anything is
	// destroyed: once the tenant is gone nothing would name its VRF record
	// again, and the number would never be freed. The delete can be run again.
	// Step 5 attaches a VRF again when the tenant outlives the delete.
	if err := m.detachVRF(ctx, id); err != nil {
		m.logger.Error("failed to detach VRF",
			slog.String("tenant_id", id),
			slog.Any("error", err),
		)
		return err
	}

	// Step 3: Delete DEK
	if m.config.EnableDEKIsolation && entity.DEKPath != "" {
		if err := m.deleteTenantDEK(ctx, id); err != nil {
			m.logger.Error("failed to delete DEK",
				slog.String("tenant_id", id),
				slog.String("dek_path", entity.DEKPath),
				slog.Any("error", err),
			)
			// Continue with deletion, log the error
		} else {
			m.logger.Info("DEK deleted for tenant",
				slog.String("tenant_id", id),
				slog.String("dek_path", entity.DEKPath),
			)
		}
	}

	// Step 4: Seal the per-tenant barrier before IAM tenant deletion so any
	// in-flight reads/writes are refused while the metadata cleanup runs.
	// A failed seal is logged but does not block deletion — the IAM delete
	// below removes the underlying QRDB tenant record which implicitly
	// tears down the barrier registry entry.
	if m.tenantBarrierClient != nil {
		sealReq := &quicbaassdk.QRDBTenantBarrierSealRequest{TenantID: id}
		if err := m.tenantBarrierClient.TenantBarrierSeal(ctx, sealReq); err != nil {
			m.logger.Warn("failed to seal per-tenant barrier before delete",
				slog.String("tenant_id", id),
				slog.Any("error", err),
			)
		} else {
			m.logger.Info("per-tenant barrier sealed before IAM delete",
				slog.String("tenant_id", id),
			)
		}
	}

	// Step 5: Delete from QuicBaaS IAM. When that fails and the tenant is
	// still there, it gets a VRF again before the error is returned.
	if err := m.deleteFromIAM(ctx, id); err != nil {
		m.logger.Error("failed to delete tenant from IAM",
			slog.String("tenant_id", id),
			slog.Any("error", err),
		)
		return ErrStorageFailed{Operation: "DeleteTenant", Err: errors.Join(err, m.reattachVRF(ctx, id, err))}
	}

	// Remove from cache
	m.cache.Delete(id)
	m.vrfWarned.Delete(id)

	// Invalidate usage tracker cache
	if m.usageTracker != nil {
		m.usageTracker.Invalidate(id)
	}

	m.logger.Info("tenant deleted successfully",
		slog.String("tenant_id", id),
		slog.String("name", entity.Name),
	)

	return nil
}

// SuspendTenant moves a tenant to the suspended state. Blocking the
// tenant's traffic belongs to its VRF; until a VRF is programmed on the
// gateways, suspension is a state change only.
func (m *Manager) SuspendTenant(ctx context.Context, id string) error {
	if id == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	entity, err := m.loadTenant(ctx, id)
	if err != nil {
		return err
	}

	m.logger.Info("suspending tenant",
		slog.String("tenant_id", id),
		slog.String("name", entity.Name),
	)

	// Transition state
	if err := entity.SetState(StateSuspended); err != nil {
		return err
	}

	// Update cache
	entity.UpdatedAt = time.Now()
	m.cache.Store(id, entity)

	m.logger.Info("tenant suspended successfully",
		slog.String("tenant_id", id),
	)

	return nil
}

// ResumeTenant resumes a suspended tenant.
func (m *Manager) ResumeTenant(ctx context.Context, id string) error {
	if id == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	entity, err := m.loadTenant(ctx, id)
	if err != nil {
		return err
	}

	// Resuming an active tenant is a same-state transition: it succeeds
	// without a change so a retried resume never fails
	// (docs/tenant/engineering.md §2 rule 3).
	if entity.State == StateActive {
		return nil
	}

	if entity.State != StateSuspended {
		return ErrInvalidTransition{
			From: entity.State,
			To:   StateActive,
		}
	}

	m.logger.Info("resuming tenant",
		slog.String("tenant_id", id),
		slog.String("name", entity.Name),
	)

	// Transition state
	if err := entity.SetState(StateActive); err != nil {
		return err
	}

	// Update cache
	entity.UpdatedAt = time.Now()
	m.cache.Store(id, entity)

	m.logger.Info("tenant resumed successfully",
		slog.String("tenant_id", id),
	)

	return nil
}

// storeLimits writes the entity's limits to the tenant's stored quota record
// and leaves the rest of the record as it is. Without a quota store it does
// nothing.
func (m *Manager) storeLimits(ctx context.Context, entity *TenantEntity) error {
	if m.quotaStore == nil {
		return nil
	}
	err := m.quotaStore.UpdateRecord(ctx, entity.ID, func(record *quota.Record) error {
		// The entity has no volume count, so a stored one is kept.
		limits := quota.TenantQuotas{}
		if record.Limits != nil {
			limits = *record.Limits
		}
		limits.TenantID = entity.ID
		limits.Compute = quota.ComputeQuota{
			MaxVMs:        entity.ComputeQuota.MaxVMs,
			MaxContainers: entity.ComputeQuota.MaxContainers,
			MaxVCPUs:      entity.ComputeQuota.MaxVCPUs,
			MaxMemoryMB:   entity.ComputeQuota.MaxMemoryMB,
		}
		limits.Network = quota.NetworkQuota{
			MaxBridges:       entity.NetworkQuota.MaxBridges,
			MaxPorts:         entity.NetworkQuota.MaxPorts,
			MaxBandwidthMbps: entity.NetworkQuota.MaxBandwidthMbps,
		}
		limits.Storage.MaxDiskGB = entity.ComputeQuota.MaxDiskGB
		limits.Storage.MaxSnapshots = entity.StorageQuota.MaxSnapshots
		limits.UpdatedAt = time.Now().UTC()
		record.Limits = &limits
		record.MaxVolumesGB = entity.StorageQuota.MaxVolumesGB
		return nil
	})
	if err != nil {
		return ErrStorageFailed{Operation: "store tenant quotas", Err: err}
	}
	return nil
}

// loadLimits sets the entity's limits from the tenant's stored quota record,
// or from the configured defaults when no limits are stored. Without a quota
// store the entity keeps the limits it has.
func (m *Manager) loadLimits(ctx context.Context, entity *TenantEntity) error {
	if m.quotaStore == nil {
		return nil
	}
	record, err := m.quotaStore.GetRecord(ctx, entity.ID)
	var absent quota.ErrTenantNotFound
	if err != nil && !errors.As(err, &absent) {
		return ErrStorageFailed{Operation: "read tenant quotas", Err: err}
	}
	if err != nil || record.Limits == nil {
		entity.ComputeQuota.SetLimits(m.config.DefaultComputeQuota)
		entity.NetworkQuota.SetLimits(m.config.DefaultNetworkQuota)
		entity.StorageQuota.SetLimits(m.config.DefaultStorageQuota)
		return nil
	}
	limits := record.Limits
	entity.ComputeQuota.SetLimits(ComputeQuota{
		MaxVMs:        limits.Compute.MaxVMs,
		MaxContainers: limits.Compute.MaxContainers,
		MaxVCPUs:      limits.Compute.MaxVCPUs,
		MaxMemoryMB:   limits.Compute.MaxMemoryMB,
		MaxDiskGB:     limits.Storage.MaxDiskGB,
	})
	entity.NetworkQuota.SetLimits(NetworkQuota{
		MaxBridges:       limits.Network.MaxBridges,
		MaxPorts:         limits.Network.MaxPorts,
		MaxBandwidthMbps: limits.Network.MaxBandwidthMbps,
	})
	entity.StorageQuota.SetLimits(StorageQuota{
		MaxVolumesGB: record.MaxVolumesGB,
		MaxSnapshots: limits.Storage.MaxSnapshots,
	})
	return nil
}

// GetQuotas returns tenant quotas. With a quota store the limits are the
// stored ones, or the configured defaults for a tenant that has none.
func (m *Manager) GetQuotas(ctx context.Context, tenantID string) (*TenantQuotas, error) {
	entity, err := m.loadTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if err := m.loadLimits(ctx, entity); err != nil {
		return nil, err
	}

	return &TenantQuotas{
		Compute: entity.ComputeQuota,
		Network: entity.NetworkQuota,
		Storage: entity.StorageQuota,
	}, nil
}

// UpdateQuotas updates tenant quotas.
func (m *Manager) UpdateQuotas(ctx context.Context, tenantID string, quotas *TenantQuotas) error {
	if quotas == nil {
		return ErrInvalidRequest{Reason: "quotas are required"}
	}

	entity, err := m.loadTenant(ctx, tenantID)
	if err != nil {
		return err
	}

	m.logger.Info("updating tenant quotas",
		slog.String("tenant_id", tenantID),
	)

	// Only limits come from the request; the usage counters are the
	// tenant's own and survive every update.
	entity.ComputeQuota.SetLimits(quotas.Compute)
	entity.NetworkQuota.SetLimits(quotas.Network)
	entity.StorageQuota.SetLimits(quotas.Storage)
	entity.UpdatedAt = time.Now()

	// The stored record first: limits the store refused are not in force.
	if err := m.storeLimits(ctx, entity); err != nil {
		return err
	}

	// Update cache
	m.cache.Store(tenantID, entity)

	m.logger.Info("tenant quotas updated successfully",
		slog.String("tenant_id", tenantID),
	)

	return nil
}

// GetUsage returns tenant resource usage. When the usage tracker is not
// configured (e.g. on a daemon wired with IAM-only tenant management),
// the manager returns a zero-valued TenantUsage for an existing tenant
// rather than an error so dashboards and admin tools can still render
// the page without the optional quota subsystem online.
func (m *Manager) GetUsage(ctx context.Context, tenantID string) (*quota.TenantUsage, error) {
	if m.usageTracker == nil {
		if _, err := m.loadTenant(ctx, tenantID); err != nil {
			return nil, err
		}
		return &quota.TenantUsage{TenantID: tenantID, Timestamp: time.Now()}, nil
	}

	return m.usageTracker.GetAllUsage(ctx, tenantID)
}

// entityAvailable maps a quota resource to the capacity a tenant entity
// still has for it. Volumes are absent: the entity tracks volume capacity
// in GB, not a volume count.
var entityAvailable = map[quota.ResourceType]func(*TenantEntity) int64{
	quota.ResourceVMs:        func(t *TenantEntity) int64 { return t.ComputeQuota.AvailableVMs() },
	quota.ResourceContainers: func(t *TenantEntity) int64 { return t.ComputeQuota.AvailableContainers() },
	quota.ResourceVCPUs:      func(t *TenantEntity) int64 { return t.ComputeQuota.AvailableVCPUs() },
	quota.ResourceMemory:     func(t *TenantEntity) int64 { return t.ComputeQuota.AvailableMemoryMB() },
	quota.ResourceDisk:       func(t *TenantEntity) int64 { return t.ComputeQuota.AvailableDiskGB() },
	quota.ResourceBridges:    func(t *TenantEntity) int64 { return t.NetworkQuota.AvailableBridges() },
	quota.ResourcePorts:      func(t *TenantEntity) int64 { return t.NetworkQuota.AvailablePorts() },
	quota.ResourceBandwidth:  func(t *TenantEntity) int64 { return t.NetworkQuota.MaxBandwidthMbps },
	quota.ResourceSnapshots:  func(t *TenantEntity) int64 { return t.StorageQuota.AvailableSnapshots() },
}

// CheckQuota checks if a resource request can be fulfilled. Without a
// quota enforcer (IAM-only tenant management) the tenant entity's own
// quotas, as set by CreateTenant and UpdateQuotas, are the limits.
func (m *Manager) CheckQuota(ctx context.Context, tenantID string, resource quota.ResourceType, amount int64) error {
	if m.quotaEnforcer != nil {
		return m.quotaEnforcer.CheckQuota(ctx, tenantID, resource, amount)
	}

	entity, err := m.loadTenant(ctx, tenantID)
	if err != nil {
		return err
	}

	available, ok := entityAvailable[resource]
	if !ok {
		return ErrInvalidRequest{Reason: fmt.Sprintf("resource %q is not tracked without a quota enforcer", resource)}
	}

	if remaining := available(entity); amount > remaining {
		return ErrQuotaExceeded{
			TenantID:  tenantID,
			Resource:  string(resource),
			Requested: amount,
			Available: remaining,
		}
	}
	return nil
}

// ReserveQuota reserves quota for a pending resource creation.
func (m *Manager) ReserveQuota(ctx context.Context, tenantID string, resource quota.ResourceType, amount int64) (*quota.Reservation, error) {
	if m.quotaEnforcer == nil {
		return nil, ErrInvalidRequest{Reason: "quota enforcer not configured"}
	}

	return m.quotaEnforcer.Reserve(ctx, tenantID, resource, amount)
}

// CommitQuota commits a quota reservation.
func (m *Manager) CommitQuota(ctx context.Context, reservationID string) error {
	if m.quotaEnforcer == nil {
		return ErrInvalidRequest{Reason: "quota enforcer not configured"}
	}

	return m.quotaEnforcer.Commit(ctx, reservationID)
}

// ReleaseQuota releases a quota reservation or used quota.
func (m *Manager) ReleaseQuota(ctx context.Context, reservationID string) error {
	if m.quotaEnforcer == nil {
		return ErrInvalidRequest{Reason: "quota enforcer not configured"}
	}

	return m.quotaEnforcer.Release(ctx, reservationID)
}

// RotateTenantDEK rotates the DEK for a tenant.
//
// Deprecated: Use RotateTenantDEKWithOptions for full rotation result.
func (m *Manager) RotateTenantDEK(ctx context.Context, tenantID string) error {
	_, err := m.RotateTenantDEKWithOptions(ctx, tenantID, false)
	return err
}

// RotateTenantDEKWithOptions rotates the DEK for a tenant with additional options.
// If background is true, the rotation will be performed asynchronously.
// Returns a DEKRotationResult containing the old and new version numbers.
func (m *Manager) RotateTenantDEKWithOptions(ctx context.Context, tenantID string, background bool) (*DEKRotationResult, error) {
	if tenantID == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	if !m.config.EnableDEKIsolation {
		return nil, ErrInvalidRequest{Reason: "DEK isolation is not enabled"}
	}

	if m.dekClient == nil {
		return nil, ErrInvalidRequest{Reason: "DEK client is not configured"}
	}

	entity, err := m.loadTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	if entity.DEKPath == "" {
		return nil, ErrInvalidRequest{Reason: "tenant has no DEK configured"}
	}

	m.logger.Info("rotating tenant DEK",
		slog.String("tenant_id", tenantID),
		slog.String("dek_path", entity.DEKPath),
		slog.Bool("background", background),
	)

	req := &RotateTenantDEKRequest{
		TenantID:              tenantID,
		Reason:                fmt.Sprintf("tenant DEK rotation for %s", tenantID),
		AutoStartReencryption: background,
	}

	resp, err := m.dekClient.RotateTenantDEK(ctx, req)
	if err != nil {
		m.logger.Error("failed to rotate DEK",
			slog.String("tenant_id", tenantID),
			slog.String("dek_path", entity.DEKPath),
			slog.Any("error", err),
		)
		return nil, ErrDEKOperationFailed{
			TenantID:  tenantID,
			Operation: "rotate",
			Err:       err,
		}
	}

	m.logger.Info("DEK rotated successfully",
		slog.String("tenant_id", tenantID),
		slog.String("dek_path", entity.DEKPath),
		slog.Uint64("old_version", resp.OldVersion),
		slog.Uint64("new_version", resp.NewVersion),
	)

	return &DEKRotationResult{
		TenantID:   tenantID,
		OldVersion: uint32(resp.OldVersion),
		NewVersion: uint32(resp.NewVersion),
		Timestamp:  resp.RotatedAt,
	}, nil
}

// GetTenantDEKStatus returns the status of a tenant's DEK.
func (m *Manager) GetTenantDEKStatus(ctx context.Context, tenantID string) (*DEKStatus, error) {
	if tenantID == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	if !m.config.EnableDEKIsolation {
		return nil, ErrInvalidRequest{Reason: "DEK isolation is not enabled"}
	}

	if m.dekClient == nil {
		return nil, ErrInvalidRequest{Reason: "DEK client is not configured"}
	}

	entity, err := m.loadTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	if entity.DEKPath == "" {
		return nil, ErrInvalidRequest{Reason: "tenant has no DEK configured"}
	}

	resp, err := m.dekClient.TenantDEKStatus(ctx, &TenantDEKStatusRequest{TenantID: tenantID})
	if err != nil {
		m.logger.Error("failed to get DEK status",
			slog.String("tenant_id", tenantID),
			slog.String("dek_path", entity.DEKPath),
			slog.Any("error", err),
		)
		return nil, ErrDEKOperationFailed{
			TenantID:  tenantID,
			Operation: "status",
			Err:       err,
		}
	}

	status := &DEKStatus{
		Path:      entity.DEKPath,
		Algorithm: resp.Algorithm,
		Version:   resp.CurrentVersion,
		CreatedAt: resp.CreatedAt,
	}

	if resp.RotatedAt != nil {
		status.RotatedAt = *resp.RotatedAt
	}

	// Include re-encryption progress if available
	if resp.ReencryptionInProgress {
		status.ReencryptProgress = &ReencryptionProgress{
			InProgress: true,
		}
	}

	return status, nil
}

// ---------------------------------------------------------------------------
// Per-tenant barrier operations
// ---------------------------------------------------------------------------

// InitTenantBarrier explicitly initializes the per-tenant barrier for the
// given tenant. This is useful when the automatic initialization during
// CreateTenant was skipped or failed.
func (m *Manager) InitTenantBarrier(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	if m.tenantBarrierClient == nil {
		return ErrInvalidRequest{Reason: "tenant barrier client is not configured"}
	}

	// Verify tenant exists
	if _, err := m.loadTenant(ctx, tenantID); err != nil {
		return err
	}

	return m.initTenantBarrierInternal(ctx, tenantID)
}

// UnsealTenantBarrier explicitly unseals a per-tenant barrier using the
// provided key material.
func (m *Manager) UnsealTenantBarrier(ctx context.Context, tenantID string, key []byte) error {
	if tenantID == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	if len(key) == 0 {
		return ErrInvalidRequest{Reason: "unseal key is required"}
	}

	if m.tenantBarrierClient == nil {
		return ErrInvalidRequest{Reason: "tenant barrier client is not configured"}
	}

	// Verify tenant exists
	if _, err := m.loadTenant(ctx, tenantID); err != nil {
		return err
	}

	req := &quicbaassdk.QRDBTenantBarrierUnsealRequest{
		TenantID: tenantID,
		Key:      key,
	}

	if err := m.tenantBarrierClient.TenantBarrierUnseal(ctx, req); err != nil {
		return ErrBarrierOperationFailed{
			TenantID:  tenantID,
			Operation: "unseal",
			Err:       err,
		}
	}

	m.logger.Info("per-tenant barrier unsealed",
		slog.String("tenant_id", tenantID),
	)

	return nil
}

// SealTenantBarrier seals a per-tenant barrier, returning it to the sealed
// state. Subsequent reads and writes against the tenant's namespace fail
// until the barrier is unsealed again via UnsealTenantBarrier. The tenant
// must exist and its barrier must have been previously initialized.
func (m *Manager) SealTenantBarrier(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}
	if m.tenantBarrierClient == nil {
		return ErrBarrierNotSupported{Operation: "SealTenantBarrier"}
	}

	req := &quicbaassdk.QRDBTenantBarrierSealRequest{TenantID: tenantID}
	if err := m.tenantBarrierClient.TenantBarrierSeal(ctx, req); err != nil {
		return ErrStorageFailed{Operation: "SealTenantBarrier", Err: err}
	}

	m.logger.Info("per-tenant barrier sealed", slog.String("tenant_id", tenantID))

	return nil
}

// TenantBarrierStatus returns the current sealed/initialized state and active
// strategy metadata of a per-tenant barrier. When the barrier has never been
// registered the response carries Sealed=true, Initialized=false, and an
// empty Strategy — callers can use the Initialized flag to decide whether to
// call InitTenantBarrier first.
func (m *Manager) TenantBarrierStatus(ctx context.Context, tenantID string) (*TenantBarrierState, error) {
	if tenantID == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}
	if m.tenantBarrierClient == nil {
		return nil, ErrBarrierNotSupported{Operation: "TenantBarrierStatus"}
	}

	req := &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: tenantID}
	resp, err := m.tenantBarrierClient.TenantBarrierStatus(ctx, req)
	if err != nil {
		return nil, ErrStorageFailed{Operation: "TenantBarrierStatus", Err: err}
	}
	if resp == nil {
		return nil, ErrStorageFailed{Operation: "TenantBarrierStatus", Err: ErrNilBarrierStatus}
	}

	return &TenantBarrierState{
		TenantID:       resp.TenantID,
		Sealed:         resp.Sealed,
		Initialized:    resp.Initialized,
		Strategy:       resp.Strategy,
		HardwareBacked: resp.HardwareBacked,
	}, nil
}

// BarrierManager returns the platform barrier manager, or nil if not configured.
func (m *Manager) BarrierManager() *barrier.Manager {
	return m.barrierManager
}

// BarrierConfigured reports whether the manager has a tenant barrier client.
// Without one it refuses every tenant barrier operation.
func (m *Manager) BarrierConfigured() bool {
	return m != nil && m.tenantBarrierClient != nil
}

// TenantKeyConfigured reports whether the manager can rotate and describe a
// tenant's data encryption key: DEK isolation is enabled and there is a DEK
// client. Otherwise it refuses both operations.
func (m *Manager) TenantKeyConfigured() bool {
	return m != nil && m.config.EnableDEKIsolation && m.dekClient != nil
}

// ---------------------------------------------------------------------------
// Sync and cache operations
// ---------------------------------------------------------------------------

// Sync synchronizes manager state with external systems. A usage counter
// that could not be stored is returned as an error, after the remaining steps
// have run.
func (m *Manager) Sync(ctx context.Context) error {
	m.logger.Info("synchronizing manager state")

	// Sync usage tracker
	var syncErr error
	if m.usageTracker != nil {
		if err := m.usageTracker.SyncAll(ctx); err != nil {
			m.logger.Error("failed to sync usage tracker",
				slog.Any("error", err),
			)
			syncErr = ErrStorageFailed{Operation: "sync usage", Err: err}
		}
	}

	// Clean up expired quota reservations
	if m.quotaEnforcer != nil {
		cleaned := m.quotaEnforcer.CleanupExpiredReservations()
		if cleaned > 0 {
			m.logger.Info("cleaned up expired reservations",
				slog.Int("count", cleaned),
			)
		}
	}

	if syncErr != nil {
		return syncErr
	}

	m.logger.Info("manager state synchronized")

	return nil
}

// InvalidateCache clears the tenant cache for a specific tenant or all tenants.
func (m *Manager) InvalidateCache(tenantID string) {
	if tenantID == "" {
		// Clear all cache entries
		m.cache.Range(func(key, _ any) bool {
			m.cache.Delete(key)
			return true
		})
		m.logger.Debug("cleared all tenant cache entries")
	} else {
		m.cache.Delete(tenantID)
		m.logger.Debug("cleared tenant cache entry",
			slog.String("tenant_id", tenantID),
		)
	}
}

// GetCacheSize returns the number of cached tenant entities.
func (m *Manager) GetCacheSize() int {
	count := 0
	m.cache.Range(func(_, _ any) bool {
		count++
		return true
	})
	return count
}

// ---------------------------------------------------------------------------
// IAM integration methods (using go-quicbaas SDK)
// ---------------------------------------------------------------------------

func (m *Manager) createInIAM(ctx context.Context, id, name string) (*iam.Tenant, error) {
	req := &iam.CreateTenantRequest{
		ID:   id,
		Name: name,
	}

	tenant, err := m.iamTenantClient.Create(ctx, req)
	if err != nil {
		return nil, err
	}

	return tenant, nil
}

// EnsureDefaultRoles provisions the IAM tenant's built-in roles through the
// SDK. It is idempotent: on a tenant that already carries them it writes
// nothing, and it never alters a custom role. CreateTenant calls it for every
// new tenant; the startup user reconcile calls it for tenants created before
// the roles were provisioned.
func (m *Manager) EnsureDefaultRoles(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	resp, err := m.iamRoleClient.Reconcile(ctx, tenantID)
	if err != nil {
		m.logger.Error("failed to provision default IAM roles",
			slog.String("tenant_id", tenantID),
			slog.Any("error", err),
		)
		return ErrDefaultRolesFailed{TenantID: tenantID, Err: err}
	}

	if resp != nil && resp.Changed {
		created := make([]string, 0, len(resp.Roles))
		for _, role := range resp.Roles {
			if role.Created {
				created = append(created, role.Name)
			}
		}
		m.logger.Info("provisioned default IAM roles",
			slog.String("tenant_id", tenantID),
			slog.Any("created", created),
		)
	}

	return nil
}

func (m *Manager) getFromIAM(ctx context.Context, id string) (*iam.Tenant, error) {
	tenant, err := m.iamTenantClient.Get(ctx, id)
	if err != nil {
		return nil, err
	}

	return tenant, nil
}

// isTenantAbsent reports whether an IAM Get error means that no tenant has
// the ID: IAM holds none, or the ID is malformed, so none can have it. The
// SDK transports answer with the SDK error or a gRPC status; the embedded
// transport passes the server's error through, which the SDK exposes as
// DatabaseError. An SDK code decides alone: the error it wraps is only its
// cause.
func isTenantAbsent(err error) bool {
	switch sdkerrors.Code(err) {
	case sdkerrors.CodeNotFound, sdkerrors.CodeInvalidInput:
		return true
	case sdkerrors.CodeUnknown:
		// No SDK classification: the status or the server error decides.
	default:
		return false
	}
	if status.Code(err) == codes.NotFound {
		return true
	}
	var serverErr *quicbaassdk.DatabaseError
	if !quicbaassdk.IsDatabaseError(err, &serverErr) {
		return false
	}
	// The SDK names no invalid-input database code, so its string is
	// compared. The code's HTTP status is too wide: 400 also covers a missing
	// tenant or user context, which says nothing about the tenant.
	return serverErr.Code == quicbaassdk.ErrNotFound || serverErr.Code.String() == "invalid_input"
}

func (m *Manager) getFromIAMByName(ctx context.Context, name string) (*iam.Tenant, error) {
	var found *iam.Tenant
	err := m.walkIAMTenants(ctx, func(t *iam.Tenant, _ int) bool {
		if t.Name == name {
			found = t
			return false
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, ErrTenantNotFound{Name: name}
	}
	return found, nil
}

// walkIAMTenants reads every IAM tenant once, sorts them by ID and calls
// visit with each tenant and the number of tenants read. The walk stops
// when visit returns false.
func (m *Manager) walkIAMTenants(ctx context.Context, visit func(t *iam.Tenant, total int) bool) error {
	// The pinned embedded SDK ignores PageToken and returns no Pagination,
	// so the walk reads the whole list once (PageSize 0) and the total is
	// its length, as QuicBaaSIAMAdapter.ListTenants does.
	resp, err := m.iamTenantClient.List(ctx, &iam.ListTenantsRequest{})
	if err != nil {
		return err
	}
	all := resp.Tenants
	sort.SliceStable(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	for i := range all {
		if !visit(&all[i], len(all)) {
			return nil
		}
	}
	return nil
}

func (m *Manager) listFromIAM(ctx context.Context, limit, offset int) ([]iam.Tenant, int, error) {
	// IAM pages by token, so skip the first offset tenants across pages
	// and collect up to limit.
	var (
		tenants []iam.Tenant
		total   int
		skipped int
	)
	err := m.walkIAMTenants(ctx, func(t *iam.Tenant, pageTotal int) bool {
		total = pageTotal
		if limit <= 0 {
			return false
		}
		if skipped < offset {
			skipped++
			return true
		}
		tenants = append(tenants, *t)
		return len(tenants) < limit
	})
	if err != nil {
		return nil, 0, err
	}
	return tenants, total, nil
}

func (m *Manager) updateInIAM(ctx context.Context, entity *TenantEntity) error {
	req := &iam.UpdateTenantRequest{
		DisplayName: entity.DisplayName,
	}

	_, err := m.iamTenantClient.Update(ctx, entity.ID, req)
	return err
}

func (m *Manager) deleteFromIAM(ctx context.Context, id string) error {
	return m.iamTenantClient.Delete(ctx, id)
}

// ---------------------------------------------------------------------------
// DEK integration methods (using the go-quicbaas DEK SDK via TenantDEKClient)
// ---------------------------------------------------------------------------

func (m *Manager) ensureTenantDEK(ctx context.Context, tenantID string) (string, error) {
	if m.dekClient == nil {
		return "", ErrInvalidRequest{Reason: "DEK client is not configured"}
	}

	req := &EnsureTenantDEKRequest{
		TenantID:  tenantID,
		Algorithm: m.config.DEKAlgorithm,
	}

	resp, err := m.dekClient.EnsureTenantDEK(ctx, req)
	if err != nil {
		return "", err
	}

	return resp.DEKID, nil
}

func (m *Manager) deleteTenantDEK(ctx context.Context, tenantID string) error {
	if m.dekClient == nil {
		return ErrInvalidRequest{Reason: "DEK client is not configured"}
	}

	req := &DeleteTenantDEKRequest{
		TenantID: tenantID,
	}

	if _, err := m.dekClient.DeleteTenantDEK(ctx, req); err != nil {
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// Per-tenant barrier internal methods
// ---------------------------------------------------------------------------

// initTenantBarrierInternal calls the SDK to initialize the per-tenant barrier.
func (m *Manager) initTenantBarrierInternal(ctx context.Context, tenantID string) error {
	req := &quicbaassdk.QRDBTenantBarrierInitRequest{
		TenantID: tenantID,
	}

	if err := m.tenantBarrierClient.TenantBarrierInit(ctx, req); err != nil {
		return ErrBarrierOperationFailed{
			TenantID:  tenantID,
			Operation: "init",
			Err:       err,
		}
	}

	return nil
}
