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
	"context"
	"crypto/x509"
	"errors"
	"io"

	"google.golang.org/grpc/codes"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

// tenantVTPMService binds every call to the caller's tenant before it reaches
// the vTPM service. The transports get this service and no other, so a handler
// cannot make an unbound call. The methods that take no context cannot be
// bound: a handler calls ownBundle before one of them.
type tenantVTPMService struct {
	inner        vtpm.VTPMService
	systemTenant string
}

var _ vtpm.VTPMService = (*tenantVTPMService)(nil)

// newTenantVTPMService returns inner held to the caller's tenant, or nil when
// inner is nil.
func newTenantVTPMService(inner vtpm.VTPMService, systemTenant string) vtpm.VTPMService {
	if inner == nil {
		return nil
	}
	return &tenantVTPMService{inner: inner, systemTenant: systemTenant}
}

// vtpmTenantContext binds ctx to the tenant callTenant names.
func vtpmTenantContext(ctx context.Context, systemTenant string) (context.Context, error) {
	tenantID, err := callTenant(ctx, systemTenant)
	if err != nil {
		return nil, err
	}
	return vtpm.ContextWithTenant(ctx, tenantID), nil
}

// vtpmRefusalCode returns the code of an error that refuses a vTPM call because
// of its tenant. The second result is false for every other error.
func vtpmRefusalCode(err error) (codes.Code, bool) {
	var refused ErrTenantCallRefused
	if errors.As(err, &refused) {
		return refused.Code, true
	}
	var noTenant vtpm.ErrTenantRequired
	var otherTenants vtpm.ErrOtherTenantsPackage
	if errors.As(err, &noTenant) || errors.As(err, &otherTenants) {
		return codes.PermissionDenied, true
	}
	return codes.OK, false
}

// ownBundle returns nil for a bundle of the caller's tenant and the service's
// error for any other ID. The service answers paths and the running state for
// every ID, so a handler calls ownBundle before it asks for one.
func ownBundle(ctx context.Context, svc vtpm.VTPMService, id string) error {
	_, err := svc.GetBundle(ctx, id)
	return err
}

func (s *tenantVTPMService) CreateBundle(ctx context.Context, opts *vtpm.CreateBundleOptions) (*vtpm.Bundle, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.CreateBundle(ctx, opts)
}

func (s *tenantVTPMService) GetBundle(ctx context.Context, id string) (*vtpm.Bundle, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.GetBundle(ctx, id)
}

func (s *tenantVTPMService) DeleteBundle(ctx context.Context, id string) error {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return err
	}
	return s.inner.DeleteBundle(ctx, id)
}

func (s *tenantVTPMService) ListBundles(ctx context.Context, opts *vtpm.ListOptions) ([]*vtpm.Bundle, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.ListBundles(ctx, opts)
}

func (s *tenantVTPMService) CreateTemplate(ctx context.Context, opts *vtpm.CreateTemplateOptions) (*vtpm.Template, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.CreateTemplate(ctx, opts)
}

func (s *tenantVTPMService) CloneTemplate(ctx context.Context, opts *vtpm.CloneOptions) (*vtpm.Bundle, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.CloneTemplate(ctx, opts)
}

func (s *tenantVTPMService) GetTemplate(ctx context.Context, id string) (*vtpm.Template, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.GetTemplate(ctx, id)
}

func (s *tenantVTPMService) DeleteTemplate(ctx context.Context, id string) error {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return err
	}
	return s.inner.DeleteTemplate(ctx, id)
}

func (s *tenantVTPMService) ListTemplates(ctx context.Context) ([]*vtpm.Template, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.ListTemplates(ctx)
}

func (s *tenantVTPMService) ExportBundle(ctx context.Context, id string, w io.Writer) error {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return err
	}
	return s.inner.ExportBundle(ctx, id, w)
}

func (s *tenantVTPMService) ImportBundle(ctx context.Context, r io.Reader) (*vtpm.Bundle, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.ImportBundle(ctx, r)
}

func (s *tenantVTPMService) ValidateBundle(ctx context.Context, id string) error {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return err
	}
	return s.inner.ValidateBundle(ctx, id)
}

func (s *tenantVTPMService) Start(ctx context.Context, bundleID string) error {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return err
	}
	return s.inner.Start(ctx, bundleID)
}

func (s *tenantVTPMService) Stop(ctx context.Context, bundleID string) error {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return err
	}
	return s.inner.Stop(ctx, bundleID)
}

func (s *tenantVTPMService) HoldBundle(ctx context.Context, bundleID string) (*vtpm.BundleRuntime, func(), error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, nil, err
	}
	return s.inner.HoldBundle(ctx, bundleID)
}

func (s *tenantVTPMService) Quote(ctx context.Context, bundleID string, nonce []byte, pcrs []int) (*vtpm.QuoteResult, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.Quote(ctx, bundleID, nonce, pcrs)
}

func (s *tenantVTPMService) Seal(ctx context.Context, bundleID string, data []byte, opts *vtpm.SealOptions) ([]byte, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.Seal(ctx, bundleID, data, opts)
}

func (s *tenantVTPMService) Unseal(ctx context.Context, bundleID string, sealedData []byte, authValue string) ([]byte, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.Unseal(ctx, bundleID, sealedData, authValue)
}

func (s *tenantVTPMService) ExtendPCR(ctx context.Context, bundleID string, pcrIndex int, data []byte) error {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return err
	}
	return s.inner.ExtendPCR(ctx, bundleID, pcrIndex, data)
}

func (s *tenantVTPMService) ReadPCR(ctx context.Context, bundleID string, pcrIndex int) ([]byte, error) {
	ctx, err := vtpmTenantContext(ctx, s.systemTenant)
	if err != nil {
		return nil, err
	}
	return s.inner.ReadPCR(ctx, bundleID, pcrIndex)
}

func (s *tenantVTPMService) GetBundlePath(id string) string {
	return s.inner.GetBundlePath(id)
}

func (s *tenantVTPMService) GetTPMSocketPath(id string) string {
	return s.inner.GetTPMSocketPath(id)
}

func (s *tenantVTPMService) GetNVRAMPath(id string) string {
	return s.inner.GetNVRAMPath(id)
}

func (s *tenantVTPMService) IsRunning(bundleID string) bool {
	return s.inner.IsRunning(bundleID)
}

func (s *tenantVTPMService) Close() error {
	return s.inner.Close()
}

// tenantVTPMGenerator binds every call to the tenant of the caller whose
// request creates or uses a machine.
type tenantVTPMGenerator struct {
	inner        vtpm.Generator
	systemTenant string
}

var _ vtpm.Generator = (*tenantVTPMGenerator)(nil)

// NewTenantVTPMGenerator returns inner held to the caller's tenant, which is
// taken from the verified identity in the context of each call. The local
// operator on the Unix socket acts in systemTenant. It returns nil when inner
// is nil.
func NewTenantVTPMGenerator(inner vtpm.Generator, systemTenant string) vtpm.Generator {
	if inner == nil {
		return nil
	}
	return &tenantVTPMGenerator{inner: inner, systemTenant: systemTenant}
}

func (g *tenantVTPMGenerator) Generate(ctx context.Context, opts *vtpm.GenerateOptions) (*vtpm.VTPMInstance, error) {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return nil, err
	}
	return g.inner.Generate(ctx, opts)
}

func (g *tenantVTPMGenerator) GenerateForProfile(ctx context.Context, profile *entities.DeviceProfile, opts *vtpm.GenerateOptions) (*vtpm.VTPMInstance, error) {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return nil, err
	}
	return g.inner.GenerateForProfile(ctx, profile, opts)
}

func (g *tenantVTPMGenerator) Get(ctx context.Context, id string) (*vtpm.VTPMInstance, error) {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return nil, err
	}
	return g.inner.Get(ctx, id)
}

func (g *tenantVTPMGenerator) GetByProfile(ctx context.Context, profileID uint64) (*vtpm.VTPMInstance, error) {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return nil, err
	}
	return g.inner.GetByProfile(ctx, profileID)
}

func (g *tenantVTPMGenerator) Delete(ctx context.Context, id string) error {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return err
	}
	return g.inner.Delete(ctx, id)
}

func (g *tenantVTPMGenerator) List(ctx context.Context) ([]*vtpm.VTPMInstance, error) {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return nil, err
	}
	return g.inner.List(ctx)
}

func (g *tenantVTPMGenerator) Start(ctx context.Context, id string) error {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return err
	}
	return g.inner.Start(ctx, id)
}

func (g *tenantVTPMGenerator) Stop(ctx context.Context, id string) error {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return err
	}
	return g.inner.Stop(ctx, id)
}

func (g *tenantVTPMGenerator) ExportEKCertificate(ctx context.Context, id string) (*x509.Certificate, error) {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return nil, err
	}
	return g.inner.ExportEKCertificate(ctx, id)
}

func (g *tenantVTPMGenerator) GetEKFingerprint(ctx context.Context, id string) (string, error) {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return "", err
	}
	return g.inner.GetEKFingerprint(ctx, id)
}

func (g *tenantVTPMGenerator) CallerTenant(ctx context.Context) (string, error) {
	ctx, err := vtpmTenantContext(ctx, g.systemTenant)
	if err != nil {
		return "", err
	}
	return g.inner.CallerTenant(ctx)
}

// HoldBinding is not bound to the caller: the binding names the tenant, and a
// machine starts again without a caller.
func (g *tenantVTPMGenerator) HoldBinding(ctx context.Context, binding vtpm.BundleBinding) (func(), error) {
	return g.inner.HoldBinding(ctx, binding)
}

func (g *tenantVTPMGenerator) IsRunning(id string) bool {
	return g.inner.IsRunning(id)
}

func (g *tenantVTPMGenerator) Close() error {
	return g.inner.Close()
}
