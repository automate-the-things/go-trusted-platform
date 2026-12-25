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

// Package store holds the platform's Rego modules in the datastore. A Service
// is the OPA engine's module source (opa.ModuleSource): the engine loads the
// stored modules over its policy directory and embedded set, which stays the
// floor. Set compiles a module with the policies the engine would hold before
// it saves it, so a module that does not compile is never stored.
package store

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

const (
	// maxModuleBytes bounds one stored module.
	maxModuleBytes = 64 << 10

	// listPageSize is the page size of a full scan.
	listPageSize = 1000
)

// Service holds Rego modules in the datastore.
type Service struct {
	modules *quicbaas.GenericDAO[*Module]
	now     func() time.Time
}

// The engine reads its stored modules from a Service.
var _ opa.ModuleSource = (*Service)(nil)

// NewService returns a Service over the platform store.
func NewService(storage quicbaas.Storage, logger *logging.Logger) (*Service, error) {
	if storage == nil {
		return nil, &ErrMissingDependency{Name: "a platform store"}
	}
	if logger == nil {
		logger = logging.DefaultLogger()
	}
	return &Service{
		modules: quicbaas.NewGenericDAO[*Module](storage, entityTypeModule,
			func() *Module { return &Module{} }, logger),
		now: time.Now,
	}, nil
}

// Get returns the stored module of that name, or ErrModuleNotFound.
func (s *Service) Get(ctx context.Context, name string) (*Module, error) {
	if err := opa.ValidatePolicyName(name); err != nil {
		return nil, &ErrInvalidModule{Name: name, Reason: err.Error()}
	}
	stored, err := s.get(ctx, name)
	if err != nil {
		return nil, err
	}
	if stored == nil || stored.Name != name {
		return nil, &ErrModuleNotFound{Name: name}
	}
	return stored, nil
}

// Set stores a module under name, replacing the one held. It refuses a name
// LoadPolicy refuses, an empty or oversized module, and a module that does
// not compile with the embedded set and the other stored modules.
func (s *Service) Set(ctx context.Context, name string, rego []byte) (*Module, error) {
	if err := opa.ValidatePolicyName(name); err != nil {
		return nil, &ErrInvalidModule{Name: name, Reason: err.Error()}
	}
	if strings.TrimSpace(string(rego)) == "" {
		return nil, &ErrInvalidModule{Name: name, Reason: "module is empty"}
	}
	if len(rego) > maxModuleBytes {
		return nil, &ErrInvalidModule{Name: name, Reason: "longer than " + strconv.Itoa(maxModuleBytes) + " bytes"}
	}
	stored, err := s.get(ctx, name)
	if err != nil {
		return nil, err
	}
	if stored != nil && stored.Name != name {
		return nil, &ErrKeyCollision{Name: name, Stored: stored.Name}
	}
	if err := s.compile(ctx, name, rego); err != nil {
		return nil, err
	}
	record := &Module{
		ID:        recordID(entityTypeModule, name),
		Name:      name,
		Rego:      string(rego),
		UpdatedAt: s.now().UTC(),
	}
	if err := s.modules.Save(ctx, record); err != nil {
		return nil, &ErrStoreUnavailable{Op: "save module", Cause: err}
	}
	return record, nil
}

// Delete removes the stored module of that name. The engine then loads the
// directory or embedded policy of that name, if there is one, at its next
// Refresh.
func (s *Service) Delete(ctx context.Context, name string) error {
	stored, err := s.Get(ctx, name)
	if err != nil {
		return err
	}
	if err := s.modules.Delete(ctx, stored); err != nil {
		return &ErrStoreUnavailable{Op: "delete module", Cause: err}
	}
	return nil
}

// List returns every stored module, ordered by name.
func (s *Service) List(ctx context.Context) ([]*Module, error) {
	var out []*Module
	err := s.modules.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: listPageSize},
		func(page datastore.PageResult[*Module]) error {
			out = append(out, page.Entities...)
			return nil
		})
	if err != nil {
		return nil, &ErrStoreUnavailable{Op: "list modules", Cause: err}
	}
	slices.SortFunc(out, func(a, b *Module) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// Modules implements opa.ModuleSource: every stored module by name.
func (s *Service) Modules(ctx context.Context) (map[string][]byte, error) {
	stored, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(stored))
	for _, m := range stored {
		out[m.Name] = []byte(m.Rego)
	}
	return out, nil
}

// get reads the record name hashes to; nil when there is none.
func (s *Service) get(ctx context.Context, name string) (*Module, error) {
	stored, err := s.modules.Get(ctx, recordID(entityTypeModule, name))
	if err != nil {
		var nf quicbaas.ErrNotFound
		if errors.As(err, &nf) {
			return nil, nil
		}
		return nil, &ErrStoreUnavailable{Op: "get module", Cause: err}
	}
	return stored, nil
}

// compile loads the module into an isolated engine that holds the embedded
// set and the other stored modules, as the platform's engine would.
func (s *Service) compile(ctx context.Context, name string, rego []byte) error {
	others, err := s.Modules(ctx)
	if err != nil {
		return err
	}
	delete(others, name)

	engine := opa.NewOPAEngine()
	defer func() { _ = engine.Close() }()
	if err := engine.SetModuleSource(mapSource(others)); err != nil {
		return &ErrPolicyEngineUnavailable{Cause: err}
	}
	if err := engine.Initialize(ctx, &config.PolicyConfig{}); err != nil {
		return &ErrPolicyEngineUnavailable{Cause: err}
	}
	if err := engine.LoadPolicy(ctx, name, rego); err != nil {
		return &ErrInvalidModule{Name: name, Reason: err.Error()}
	}
	return nil
}

// mapSource is a fixed opa.ModuleSource.
type mapSource map[string][]byte

// Modules implements opa.ModuleSource.
func (m mapSource) Modules(context.Context) (map[string][]byte, error) { return m, nil }
