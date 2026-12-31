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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// plainTemplateDAO and plainProfileDAO are DAOs that cannot tell tenants
// apart: only the DAO interface is visible through them.
type (
	plainTemplateDAO struct{ dao.DeviceTemplateDAO }
	plainProfileDAO  struct{ dao.DeviceProfileDAO }
)

// profileSaver is a template service that decides where a profile is stored.
// It records the profile it is asked about and answers err.
type profileSaver struct {
	DeviceTemplateService
	err   error
	asked *entities.DeviceProfile
}

func (s *profileSaver) SaveProfile(_ context.Context, _ DeviceProfileService, profile *entities.DeviceProfile) error {
	s.asked = profile
	return s.err
}

// Two services over one DAO source hand out the same records, so they share
// the lock that keeps a check and its write together.
func TestTenantRecords_ServicesOfOneSourceShareThem(t *testing.T) {
	ds := testDatastore(t)
	src := fakeDAOSource{
		profile:  quicbaas.NewDeviceProfileDAO(ds.storage, ds.logger),
		template: quicbaas.NewDeviceTemplateDAO(ds.storage, ds.logger),
	}
	shared := NewDatastoreWithDAOs(ds.storage, src, ds.logger)

	firstTemplates, err := NewTemplateService(shared)
	require.NoError(t, err)
	secondTemplates, err := NewTemplateService(shared)
	require.NoError(t, err)
	assert.Same(t, src.template, firstTemplates.TenantRecords())
	assert.Same(t, firstTemplates.TenantRecords(), secondTemplates.TenantRecords())

	firstProfiles, err := NewProfileService(shared)
	require.NoError(t, err)
	secondProfiles, err := NewProfileService(shared)
	require.NoError(t, err)
	assert.Same(t, src.profile, firstProfiles.TenantRecords())
	assert.Same(t, firstProfiles.TenantRecords(), secondProfiles.TenantRecords())
}

// A DAO that cannot tell tenants apart gives no tenant records.
func TestTenantRecords_NilForADAOWithoutTenants(t *testing.T) {
	ds := testDatastore(t)
	plain := NewDatastoreWithDAOs(ds.storage, fakeDAOSource{
		profile:  plainProfileDAO{quicbaas.NewDeviceProfileDAO(ds.storage, ds.logger)},
		template: plainTemplateDAO{quicbaas.NewDeviceTemplateDAO(ds.storage, ds.logger)},
	}, ds.logger)

	templates, err := NewTemplateService(plain)
	require.NoError(t, err)
	assert.Nil(t, templates.TenantRecords())

	profiles, err := NewProfileService(plain)
	require.NoError(t, err)
	assert.Nil(t, profiles.TenantRecords())
}

// A template service that decides where a profile is stored is asked for every
// profile built from its templates, and its refusal leaves nothing stored.
func TestSaveProfileFromTemplate_AsksTheTemplateService(t *testing.T) {
	const templateID, profileID = uint64(41), uint64(42)

	saves := map[string]func(context.Context, DeviceTemplateService, DeviceProfileService) error{
		"save": func(ctx context.Context, templates DeviceTemplateService, profiles DeviceProfileService) error {
			return SaveProfileFromTemplate(ctx, templates, profiles,
				&entities.DeviceProfile{ID: profileID, Name: "node-01"})
		},
		"create from template": func(ctx context.Context, templates DeviceTemplateService, profiles DeviceProfileService) error {
			_, err := CreateProfileFromTemplate(ctx, templates, profiles, templateID,
				&entities.DeviceProfile{ID: profileID, Name: "node-01"})
			return err
		},
	}
	for name, save := range saves {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			ds := testDatastore(t)
			templates, err := NewTemplateService(ds)
			require.NoError(t, err)
			require.NoError(t, templates.Save(ctx, &entities.DeviceTemplate{
				ID: templateID, Name: "edge", Role: entities.DeviceRoleEdge,
			}))
			profiles, err := NewProfileService(ds)
			require.NoError(t, err)

			refusing := &profileSaver{
				DeviceTemplateService: templates,
				err:                   ErrProfileIDTaken{ID: profileID},
			}
			var taken ErrProfileIDTaken
			require.ErrorAs(t, save(ctx, refusing, profiles), &taken)
			assert.Equal(t, profileID, taken.ID)
			require.NotNil(t, refusing.asked)
			assert.Equal(t, "node-01", refusing.asked.Name)
			count, err := profiles.Count(ctx)
			require.NoError(t, err)
			assert.Zero(t, count, "a refused profile is not stored")

			// A service without a say in it has the profile stored.
			require.NoError(t, save(ctx, templates, profiles))
			stored, err := profiles.Get(ctx, profileID)
			require.NoError(t, err)
			assert.Equal(t, "node-01", stored.Name)
		})
	}
}
