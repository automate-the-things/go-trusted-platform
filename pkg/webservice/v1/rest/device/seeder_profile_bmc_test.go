// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package device

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// TestHandleCreateProfile_LeavesOutTheTemplateBMC verifies the seeder's route,
// which carries no caller credential, neither stores nor returns the BMC
// settings of the template it copies.
func TestHandleCreateProfile_LeavesOutTheTemplateBMC(t *testing.T) {
	const templateID = uint64(2701)
	const password = "bmc-test-value"
	ctx := context.Background()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	ds := device.NewDatastore(storage, logging.DefaultLogger())
	templates, err := device.NewTemplateService(ds)
	require.NoError(t, err)
	profiles, err := device.NewProfileService(ds)
	require.NoError(t, err)
	require.NoError(t, templates.Save(ctx, &entities.DeviceTemplate{
		ID:   templateID,
		Name: "worker",
		Role: entities.DeviceRoleWorker,
		BMC: &entities.BMCConfig{
			Address:  "bmc.example.com",
			Port:     443,
			Username: "operator",
			Password: password,
			Protocol: entities.BMCProtocolRedfish,
		},
	}))
	handler := NewDeviceTemplateHandlers(testLogger(), testResponseWriter(), templates, profiles)

	rr := httptest.NewRecorder()
	handler.HandleCreateProfile(rr, createProfileRequest(t, templateID, profileRequest{Hostname: "node-01"}))
	require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
	assert.NotContains(t, rr.Body.String(), password)

	page, err := profiles.Page(ctx, datastore.PageQuery{Page: 1, PageSize: 10})
	require.NoError(t, err)
	require.Len(t, page.Entities, 1)
	assert.Equal(t, "node-01", page.Entities[0].Name)
	assert.Nil(t, page.Entities[0].BMC)
}
