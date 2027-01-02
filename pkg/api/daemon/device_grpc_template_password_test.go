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

package daemon

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestDeviceGRPCTemplate_RepliesLeaveTheConfigPasswordOut verifies that no
// template reply carries the management password of a stored configuration, and
// that the stored record keeps it.
func TestDeviceGRPCTemplate_RepliesLeaveTheConfigPasswordOut(t *testing.T) {
	password := base64.StdEncoding.EncodeToString([]byte("bmc of node one"))
	config := "hostname: edge-01\nbmc:\n  address: 192.0.2.10\n  password: " + password + "\n"
	svc, svcs := newTemplateDeviceGRPC(t)
	for name, client := range deviceTemplateTransports(t, svc) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			template := &platformv1.DeviceTemplate{
				Id:       device.NewID(),
				TenantId: testTemplateTenant,
				Name:     "edge-" + name,
				Role:     platformv1.DeviceRole_DEVICE_ROLE_EDGE,
				Config:   []byte(config),
			}
			created, err := client.CreateTemplate(ctx, &platformv1.DeviceTemplateCreateRequest{Template: template})
			require.NoError(t, err)
			got, err := client.GetTemplate(ctx, &platformv1.DeviceTemplateGetRequest{Id: template.GetId()})
			require.NoError(t, err)
			listed, err := client.ListTemplates(ctx, &platformv1.DeviceTemplateListRequest{
				Pagination: &platformv1.PaginationRequest{Page: 1, PageSize: 100},
			})
			require.NoError(t, err)
			updated, err := client.UpdateTemplate(ctx, &platformv1.DeviceTemplateUpdateRequest{Template: template})
			require.NoError(t, err)

			replies := append(listed.GetTemplates(), created.GetTemplate(), got.GetTemplate(), updated.GetTemplate())
			require.GreaterOrEqual(t, len(replies), 4)
			for _, reply := range replies {
				assert.Contains(t, string(reply.GetConfig()), "address: 192.0.2.10")
				assert.NotContains(t, string(reply.GetConfig()), password)
			}
			stored, err := svcs.templates.Get(ctx, template.GetId())
			require.NoError(t, err)
			assert.Equal(t, config, string(stored.Config), "the stored record is not changed")
		})
	}
}
