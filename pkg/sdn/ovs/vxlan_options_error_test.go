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

package ovs

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A port whose options were not read says nothing about its remote, key and
// UDP port, so it is not returned.
func TestGetVXLANPortWithOptions_OptionsQueryFailureIsReturned(t *testing.T) {
	socketPath := filepath.Join(shortSocketDir(t), "db.sock")
	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	const cause = "resources exhausted"
	// Only GetInterfaceOptions names the options column in its query.
	server.selectError = func(op *Operation) string {
		if op.Table == interfaceTable && slices.Equal(op.Columns, []string{"_uuid", "name", "options"}) {
			return cause
		}
		return ""
	}
	server.Start()
	client, err := NewClient(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	require.NoError(t, client.Connect(ctx))
	_, err = client.CreateBridge(ctx, "br-opts")
	require.NoError(t, err)
	_, err = client.AddVXLANPortWithName(ctx, "br-opts", "vxlan-opts", &VXLANPortConfig{
		RemoteIP: netip.MustParseAddr("198.18.6.1"),
		Key:      6000,
	})
	require.NoError(t, err)

	_, err = client.GetVXLANPort(ctx, "br-opts", "vxlan-opts")
	require.NoError(t, err, "the port itself can be read")

	_, want := client.GetInterfaceOptions(ctx, "vxlan-opts")
	require.ErrorContains(t, want, cause)

	port, err := client.GetVXLANPortWithOptions(ctx, "br-opts", "vxlan-opts")
	require.Error(t, err)
	assert.Nil(t, port)
	assert.ErrorContains(t, err, cause)
	var wrapped *WrappedError
	assert.ErrorAs(t, err, &wrapped)
}
