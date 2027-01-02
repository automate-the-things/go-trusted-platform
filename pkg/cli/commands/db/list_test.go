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

package db

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	dbsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/db"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestNewListCommand(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := NewListCommand(getFlags)

	require.NotNil(t, cmd)
	assert.Equal(t, "list", cmd.Use)
	assert.Equal(t, "List QuicBaaS entity types and counts", cmd.Short)
	assert.Contains(t, cmd.Long, "entity types")
	assert.Contains(t, cmd.Long, "entity counts")
}

func TestNewListCommand_Flags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := NewListCommand(getFlags)

	// Check config-dir flag
	configDirFlag := cmd.Flags().Lookup("config-dir")
	require.NotNil(t, configDirFlag)
	assert.Equal(t, "", configDirFlag.DefValue)
}

func TestNewListCommand_HelpText(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := NewListCommand(getFlags)

	// Verify help text contains known entity types
	assert.Contains(t, cmd.Long, "Organization")
	assert.Contains(t, cmd.Long, "User")
	assert.Contains(t, cmd.Long, "Zone")
	assert.Contains(t, cmd.Long, "Device")
}

func TestRunList_PrintsEntityTypeTable(t *testing.T) {
	flags := startDBDaemon(t, &fakeDBDaemon{list: &platformv1.ListEntityTypesResponse{
		DatabasePath:  "/var/lib/platform/db",
		TotalEntities: 7,
		ActiveTypes:   1,
		EntityTypes: []*platformv1.EntityTypeInfo{
			{Name: "device", EntityCount: 7, Status: "active"},
			{Name: "tenant", EntityCount: 0, Status: "empty"},
		},
	}})

	out, err := captureDBStdout(t, func() error { return runList(flags, &listFlags{}) })
	require.NoError(t, err)

	assert.Contains(t, out, "ENTITY TYPE")
	lines := strings.Split(out, "\n")
	var deviceRow, tenantRow string
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "device" {
			deviceRow = line
		}
		if len(fields) == 3 && fields[0] == "tenant" {
			tenantRow = line
		}
	}
	assert.Equal(t, []string{"device", "7", "active"}, strings.Fields(deviceRow))
	assert.Equal(t, []string{"tenant", "0", "empty"}, strings.Fields(tenantRow))
}

func TestRunList_JSONAndYAML(t *testing.T) {
	flags := startDBDaemon(t, &fakeDBDaemon{list: &platformv1.ListEntityTypesResponse{
		DatabasePath:  "/var/lib/platform/db",
		TotalEntities: 7,
		ActiveTypes:   1,
		EntityTypes:   []*platformv1.EntityTypeInfo{{Name: "device", EntityCount: 7, Status: "active"}},
	}})
	const want = `{"database_path":"/var/lib/platform/db","total_entities":7,"active_types":1,
		"entity_types":[{"name":"device","entity_count":7,"status":"active"}]}`

	flags.OutputFormat = cli.OutputFormatJSON
	out, err := captureDBStdout(t, func() error { return runList(flags, &listFlags{}) })
	require.NoError(t, err)
	assert.JSONEq(t, want, out)

	flags.OutputFormat = cli.OutputFormatYAML
	out, err = captureDBStdout(t, func() error { return runList(flags, &listFlags{}) })
	require.NoError(t, err)
	assert.YAMLEq(t, want, out)
}

func TestRunList_DaemonErrorIsWrapped(t *testing.T) {
	flags := startDBDaemon(t, &fakeDBDaemon{failList: true})

	_, err := captureDBStdout(t, func() error { return runList(flags, &listFlags{}) })

	var wrapped *WrappedError
	require.ErrorAs(t, err, &wrapped)
	assert.Equal(t, "failed to list entity types", wrapped.Msg)
	var listErr *dbsvc.ErrListEntityTypesFailed
	require.ErrorAs(t, err, &listErr)
	assert.Equal(t, codes.Unavailable, status.Code(listErr.Cause))
}

func TestRunList_NoContextIsConnectError(t *testing.T) {
	err := runList(&cli.CommonFlags{}, &listFlags{})

	var wrapped *WrappedError
	require.ErrorAs(t, err, &wrapped)
	assert.Equal(t, "failed to connect to platformd", wrapped.Msg)
	assert.ErrorIs(t, err, cli.ErrNoContextSet{})
}
