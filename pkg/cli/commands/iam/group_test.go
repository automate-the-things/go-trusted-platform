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

package iam

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	iamsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/iam"
)

func TestErrGroupMembershipNotImplemented(t *testing.T) {
	err := ErrGroupMembershipNotImplemented{}
	assert.Contains(t, err.Error(), "not yet implemented")
}

func TestGroupGetCommand_HasRunE(t *testing.T) {
	cmd := newGroupGetCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	assert.Contains(t, cmd.Use, "get")
	assert.NotNil(t, cmd.RunE)
	assert.NotEmpty(t, cmd.Long)
}

func TestGroupDeleteCommand_HasRunE(t *testing.T) {
	cmd := newGroupDeleteCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	assert.Contains(t, cmd.Use, "delete")
	assert.NotNil(t, cmd.RunE)
	assert.NotEmpty(t, cmd.Long)
}

func TestGroupAddMemberCommand_ReturnsNotImplemented(t *testing.T) {
	cmd := newGroupAddMemberCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	assert.Contains(t, cmd.Use, "add-member")
	assert.NotNil(t, cmd.RunE)
	assert.NotEmpty(t, cmd.Long)
	// Execute with the required args
	cmd.SetArgs([]string{"tenant-1", "group-1", "user-1"})
	err := cmd.Execute()
	assert.Error(t, err)
	assert.IsType(t, ErrGroupMembershipNotImplemented{}, err)
}

func TestGroupRemoveMemberCommand_ReturnsNotImplemented(t *testing.T) {
	cmd := newGroupRemoveMemberCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	assert.Contains(t, cmd.Use, "remove-member")
	assert.NotNil(t, cmd.RunE)
	assert.NotEmpty(t, cmd.Long)
	// Execute with the required args
	cmd.SetArgs([]string{"tenant-1", "group-1", "user-1"})
	err := cmd.Execute()
	assert.Error(t, err)
	assert.IsType(t, ErrGroupMembershipNotImplemented{}, err)
}

func TestPrintGroupDetails_Full(t *testing.T) {
	output := &bytes.Buffer{}
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, output)

	now := time.Now()
	group := &iamsvc.Group{
		ID:          "group-1",
		TenantID:    "tenant-1",
		Name:        "admins",
		Description: "Admin group",
		Members:     []string{"user-1", "user-2"},
		CreatedAt:   now,
		UpdatedAt:   &now,
	}

	printGroupDetails(printer, group)
	out := output.String()
	assert.Contains(t, out, "group-1")
	assert.Contains(t, out, "admins")
	assert.Contains(t, out, "Admin group")
	assert.Contains(t, out, "user-1")
}

// TestPrintGroupDetails_MembersUnavailable: a group whose members could not
// be listed prints why, never "(none)".
func TestPrintGroupDetails_MembersUnavailable(t *testing.T) {
	output := &bytes.Buffer{}
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, output)

	printGroupDetails(printer, &iamsvc.Group{
		ID:                 "group-1",
		TenantID:           "tenant-1",
		MembersUnavailable: "member lookup timed out",
		CreatedAt:          time.Now(),
	})
	out := output.String()
	assert.Contains(t, out, "unavailable: member lookup timed out")
	assert.NotContains(t, out, "(none)")
}

// TestGroupMemberCount: the list table never counts unlisted members as 0.
func TestGroupMemberCount(t *testing.T) {
	assert.Equal(t, "2", groupMemberCount(&iamsvc.Group{Members: []string{"a", "b"}}))
	assert.Equal(t, "0", groupMemberCount(&iamsvc.Group{}))
	assert.Equal(t, "-", groupMemberCount(&iamsvc.Group{MembersUnavailable: "not listed"}))
}

func TestPrintGroupDetails_Minimal(t *testing.T) {
	output := &bytes.Buffer{}
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, output)

	group := &iamsvc.Group{
		ID:        "group-2",
		TenantID:  "tenant-1",
		CreatedAt: time.Now(),
	}

	printGroupDetails(printer, group)
	out := output.String()
	assert.Contains(t, out, "group-2")
	assert.Contains(t, out, "(none)")
}

func TestRunGroupCreate_MissingTenant(t *testing.T) {
	err := runGroupCreate(noCtxFlags(), "", "grp-1", "name", "desc")
	require.Error(t, err)
	assert.IsType(t, ErrMissingTenantID{}, err)
}

func TestRunGroupGet_MissingTenant(t *testing.T) {
	err := runGroupGet(noCtxFlags(), "", "grp-1")
	require.Error(t, err)
	assert.IsType(t, ErrMissingTenantID{}, err)
}

func TestRunGroupGet_MissingGroupID(t *testing.T) {
	err := runGroupGet(noCtxFlags(), "tenant-1", "")
	require.Error(t, err)
	assert.IsType(t, ErrMissingGroupID{}, err)
}

func TestRunGroupList_MissingTenant(t *testing.T) {
	err := runGroupList(noCtxFlags(), "", 1, 50)
	require.Error(t, err)
	assert.IsType(t, ErrMissingTenantID{}, err)
}

func TestRunGroupUpdate_MissingTenant(t *testing.T) {
	err := runGroupUpdate(noCtxFlags(), "", "grp-1", "name", "desc")
	require.Error(t, err)
	assert.IsType(t, ErrMissingTenantID{}, err)
}

func TestRunGroupUpdate_MissingGroupID(t *testing.T) {
	err := runGroupUpdate(noCtxFlags(), "tenant-1", "", "name", "desc")
	require.Error(t, err)
	assert.IsType(t, ErrMissingGroupID{}, err)
}

func TestRunGroupDelete_MissingTenant(t *testing.T) {
	err := runGroupDelete(noCtxFlags(), "", "grp-1")
	require.Error(t, err)
	assert.IsType(t, ErrMissingTenantID{}, err)
}

func TestRunGroupDelete_MissingGroupID(t *testing.T) {
	err := runGroupDelete(noCtxFlags(), "tenant-1", "")
	require.Error(t, err)
	assert.IsType(t, ErrMissingGroupID{}, err)
}

func TestGroupCreateCommand_RunE_NoContext(t *testing.T) {
	cmd := newGroupCreateCommand(noCtxFlags)
	cmd.SetArgs([]string{"grp-1", "--tenant", "t-1"})
	err := cmd.Execute()
	assertNoCtxErr(t, err)
}

func TestGroupGetCommand_RunE_NoContext(t *testing.T) {
	cmd := newGroupGetCommand(noCtxFlags)
	cmd.SetArgs([]string{"tenant-1", "grp-1"})
	err := cmd.Execute()
	assertNoCtxErr(t, err)
}

func TestGroupListCommand_RunE_NoContext(t *testing.T) {
	cmd := newGroupListCommand(noCtxFlags)
	cmd.SetArgs([]string{"--tenant", "t-1"})
	err := cmd.Execute()
	assertNoCtxErr(t, err)
}

func TestGroupUpdateCommand_RunE_NoContext(t *testing.T) {
	cmd := newGroupUpdateCommand(noCtxFlags)
	cmd.SetArgs([]string{"grp-1", "--tenant", "t-1"})
	err := cmd.Execute()
	assertNoCtxErr(t, err)
}

func TestGroupDeleteCommand_RunE_NoContext(t *testing.T) {
	cmd := newGroupDeleteCommand(noCtxFlags)
	cmd.SetArgs([]string{"tenant-1", "grp-1"})
	err := cmd.Execute()
	assertNoCtxErr(t, err)
}
