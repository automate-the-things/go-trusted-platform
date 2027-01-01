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

//go:build iam && codec_msgpack && codec_cbor && codec_json && local && objstore

package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMCPServiceProvider_SDNListPolicies(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	result, err := provider.SDNListPolicies(ctx, "", "")
	assert.Nil(t, result)
	assert.IsType(t, ErrServiceNotAvailable{}, err)
}

func TestMCPServiceProvider_SDNGetPolicy(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	result, err := provider.SDNGetPolicy(ctx, "policy-1")
	assert.Nil(t, result)
	assert.IsType(t, ErrServiceNotAvailable{}, err)
}

func TestMCPServiceProvider_SDNListBridges(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	result, err := provider.SDNListBridges(ctx)
	assert.Nil(t, result)
	assert.Error(t, err)
}

func TestMCPServiceProvider_VTPMDelete(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	err := provider.VTPMDelete(ctx, "vtpm-1")
	assert.Error(t, err)
}

func TestMCPServiceProvider_VTPMStart(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	_, err := provider.VTPMStart(ctx, "vtpm-1")
	assert.Error(t, err)
}

func TestMCPServiceProvider_VTPMStop(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	err := provider.VTPMStop(ctx, "vtpm-1")
	assert.Error(t, err)
}

func TestMCPServiceProvider_VTPMList(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	result, err := provider.VTPMList(ctx, nil)
	assert.Nil(t, result)
	assert.Error(t, err)
}
