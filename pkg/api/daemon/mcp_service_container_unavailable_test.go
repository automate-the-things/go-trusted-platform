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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMCPServiceContainerOperations(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	ctx := context.Background()

	provider := &MCPServiceProvider{
		logger: logger,
	}

	t.Run("ContainerCreate returns not implemented", func(t *testing.T) {
		result, err := provider.ContainerCreate(ctx, "test", "image", nil)
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("ContainerStart returns not implemented", func(t *testing.T) {
		err := provider.ContainerStart(ctx, "id")
		assert.Error(t, err)
	})

	t.Run("ContainerStop returns not implemented", func(t *testing.T) {
		err := provider.ContainerStop(ctx, "id", 10)
		assert.Error(t, err)
	})

	t.Run("ContainerRemove returns not implemented", func(t *testing.T) {
		err := provider.ContainerRemove(ctx, "id", true)
		assert.Error(t, err)
	})

	t.Run("ContainerGet returns not implemented", func(t *testing.T) {
		result, err := provider.ContainerGet(ctx, "id")
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("ContainerList returns not implemented", func(t *testing.T) {
		result, err := provider.ContainerList(ctx, true, nil, 10)
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("ContainerLogs returns not implemented", func(t *testing.T) {
		result, err := provider.ContainerLogs(ctx, "id", false, true, true, "100", false)
		assert.Empty(t, result)
		assert.Error(t, err)
	})

	t.Run("ContainerAttest returns not implemented", func(t *testing.T) {
		result, err := provider.ContainerAttest(ctx, "id")
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}
