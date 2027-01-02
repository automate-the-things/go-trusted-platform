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

package tpm

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

func TestNewDestroyCommand_ReturnsError(t *testing.T) {
	cmd := newDestroyCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	require.NotNil(t, cmd)
	err := cmd.Execute()
	require.Error(t, err)
	assert.IsType(t, ErrDaemonConnectionRequired{}, err)
}
