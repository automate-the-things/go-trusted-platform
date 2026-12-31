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

package sdn

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// noContextFlags returns CommonFlags with nil GetContext, which causes
// cli.NewBaseCommand to return ErrNoContextSet{}.
func noContextFlags() *cli.CommonFlags {
	return &cli.CommonFlags{OutputFormat: cli.OutputFormatJSON}
}

// assertNoContextError verifies the error is cli.ErrNoContextSet.
func assertNoContextError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.IsType(t, cli.ErrNoContextSet{}, err)
}
