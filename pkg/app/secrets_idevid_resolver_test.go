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

package app

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config/secrets"
)

// TestIDevIDResolver_Constructor verifies resolver construction with a logger.
func TestIDevIDResolver_Constructor(t *testing.T) {
	resolver := secrets.NewIDevIDResolver(nil, slog.New(slog.DiscardHandler))
	assert.NotNil(t, resolver)
	assert.Equal(t, secrets.SchemeIDevID, resolver.Scheme())
}

// TestIDevIDResolver_Constructor_NilLoggerDefault verifies resolver construction
// with a nil logger falls back to a discard handler.
func TestIDevIDResolver_Constructor_NilLoggerDefault(t *testing.T) {
	resolver := secrets.NewIDevIDResolver(nil, nil)
	assert.NotNil(t, resolver)
}
