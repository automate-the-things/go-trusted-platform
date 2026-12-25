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

package dns

import (
	"os"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRun_ReturnsTheStartError: a DNS server that cannot start is an error of
// Run, not a log line behind a nil. The zone store here has no socket path, so
// the platform plugin refuses before any listener opens.
func TestRun_ReturnsTheStartError(t *testing.T) {
	origConfig, origFactory, origArgs := Configuration, DatastoreFactory, os.Args
	t.Cleanup(func() {
		Configuration, DatastoreFactory, os.Args = origConfig, origFactory, origArgs
	})
	DatastoreFactory = nil

	err := Run("test", "test", logging.DefaultLogger(), &Config{
		InternalServer: &InternalServer{Zone: entities.Zone{Name: "example.com."}},
		QuicBaaS:       &quicbaas.Config{Transport: quicbaas.TransportUnix},
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to start DNS server")
	assert.False(t, IsRunning())
}
