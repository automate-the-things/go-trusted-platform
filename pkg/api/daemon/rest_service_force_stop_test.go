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

//go:build codec_msgpack || codec_json

package daemon

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Additional REST service tests
func TestRESTServer_ForceStop(t *testing.T) {
	t.Run("force stop running server", func(t *testing.T) {
		config := DefaultConfig()
		config.SkipIAMValidation = true // lifecycle test: the REST auth gate (#550) is not under test here
		config.RESTListenAddr = "127.0.0.1:0"
		cert := sharedTestTLSCertificate()
		config.TLSCertificate = &cert
		service, err := NewService(config)
		require.NoError(t, err)

		server, err := NewRESTServer(config, service, nil)
		require.NoError(t, err)

		err = server.Start()
		require.NoError(t, err)

		err = server.ForceStop()
		require.NoError(t, err)
		assert.False(t, server.IsRunning())
	})
}
