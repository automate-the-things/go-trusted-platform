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
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// TestApp_KMS_WithLogger_NilFactory verifies KMS returns nil when daoFactory is nil.
func TestApp_KMS_WithLogger_NilFactory(t *testing.T) {
	assert.Nil(t, (&App{Logger: logging.DefaultLogger()}).KMS())
}

// TestApp_QuicBaaSService_WithLogger_NilFactory verifies QuicBaaSService returns nil.
func TestApp_QuicBaaSService_WithLogger_NilFactory(t *testing.T) {
	assert.Nil(t, (&App{Logger: logging.DefaultLogger()}).QuicBaaSService())
}

// TestApp_QuicBaaSSDKClient_WithLogger_NilFactory verifies SDK client returns nil.
func TestApp_QuicBaaSSDKClient_WithLogger_NilFactory(t *testing.T) {
	assert.Nil(t, (&App{Logger: logging.DefaultLogger()}).QuicBaaSSDKClient())
}

// TestApp_StartDNS_EmptyDNSConfig verifies StartDNS is no-op with nil DNS config.
func TestApp_StartDNS_EmptyDNSConfig(t *testing.T) {
	(&App{Logger: logging.DefaultLogger(), DNSConfig: nil}).StartDNS()
}

// TestApp_NewCertificateStore_NilObjectStoreOnApp verifies cert store creation error.
func TestApp_NewCertificateStore_NilObjectStoreOnApp(t *testing.T) {
	_, err := (&App{Logger: logging.DefaultLogger()}).NewCertificateStore(nil)
	require.Error(t, err)
	var target ErrNilObjectStore
	assert.ErrorAs(t, err, &target)
}

// TestApp_Close_CanceledContext verifies Close with canceled context.
func TestApp_Close_CanceledContext(t *testing.T) {
	app := NewApp()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.NoError(t, app.Close(ctx))
}

// TestApp_FQDN_MultiSubdomain verifies FQDN with multi-level domain.
func TestApp_FQDN_MultiSubdomain(t *testing.T) {
	assert.Equal(t, "node01.us.east.example.com",
		(&App{Hostname: "node01", Domain: "us.east.example.com"}).FQDN())
}

// TestApp_SetQuicBaaSCA_NilCAIsNoop verifies that SetQuicBaaSCA(nil) returns
// nil without touching any factory state.
func TestApp_SetQuicBaaSCA_NilCAIsNoop(t *testing.T) {
	app := NewApp()
	assert.NoError(t, app.SetQuicBaaSCA(nil))
}

// TestApp_SetQuicBaaSCA_NilFactoryIsNoop verifies that SetQuicBaaSCA returns
// nil when no DAO factory has been initialized (quiet no-op path for early
// callers that run before QuicBaaS is started).
func TestApp_SetQuicBaaSCA_NilFactoryIsNoop(t *testing.T) {
	app := NewApp()
	assert.Nil(t, app.daoFactory)
	// nil CA — both the nil-CA guard and the nil-factory guard fire as no-ops.
	assert.NoError(t, app.SetQuicBaaSCA(nil))
}
