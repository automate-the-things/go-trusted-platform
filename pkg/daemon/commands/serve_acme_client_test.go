// Copyright (c) 2024 Jeremy Hahn
// Copyright (c) 2024 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed under the GNU Affero General Public
// License v3.0 and a Commercial License. See LICENSE file in the root
// directory.

package commands

import (
	"bytes"
	"context"
	"testing"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

func TestInitACMEClientForCertManagement_Guards(t *testing.T) {
	// Every case returns before any network, so the client stays unset. Only
	// a BMC that asks for ACME on a node with no ACME client warns about it.
	const noClient = "BMC is configured for ACME issuance but no ACME client"
	acmeBMC := func() *bmc.Config {
		return &bmc.Config{Certificate: &bmc.Identity{ACME: &bmc.ACMEConfig{Challenge: "http-01"}}}
	}
	cases := []struct {
		name     string
		app      *app.App
		wantWarn bool
	}{
		{name: "nil app", app: nil},
		{name: "no bmc", app: &app.App{}},
		{name: "bmc without a certificate", app: &app.App{BMCConfig: &bmc.Config{}}},
		{name: "certificate without acme", app: &app.App{BMCConfig: &bmc.Config{Certificate: &bmc.Identity{}}}},
		{name: "acme without a challenge", app: &app.App{BMCConfig: &bmc.Config{Certificate: &bmc.Identity{ACME: &bmc.ACMEConfig{}}}}},
		{name: "no acme client configured", app: &app.App{BMCConfig: acmeBMC()}, wantWarn: true},
		{name: "acme config without a client", app: &app.App{BMCConfig: acmeBMC(), ACMEConfig: &trustedca.ACMEConfig{}}, wantWarn: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logger, logs := bufferLogger()
			initACMEClientForCertManagement(context.Background(), logger, tc.app)
			if tc.app != nil {
				assert.Nil(t, tc.app.ACMEClient)
			}
			assert.Equal(t, tc.wantWarn, bytes.Contains(logs.Bytes(), []byte(noClient)), logs.String())
		})
	}
}
