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

package gateway

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/anycast"
)

func validAnycast() *AnycastConfig {
	return &AnycastConfig{Prefix: "203.0.113.0/24", DeviceID: 7}
}

func TestAnycastConfig_ValidateRefuses(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	key := base64.StdEncoding.EncodeToString(pub)
	cases := map[string]func(c *AnycastConfig){
		"bad prefix":               func(c *AnycastConfig) { c.Prefix = "nope" },
		"bad next hop":             func(c *AnycastConfig) { c.NextHop = "x" },
		"no device id":             func(c *AnycastConfig) { c.DeviceID = 0 },
		"bad authority key":        func(c *AnycastConfig) { c.PermitAuthorities = []string{"AAAA"} },
		"authority without file":   func(c *AnycastConfig) { c.PermitAuthorities = []string{key}; c.Holder = "gw-a" },
		"authority without holder": func(c *AnycastConfig) { c.PermitAuthorities = []string{key}; c.PermitFile = "/p" },
		"check without address":    func(c *AnycastConfig) { c.HealthChecks = []AnycastHealthCheckConfig{{Name: "x"}} },
		"check with bad address":   func(c *AnycastConfig) { c.HealthChecks = []AnycastHealthCheckConfig{{Name: "x", Address: "host"}} },
		"rpki without validators":  func(c *AnycastConfig) { c.RPKI = &AnycastRPKIConfig{} },
		"roa without asn": func(c *AnycastConfig) {
			c.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{{Prefix: "203.0.113.0/24"}}}
		},
		"roa max-length below bits": func(c *AnycastConfig) {
			c.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{{Prefix: "203.0.113.0/24", ASN: 1, MaxLength: 16}}}
		},
		"negative threshold": func(c *AnycastConfig) { c.FailThreshold = -1 },
		"negative grace":     func(c *AnycastConfig) { c.VerifierGrace = -time.Second },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := validAnycast()
			mutate(c)
			var invalid *ErrAnycastConfigInvalid
			require.ErrorAs(t, c.Validate(), &invalid)
		})
	}
	c := validAnycast()
	c.PermitAuthorities, c.PermitFile, c.Holder = []string{key}, "/p", "gw-a"
	c.HealthChecks = []AnycastHealthCheckConfig{{Name: "web", Address: "127.0.0.1:443"}}
	c.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{{Prefix: "203.0.113.0/24", ASN: 64500}}}
	require.NoError(t, c.Validate())
}

func TestAnycastConfig_OriginASNDefaultsToLocal(t *testing.T) {
	c := validAnycast()
	got, err := c.originatorConfig(64500)
	require.NoError(t, err)
	assert.Equal(t, uint32(64500), got.OriginASN)
	c.OriginASN = 64501
	got, err = c.originatorConfig(64500)
	require.NoError(t, err)
	assert.Equal(t, uint32(64501), got.OriginASN)
}

func TestGatewayConfig_AnycastNeedsBGP(t *testing.T) {
	cfg := &GatewayConfig{Enabled: true, ID: "gw", Anycast: validAnycast()}
	var invalid *ErrAnycastConfigInvalid
	require.ErrorAs(t, cfg.Validate(), &invalid)
	cfg.BGP = &bgp.BGPConfig{}
	cfg.Anycast.DeviceID = 0
	require.ErrorAs(t, cfg.Validate(), &invalid)
}

func TestBuildTransit_AnycastWithoutVerdictsRefused(t *testing.T) {
	g := &Gateway{config: &GatewayConfig{BGP: &bgp.BGPConfig{}, Anycast: validAnycast()}}
	_, err := buildTransit(g)
	var missing *ErrRuntimeMissing
	require.ErrorAs(t, err, &missing)

	g.config.Host = &HostRuntime{AnycastVerdicts: stubVerdicts{}}
	svc, err := buildTransit(g)
	require.NoError(t, err)
	tb := svc.(*transitBackend)
	assert.Same(t, g.config.Anycast, tb.anycast)
	assert.NotNil(t, tb.verdicts)
}

type stubVerdicts struct{ anycast.VerdictReader }

func TestTCPHealthCheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	check := tcpHealthCheck{name: "web", addr: addr, timeout: time.Second}
	require.NoError(t, check.Check(context.Background()))
	require.NoError(t, ln.Close())
	err = check.Check(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "web")
}

func TestFilePermitSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "permit.json")
	src := filePermitSource{path: path}
	_, err := src.Permit(context.Background())
	require.True(t, errors.Is(err, os.ErrNotExist), "missing permit file is an error: %v", err)

	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	_, err = src.Permit(context.Background())
	require.Error(t, err)

	_, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	want := anycast.Permit{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Holder: "gw-a",
		NotBefore: time.Unix(100, 0).UTC(), NotAfter: time.Unix(200, 0).UTC()}
	signed := anycast.SignPermit(want, priv)
	raw, err := json.Marshal(signed)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	got, err := src.Permit(context.Background())
	require.NoError(t, err)
	assert.Equal(t, want, got.Permit)
	assert.Equal(t, signed.Signature, got.Signature)
}
