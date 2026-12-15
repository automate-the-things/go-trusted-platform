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
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/deviceverdict"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/anycast"
)

func validAnycast() *AnycastConfig {
	return &AnycastConfig{Prefix: "203.0.113.0/24", DeviceID: 7, NoPermit: true}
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
		"roa max-length above ipv4 bits": func(c *AnycastConfig) {
			c.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{{Prefix: "203.0.113.0/24", ASN: 1, MaxLength: 33}}}
		},
		"roa max-length above ipv6 bits": func(c *AnycastConfig) {
			c.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{
				{Prefix: "203.0.113.0/24", ASN: 1}, {Prefix: "2001:db8::/32", ASN: 1, MaxLength: 129}}}
		},
		"no roa covers the prefix": func(c *AnycastConfig) {
			c.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{{Prefix: "198.51.100.0/24", ASN: 1}}}
		},
		"roa max-length short of the prefix": func(c *AnycastConfig) {
			c.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{{Prefix: "203.0.112.0/23", ASN: 1}}}
		},
		"roa of another origin": func(c *AnycastConfig) {
			c.OriginASN = 64500
			c.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{{Prefix: "203.0.113.0/24", ASN: 64501}}}
		},
		"no authorities without no-permit": func(c *AnycastConfig) { c.NoPermit = false },
		"no-permit with authorities": func(c *AnycastConfig) {
			c.PermitAuthorities, c.PermitFile, c.Holder = []string{key}, "/p", "gw-a"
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
	c.NoPermit = false
	c.PermitAuthorities, c.PermitFile, c.Holder = []string{key}, "/p", "gw-a"
	c.HealthChecks = []AnycastHealthCheckConfig{{Name: "web", Address: "127.0.0.1:443"}}
	c.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{
		{Prefix: "198.51.100.0/24", ASN: 64500}, {Prefix: "203.0.112.0/22", MaxLength: 24, ASN: 64500}}}
	require.NoError(t, c.Validate())
	_, err = c.originatorConfig(64500)
	require.NoError(t, err)
	_, err = c.originatorConfig(64501)
	require.ErrorContains(t, err, "authorises", "a ROA of the local AS only is checked against it")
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
	assert.Contains(t, invalid.Reason, "bgp: section")

	cfg.BGP = &bgp.BGPConfig{RouterID: netip.MustParseAddr("192.0.2.1"), ASN: 64500}
	require.NoError(t, cfg.Validate(), "a valid bgp: section and anycast: section pass")

	cfg.Anycast.DeviceID = 0
	require.ErrorAs(t, cfg.Validate(), &invalid)
	assert.Contains(t, invalid.Reason, "device-id")

	// The ROA check takes the bgp: section's ASN as the origin.
	cfg.Anycast.DeviceID = 7
	cfg.Anycast.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{{Prefix: "203.0.113.0/24", ASN: 64501}}}
	require.ErrorAs(t, cfg.Validate(), &invalid)
	assert.Contains(t, invalid.Reason, "origin AS 64500")
}


func TestGatewayConfig_AnycastRefusesOverlappingStaticAnnounce(t *testing.T) {
	cfg := &GatewayConfig{Enabled: true, ID: "gw", Anycast: validAnycast()}
	prefix := netip.MustParsePrefix(cfg.Anycast.Prefix)
	cfg.BGP = &bgp.BGPConfig{RouterID: netip.MustParseAddr("192.0.2.1"), ASN: 64500}

	covering := netip.PrefixFrom(prefix.Addr(), prefix.Bits()-1).Masked().String()
	moreSpecific := netip.PrefixFrom(prefix.Addr(), prefix.Bits()+1).String()
	for _, static := range []string{prefix.String(), covering, moreSpecific} {
		cfg.BGP.Announce = &bgp.AnnounceConfig{IPv4Prefixes: []string{"198.51.100.0/24", static}}
		var invalid *ErrAnycastConfigInvalid
		require.ErrorAs(t, cfg.Validate(), &invalid, "static %s", static)
		assert.Contains(t, invalid.Reason, "overlaps the anycast prefix")
	}

	cfg.BGP.Announce = &bgp.AnnounceConfig{IPv4Prefixes: []string{"198.51.100.0/24"}}
	require.NoError(t, cfg.Validate(), "a disjoint static prefix passes")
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

	big := append(raw, bytes.Repeat([]byte(" "), MaxAnycastPermitFileSize)...)
	require.NoError(t, os.WriteFile(path, big, 0o600))
	_, err = src.Permit(context.Background())
	require.ErrorContains(t, err, "larger than", "an oversized permit file is refused, not read")
}

// fakeOwner is an anycast owner that ends as told.
type fakeOwner struct {
	run func(ctx context.Context) error
}

func (f fakeOwner) Run(ctx context.Context) error { return f.run(ctx) }

// recordingRouter counts withdraws; the first failWithdraws fail.
type recordingRouter struct {
	mu            sync.Mutex
	withdraws     int
	failWithdraws int
}

func (r *recordingRouter) Originate(context.Context, netip.Prefix, netip.Addr) error { return nil }

func (r *recordingRouter) Withdraw(context.Context, netip.Prefix) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.withdraws++
	if r.withdraws <= r.failWithdraws {
		return errors.New("router down")
	}
	return nil
}

func (r *recordingRouter) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.withdraws
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

var testAnycastPrefix = netip.MustParsePrefix("203.0.113.0/24")

// An owner that ends on its own (error, panic or plain return) withdraws
// the prefix and records the failure: the gate fails closed.
func TestAnycastSupervise_OwnerEndingWithdraws(t *testing.T) {
	cases := map[string]func(context.Context) error{
		"error":  func(context.Context) error { return errors.New("boom") },
		"panic":  func(context.Context) error { panic("boom") },
		"return": func(context.Context) error { return nil },
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			router := &recordingRouter{}
			r := &anycastRun{done: make(chan struct{})}
			r.supervise(context.Background(), fakeOwner{run: run}, router, testAnycastPrefix, time.Millisecond, discardLogger())
			assert.Equal(t, 1, router.count())
			require.Error(t, r.failed())
			assert.Contains(t, r.failed().Error(), "203.0.113.0/24")
		})
	}
}

func TestAnycastSupervise_RetriesAFailedWithdraw(t *testing.T) {
	router := &recordingRouter{failWithdraws: 2}
	r := &anycastRun{done: make(chan struct{})}
	r.supervise(context.Background(), fakeOwner{run: func(context.Context) error { return errors.New("boom") }},
		router, testAnycastPrefix, time.Millisecond, discardLogger())
	assert.Equal(t, 3, router.count())
}

// Stopping the run withdraws nothing and records no failure.
func TestAnycastSupervise_StopWithdrawsNothing(t *testing.T) {
	router := &recordingRouter{}
	ctx, cancel := context.WithCancel(context.Background())
	r := &anycastRun{done: make(chan struct{}), cancel: cancel}
	go r.supervise(ctx, fakeOwner{run: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }},
		router, testAnycastPrefix, time.Millisecond, discardLogger())
	r.stop(discardLogger())
	assert.Equal(t, 0, router.count())
	assert.NoError(t, r.failed())
}

func testTransit(a *AnycastConfig) *transitBackend {
	return &transitBackend{
		config:   &bgp.BGPConfig{RouterID: netip.MustParseAddr("192.0.2.1"), ASN: 64500, OutboundOnly: true},
		logger:   discardLogger(),
		anycast:  a,
		verdicts: notFoundVerdicts{},
	}
}

type notFoundVerdicts struct{}

func (notFoundVerdicts) LatestDeviceVerdict(context.Context, uint64) (*deviceverdict.RecordedDeviceVerdict, error) {
	return nil, anycast.ErrVerdictNotFound
}

// The transit service runs the anycast owner and its RPKI validator on its
// speaker past the end of the Start context, and stops both before the
// speaker.
func TestTransitBackend_AnycastStartStop(t *testing.T) {
	a := validAnycast()
	a.Interval = 10 * time.Millisecond
	a.RPKI = &AnycastRPKIConfig{Validators: []string{"v"}, ROAs: []AnycastROAConfig{{Prefix: "203.0.113.0/24", ASN: 64500}}}
	b := testTransit(a)
	ctx, cancel := context.WithCancel(context.Background())
	require.NoError(t, b.Start(ctx))
	cancel()
	require.NotNil(t, b.advert)
	advert := b.advert
	assert.True(t, b.Active())
	assert.True(t, b.Healthy())
	assert.True(t, advert.rpki.IsStarted(), "the validator outlives the Start context")
	select {
	case <-advert.done:
		t.Fatal("the owner ended with the Start context")
	case <-time.After(50 * time.Millisecond):
	}

	require.NoError(t, b.Stop(context.Background()))
	assert.Nil(t, b.advert)
	assert.False(t, b.Active())
	assert.False(t, advert.rpki.IsStarted())
	select {
	case <-advert.done:
	default:
		t.Fatal("Stop returned before the owner ended")
	}
}

// A speaker the anycast owner cannot start on is stopped again.
func TestTransitBackend_AnycastRefusalStopsTheSpeaker(t *testing.T) {
	a := validAnycast()
	a.NoPermit = false
	b := testTransit(a)
	var invalid *ErrAnycastConfigInvalid
	require.ErrorAs(t, b.Start(context.Background()), &invalid)
	assert.Nil(t, b.speaker)
	assert.Nil(t, b.advert)
	assert.False(t, b.Active())

	// Nothing is left behind: the corrected section starts.
	a.NoPermit = true
	require.NoError(t, b.Start(context.Background()))
	require.NoError(t, b.Stop(context.Background()))
}

// An owner that ended on its own makes the transit service unhealthy.
func TestTransitBackend_FailedOwnerIsUnhealthy(t *testing.T) {
	b := testTransit(validAnycast())
	require.NoError(t, b.Start(context.Background()))
	t.Cleanup(func() { require.NoError(t, b.Stop(context.Background())) })
	require.True(t, b.Healthy())
	b.mu.Lock()
	b.advert.mu.Lock()
	b.advert.failure = errors.New("owner ended")
	b.advert.mu.Unlock()
	b.mu.Unlock()
	assert.True(t, b.Active())
	assert.False(t, b.Healthy())
}
