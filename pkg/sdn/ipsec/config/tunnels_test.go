// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package config

import (
	"errors"
	"testing"
	"time"
)

func validTunnelsConfig() *TunnelsConfig {
	return &TunnelsConfig{
		Token:           TokenConfig{Handle: "6970736563"},
		CertificateFile: "/etc/platform/ipsec/tunnel.pem",
		CRLFiles:        []string{"/etc/platform/ipsec/root.crl"},
	}
}

func TestTunnelsConfig_Validate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(c *TunnelsConfig)
		field  string // empty when the section is accepted
		want   error
	}{
		{"defaults", func(*TunnelsConfig) {}, "", nil},
		{"every key", func(c *TunnelsConfig) {
			c.VICISocket = "/run/charon/charon.vici"
			c.Token.Module = "hsm_2"
			c.Token.PINFile = "/etc/platform/ipsec/token.pin"
			c.CPOutageTolerance = 8 * time.Hour
			c.CertLifetime = 24 * time.Hour
		}, "", nil},
		{"no CRL files", func(c *TunnelsConfig) { c.CRLFiles = nil }, "crl-files", ErrRequired},
		{"relative socket", func(c *TunnelsConfig) { c.VICISocket = "charon.vici" }, "vici-socket", ErrRelativePath},
		{"missing certificate", func(c *TunnelsConfig) { c.CertificateFile = "" }, "certificate-file", ErrRequired},
		{"relative certificate", func(c *TunnelsConfig) { c.CertificateFile = "tunnel.pem" }, "certificate-file", ErrRelativePath},
		{"relative CRL", func(c *TunnelsConfig) { c.CRLFiles = append(c.CRLFiles, "tunnel.crl") }, "crl-files[1]", ErrRelativePath},
		{"missing handle", func(c *TunnelsConfig) { c.Token.Handle = "" }, "token.handle", ErrRequired},
		{"handle not hex", func(c *TunnelsConfig) { c.Token.Handle = "ipsec" }, "token.handle", ErrInvalidHandle},
		{"module given as a path", func(c *TunnelsConfig) { c.Token.Module = "/usr/lib/p11.so" }, "token.module", ErrInvalidModule},
		{"relative PIN file", func(c *TunnelsConfig) { c.Token.PINFile = "token.pin" }, "token.pin-file", ErrRelativePath},
		{"negative outage", func(c *TunnelsConfig) { c.CPOutageTolerance = -time.Hour }, "cp-outage-tolerance", ErrNegativeDuration},
		{"negative lifetime", func(c *TunnelsConfig) { c.CertLifetime = -time.Hour }, "cert-lifetime", ErrNegativeDuration},
		{"lifetime below 3x the outage", func(c *TunnelsConfig) { c.CertLifetime = 71 * time.Hour }, "cert-lifetime", ErrLifetimeTooShort},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := validTunnelsConfig()
			tt.mutate(c)
			checkRefusal(t, c.Validate(), "gateway.tunnel-ipsec.", tt.field, tt.want)
		})
	}

	var absent *TunnelsConfig
	if err := absent.Validate(); err != nil {
		t.Fatalf("absent section: %v", err)
	}
	if got := validTunnelsConfig().EffectiveVICISocket(); got != DefaultVICISocket {
		t.Errorf("EffectiveVICISocket = %q, want %q", got, DefaultVICISocket)
	}
	if got := validTunnelsConfig().EffectiveTokenModule(); got != DefaultTokenModule {
		t.Errorf("EffectiveTokenModule = %q, want %q", got, DefaultTokenModule)
	}
}

// TestTunnelsConfig_ValidatePerTunnel checks the section of one tunnel.
func TestTunnelsConfig_ValidatePerTunnel(t *testing.T) {
	tests := []struct {
		name       string
		cfg        *TunnelSAConfig
		field      string
		want       error
		wantRekey  time.Duration
		wantWindow uint32
	}{
		{name: "absent", wantRekey: time.Hour, wantWindow: 1024},
		{name: "empty", cfg: &TunnelSAConfig{}, wantRekey: time.Hour, wantWindow: 1024},
		{
			name: "least values", cfg: &TunnelSAConfig{RekeyInterval: 5 * time.Minute, ReplayWindow: 1024},
			wantRekey: 5 * time.Minute, wantWindow: 1024,
		},
		{
			name: "own values", cfg: &TunnelSAConfig{RekeyInterval: 8 * time.Hour, ReplayWindow: 4096},
			wantRekey: 8 * time.Hour, wantWindow: 4096,
		},
		{name: "rekeys too often", cfg: &TunnelSAConfig{RekeyInterval: 5*time.Minute - 1}, field: "rekey-interval", want: ErrRekeyTooShort},
		{name: "negative interval", cfg: &TunnelSAConfig{RekeyInterval: -time.Hour}, field: "rekey-interval", want: ErrNegativeDuration},
		{name: "narrow window", cfg: &TunnelSAConfig{ReplayWindow: 1023}, field: "replay-window", want: ErrReplayWindowTooSmall},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkRefusal(t, tt.cfg.Validate(), "ipsec.", tt.field, tt.want)
			if tt.want != nil {
				return
			}
			if got := tt.cfg.EffectiveRekeyInterval(); got != tt.wantRekey {
				t.Errorf("EffectiveRekeyInterval = %v, want %v", got, tt.wantRekey)
			}
			if got := tt.cfg.EffectiveReplayWindow(); got != tt.wantWindow {
				t.Errorf("EffectiveReplayWindow = %d, want %d", got, tt.wantWindow)
			}
		})
	}
}

// checkRefusal checks that err is want, reported under section and field,
// or nil when field is empty.
func checkRefusal(t *testing.T, err error, section, field string, want error) {
	t.Helper()
	if field == "" {
		if err != nil {
			t.Fatalf("Validate: %v", err)
		}
		return
	}
	var refused *ConfigError
	if !errors.As(err, &refused) || !errors.Is(err, want) || refused.Field != field {
		t.Fatalf("Validate: err = %v, want %v on %s", err, want, field)
	}
	if got, text := err.Error(), section+field+": "+want.Error(); got != text {
		t.Fatalf("Error() = %q, want %q", got, text)
	}
}

func TestTunnelsConfig_ReauthIsHalfTheLifetime(t *testing.T) {
	tests := []struct {
		name             string
		lifetime, outage time.Duration
		want             time.Duration
	}{
		{"defaults", 0, 0, 36 * time.Hour},
		{"own lifetime", 90 * 24 * time.Hour, 0, 45 * 24 * time.Hour},
		{"lifetime from the outage", 0, 8 * time.Hour, 12 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := validTunnelsConfig()
			c.CertLifetime, c.CPOutageTolerance = tt.lifetime, tt.outage
			if got := c.ReauthTime(); got != tt.want {
				t.Fatalf("ReauthTime = %v, want %v", got, tt.want)
			}
		})
	}
}
