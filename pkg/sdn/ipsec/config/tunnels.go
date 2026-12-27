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
	"time"
)

// Defaults and limits for TunnelSAConfig.
const (
	// DefaultRekeyInterval is how often charon replaces the ESP keys of a
	// relay tunnel: strongSwan's own default.
	DefaultRekeyInterval = time.Hour

	// MinRekeyInterval is the shortest rekey interval accepted.
	MinRekeyInterval = 5 * time.Minute
)

// The sections a ConfigError of this file names.
const (
	tunnelsSection  = "gateway.tunnel-ipsec"
	tunnelSASection = "ipsec"
)

// TunnelsConfig is the gateway.tunnel-ipsec section: the one IKE identity
// of a gateway's relay tunnels. Its keys are those of the overlay.ipsec
// section, with the same defaults and rules.
//
// YAML form:
//
//	gateway:
//	  tunnel-ipsec:
//	    token:
//	      handle: 6970736563
//	    certificate-file: /etc/platform/ipsec/tunnel.pem
//	    crl-files: [/etc/platform/ipsec/root.crl, /etc/platform/ipsec/tunnel.crl]
type TunnelsConfig struct {
	// VICISocket is charon's control socket. Default DefaultVICISocket.
	VICISocket string `yaml:"vici-socket,omitempty" json:"vici_socket,omitempty" mapstructure:"vici-socket"`

	// Token locates the IKE private key in the node-local token.
	Token TokenConfig `yaml:"token" json:"token" mapstructure:"token"`

	// CertificateFile is a PEM file holding the tunnel certificate, then
	// the CA certificates peer certificates chain to. The certificate
	// names the local address of every ipsec tunnel.
	CertificateFile string `yaml:"certificate-file" json:"certificate_file" mapstructure:"certificate-file"`

	// CRLFiles hold the CRLs peers are checked against, one file per
	// issuer of the tunnel chain: PEM ("X509 CRL") or DER.
	CRLFiles []string `yaml:"crl-files,omitempty" json:"crl_files,omitempty" mapstructure:"crl-files"`

	// CertLifetime is the tunnel certificate's lifetime. Default and
	// minimum: OutageFactor × CPOutageTolerance.
	CertLifetime time.Duration `yaml:"cert-lifetime,omitempty" json:"cert_lifetime,omitempty" mapstructure:"cert-lifetime"`

	// CPOutageTolerance is the control-plane outage the tunnels must ride
	// through. Default DefaultCPOutageTolerance.
	CPOutageTolerance time.Duration `yaml:"cp-outage-tolerance,omitempty" json:"cp_outage_tolerance,omitempty" mapstructure:"cp-outage-tolerance"`
}

// Validate checks the section. An absent section is valid.
func (c *TunnelsConfig) Validate() error {
	if c == nil {
		return nil
	}
	// Unlike a VTEP's, this identity has no source but the file.
	if c.CertificateFile == "" {
		return &ConfigError{Section: tunnelsSection, Field: "certificate-file", Err: ErrRequired}
	}
	// charon fetches no CRL itself and checks revocation strictly: without
	// one no peer would ever be accepted.
	if len(c.CRLFiles) == 0 {
		return &ConfigError{Section: tunnelsSection, Field: "crl-files", Err: ErrRequired}
	}
	return InTunnels(c.overlay().Validate())
}

// InTunnels reports err, when it refuses a field the overlay section shares
// with gateway.tunnel-ipsec, under the latter's name. Any other error is
// returned as it is.
func InTunnels(err error) error { return inSection(tunnelsSection, err) }

// overlay is the section as an overlay section, so that one set of rules
// and defaults serves both. The keys only the overlay has hold values its
// rules accept; an error can therefore only name a key of c.
func (c *TunnelsConfig) overlay() *Config {
	return &Config{
		Enabled:           true,
		FabricInterface:   "lo",
		LocalAddress:      "192.0.2.1",
		VICISocket:        c.VICISocket,
		Token:             c.Token,
		CertificateFile:   c.CertificateFile,
		CRLFiles:          c.CRLFiles,
		CertLifetime:      c.CertLifetime,
		CPOutageTolerance: c.CPOutageTolerance,
	}
}

// EffectiveVICISocket is the configured socket or DefaultVICISocket.
func (c *TunnelsConfig) EffectiveVICISocket() string { return c.overlay().EffectiveVICISocket() }

// EffectiveTokenModule is the configured module or DefaultTokenModule.
func (c *TunnelsConfig) EffectiveTokenModule() string { return c.overlay().EffectiveTokenModule() }

// ReauthTime is the IKE reauthentication interval: half the certificate
// lifetime, as Config.ReauthTime.
func (c *TunnelsConfig) ReauthTime() time.Duration { return c.overlay().ReauthTime() }

// TunnelSAConfig is the ipsec section of one relay tunnel. It may be
// absent: every method takes a nil receiver as an empty section.
type TunnelSAConfig struct {
	// RekeyInterval is how often charon replaces the tunnel's ESP keys,
	// with a key exchange of their own. Default DefaultRekeyInterval,
	// minimum MinRekeyInterval.
	RekeyInterval time.Duration `yaml:"rekey-interval,omitempty" json:"rekey_interval,omitempty" mapstructure:"rekey-interval"`

	// ReplayWindow is the ESP anti-replay window in packets. Default and
	// minimum MinReplayWindow.
	ReplayWindow uint32 `yaml:"replay-window,omitempty" json:"replay_window,omitempty" mapstructure:"replay-window"`
}

// Validate checks the section. Its errors name the key below the tunnel
// ("ipsec.rekey-interval"); the caller knows which tunnel it is.
func (c *TunnelSAConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.RekeyInterval < 0 {
		return &ConfigError{Section: tunnelSASection, Field: "rekey-interval", Err: ErrNegativeDuration}
	}
	if c.RekeyInterval != 0 && c.RekeyInterval < MinRekeyInterval {
		return &ConfigError{Section: tunnelSASection, Field: "rekey-interval", Err: ErrRekeyTooShort}
	}
	return inSection(tunnelSASection, (&Config{ReplayWindow: c.ReplayWindow}).validateLimits())
}

// EffectiveRekeyInterval is the configured interval or
// DefaultRekeyInterval.
func (c *TunnelSAConfig) EffectiveRekeyInterval() time.Duration {
	if c != nil && c.RekeyInterval > 0 {
		return c.RekeyInterval
	}
	return DefaultRekeyInterval
}

// EffectiveReplayWindow is the configured window or MinReplayWindow.
func (c *TunnelSAConfig) EffectiveReplayWindow() uint32 {
	if c == nil {
		return MinReplayWindow
	}
	return (&Config{ReplayWindow: c.ReplayWindow}).EffectiveReplayWindow()
}

// inSection reports a refusal of the overlay's rules under section.
func inSection(section string, err error) error {
	var refused *ConfigError
	if errors.As(err, &refused) {
		return &ConfigError{Section: section, Field: refused.Field, Err: refused.Err}
	}
	return err
}
