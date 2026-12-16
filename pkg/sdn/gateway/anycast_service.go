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
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/bgp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/anycast"
)

// AnycastConfig is the `gateway.anycast:` section: the prefix the transit
// service's BGP speaker originates only while this gateway's health checks
// pass, its own attestation verdict affirms and, when permit authorities are
// configured, a valid announce permit is held (pkg/sdn/gateway/anycast). It
// needs the `bgp:` section; the transit speaker is its routing plane and the
// anycast owner is the only caller that originates or withdraws the prefix.
type AnycastConfig struct {
	// Prefix is the anycast prefix to originate.
	Prefix string `yaml:"prefix" json:"prefix" mapstructure:"prefix"`
	// NextHop is the next hop to originate with; empty lets the speaker
	// choose.
	NextHop string `yaml:"next-hop,omitempty" json:"next_hop,omitempty" mapstructure:"next-hop"`
	// OriginASN is the origin AS route origin validation checks; zero is the
	// bgp: section's ASN.
	OriginASN uint32 `yaml:"origin-asn,omitempty" json:"origin_asn,omitempty" mapstructure:"origin-asn"`
	// DeviceID is this gateway's platform device ID; its verdict gates
	// origination.
	DeviceID uint64 `yaml:"device-id" json:"device_id" mapstructure:"device-id"`
	// Holder names this gateway in announce permits.
	Holder string `yaml:"holder,omitempty" json:"holder,omitempty" mapstructure:"holder"`
	// PermitAuthorities are the base64 ed25519 public keys an announce
	// permit must be signed by; empty requires no permit.
	PermitAuthorities []string `yaml:"permit-authorities,omitempty" json:"permit_authorities,omitempty" mapstructure:"permit-authorities"`
	// PermitFile holds the JSON signed announce permit; it is read every
	// round, so a renewed permit is picked up without a restart.
	PermitFile string `yaml:"permit-file,omitempty" json:"permit_file,omitempty" mapstructure:"permit-file"`

	Interval         time.Duration `yaml:"interval,omitempty" json:"interval,omitempty" mapstructure:"interval"`
	FailThreshold    int           `yaml:"fail-threshold,omitempty" json:"fail_threshold,omitempty" mapstructure:"fail-threshold"`
	PassThreshold    int           `yaml:"pass-threshold,omitempty" json:"pass_threshold,omitempty" mapstructure:"pass-threshold"`
	HoldDown         time.Duration `yaml:"hold-down,omitempty" json:"hold_down,omitempty" mapstructure:"hold-down"`
	VerdictMaxAge    time.Duration `yaml:"verdict-max-age,omitempty" json:"verdict_max_age,omitempty" mapstructure:"verdict-max-age"`
	VerdictClockSkew time.Duration `yaml:"verdict-clock-skew,omitempty" json:"verdict_clock_skew,omitempty" mapstructure:"verdict-clock-skew"`
	VerifierGrace    time.Duration `yaml:"verifier-grace,omitempty" json:"verifier_grace,omitempty" mapstructure:"verifier-grace"`

	// HealthChecks are the checks every round runs; all must pass.
	HealthChecks []AnycastHealthCheckConfig `yaml:"health-checks,omitempty" json:"health_checks,omitempty" mapstructure:"health-checks"`
	// RPKI, when set, wires route origin validation of the prefix through
	// the bgp package's RPKI validator.
	RPKI *AnycastRPKIConfig `yaml:"rpki,omitempty" json:"rpki,omitempty" mapstructure:"rpki"`
}

// AnycastHealthCheckConfig is one TCP health check: it passes when a
// connection to Address opens within Timeout.
type AnycastHealthCheckConfig struct {
	Name    string        `yaml:"name" json:"name" mapstructure:"name"`
	Address string        `yaml:"address" json:"address" mapstructure:"address"`
	Timeout time.Duration `yaml:"timeout,omitempty" json:"timeout,omitempty" mapstructure:"timeout"`
}

// AnycastRPKIConfig configures the RPKI validator: its validator names and
// the ROAs it holds.
type AnycastRPKIConfig struct {
	Validators []string           `yaml:"validators" json:"validators" mapstructure:"validators"`
	ROAs       []AnycastROAConfig `yaml:"roas,omitempty" json:"roas,omitempty" mapstructure:"roas"`
}

// AnycastROAConfig is one route origin authorisation.
type AnycastROAConfig struct {
	Prefix    string `yaml:"prefix" json:"prefix" mapstructure:"prefix"`
	MaxLength int    `yaml:"max-length,omitempty" json:"max_length,omitempty" mapstructure:"max-length"`
	ASN       uint32 `yaml:"asn" json:"asn" mapstructure:"asn"`
}

// DefaultAnycastCheckTimeout bounds a TCP health check with no timeout.
const DefaultAnycastCheckTimeout = 2 * time.Second

// ErrAnycastConfigInvalid reports an unusable `gateway.anycast:` section.
type ErrAnycastConfigInvalid struct{ Reason string }

func (e *ErrAnycastConfigInvalid) Error() string {
	return "gateway: anycast: " + e.Reason
}

// Validate checks the section without building anything.
func (c *AnycastConfig) Validate() error {
	_, err := c.originatorConfig(0)
	return err
}

// originatorConfig parses the section into the anycast owner's Config;
// localASN stands in for a zero OriginASN.
func (c *AnycastConfig) originatorConfig(localASN uint32) (anycast.Config, error) {
	bad := func(format string, args ...any) (anycast.Config, error) {
		return anycast.Config{}, &ErrAnycastConfigInvalid{Reason: fmt.Sprintf(format, args...)}
	}
	prefix, err := netip.ParsePrefix(c.Prefix)
	if err != nil {
		return bad("prefix %q: %v", c.Prefix, err)
	}
	var nextHop netip.Addr
	if c.NextHop != "" {
		if nextHop, err = netip.ParseAddr(c.NextHop); err != nil {
			return bad("next-hop %q: %v", c.NextHop, err)
		}
	}
	if c.DeviceID == 0 {
		return bad("device-id is required")
	}
	keys := make([]ed25519.PublicKey, 0, len(c.PermitAuthorities))
	for i, k := range c.PermitAuthorities {
		raw, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return bad("permit-authorities[%d] is not a base64 ed25519 public key", i)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	if len(keys) > 0 && (c.PermitFile == "" || c.Holder == "") {
		return bad("permit-authorities need a permit-file and a holder")
	}
	for i, hc := range c.HealthChecks {
		if hc.Name == "" || hc.Address == "" {
			return bad("health-checks[%d] needs a name and an address", i)
		}
		if _, _, err := net.SplitHostPort(hc.Address); err != nil {
			return bad("health-checks[%d] address %q: %v", i, hc.Address, err)
		}
		if hc.Timeout < 0 {
			return bad("health-checks[%d] timeout is negative", i)
		}
	}
	if c.RPKI != nil {
		if len(c.RPKI.Validators) == 0 {
			return bad("rpki needs at least one validator")
		}
		for i, roa := range c.RPKI.ROAs {
			p, err := netip.ParsePrefix(roa.Prefix)
			if err != nil || roa.ASN == 0 || roa.MaxLength < 0 || (roa.MaxLength != 0 && roa.MaxLength < p.Bits()) {
				return bad("rpki.roas[%d] needs a prefix, an asn and a max-length not below the prefix length", i)
			}
		}
	}
	if c.FailThreshold < 0 || c.PassThreshold < 0 || c.Interval < 0 || c.HoldDown < 0 ||
		c.VerdictMaxAge < 0 || c.VerdictClockSkew < 0 || c.VerifierGrace < 0 {
		return bad("thresholds and durations must not be negative")
	}
	origin := c.OriginASN
	if origin == 0 {
		origin = localASN
	}
	return anycast.Config{
		Prefix:            prefix,
		NextHop:           nextHop,
		OriginASN:         origin,
		DeviceID:          c.DeviceID,
		Holder:            c.Holder,
		PermitAuthorities: keys,
		Interval:          c.Interval,
		FailThreshold:     c.FailThreshold,
		PassThreshold:     c.PassThreshold,
		HoldDown:          c.HoldDown,
		VerdictMaxAge:     c.VerdictMaxAge,
		VerdictClockSkew:  c.VerdictClockSkew,
		VerifierGrace:     c.VerifierGrace,
	}, nil
}

// tcpHealthCheck passes when a TCP connection to addr opens in time.
type tcpHealthCheck struct {
	name    string
	addr    string
	timeout time.Duration
}

func (t tcpHealthCheck) Name() string { return t.name }

func (t tcpHealthCheck) Check(ctx context.Context) error {
	d := net.Dialer{Timeout: t.timeout}
	conn, err := d.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return fmt.Errorf("anycast health check %s: dial %s: %w", t.name, t.addr, err)
	}
	return conn.Close()
}

// filePermitSource reads the signed announce permit from a JSON file.
type filePermitSource struct{ path string }

func (f filePermitSource) Permit(context.Context) (*anycast.SignedPermit, error) {
	raw, err := os.ReadFile(f.path)
	if err != nil {
		return nil, fmt.Errorf("anycast: read permit %s: %w", f.path, err)
	}
	var p anycast.SignedPermit
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("anycast: decode permit %s: %w", f.path, err)
	}
	return &p, nil
}

// rpkiSpeaker adapts the speaker to the RPKI validator.
type rpkiSpeaker struct{ s *bgp.Speaker }

func (r rpkiSpeaker) IsStarted() bool { return r.s.IsStarted() }
func (r rpkiSpeaker) GetASN() uint32  { return r.s.Config().ASN }

// anycastRun is a started anycast owner: Stop ends its rounds and waits.
type anycastRun struct {
	originator *anycast.Originator
	rpki       *bgp.RPKIValidator
	cancel     context.CancelFunc
	done       chan struct{}
}

// startAnycast builds the anycast owner over a started speaker and runs it
// until stop. Ending it withdraws nothing.
func startAnycast(ctx context.Context, cfg *AnycastConfig, speaker *bgp.Speaker, verdicts anycast.VerdictReader, logger *slog.Logger) (*anycastRun, error) {
	if verdicts == nil {
		return nil, &ErrRuntimeMissing{Service: ServiceTransit}
	}
	localASN := speaker.Config().ASN
	ocfg, err := cfg.originatorConfig(localASN)
	if err != nil {
		return nil, err
	}
	deps := anycast.Deps{
		Router:     anycast.SpeakerRouter{Speaker: speaker},
		Announcers: anycast.SpeakerView{Speaker: speaker, LocalASN: localASN},
		Verdicts:   verdicts,
		Logger:     logger,
	}
	if cfg.PermitFile != "" {
		deps.Permits = filePermitSource{path: cfg.PermitFile}
	}
	for _, hc := range cfg.HealthChecks {
		timeout := hc.Timeout
		if timeout == 0 {
			timeout = DefaultAnycastCheckTimeout
		}
		deps.Checks = append(deps.Checks, tcpHealthCheck{name: hc.Name, addr: hc.Address, timeout: timeout})
	}
	run := &anycastRun{done: make(chan struct{})}
	if cfg.RPKI != nil {
		rv, err := bgp.NewRPKIValidator(rpkiSpeaker{s: speaker}, cfg.RPKI.Validators, logger)
		if err != nil {
			return nil, fmt.Errorf("anycast: rpki validator: %w", err)
		}
		for _, roa := range cfg.RPKI.ROAs {
			p := netip.MustParsePrefix(roa.Prefix)
			maxLen := roa.MaxLength
			if maxLen == 0 {
				maxLen = p.Bits()
			}
			if err := rv.AddROA(&bgp.ROAEntry{Prefix: p, MaxLength: maxLen, ASN: roa.ASN, Source: "config"}); err != nil {
				return nil, fmt.Errorf("anycast: rpki roa %s: %w", roa.Prefix, err)
			}
		}
		if err := rv.Start(ctx); err != nil {
			return nil, fmt.Errorf("anycast: rpki validator start: %w", err)
		}
		run.rpki = rv
		deps.Validator = rv
	}
	o, err := anycast.NewOriginator(ocfg, deps)
	if err != nil {
		run.stopRPKI(logger)
		return nil, fmt.Errorf("anycast: %w", err)
	}
	run.originator = o
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	run.cancel = cancel
	go func() {
		defer close(run.done)
		if err := o.Run(runCtx); err != nil && !errors.Is(err, context.Canceled) {
			logger.Warn("anycast: owner ended", slog.Any("error", err))
		}
	}()
	return run, nil
}

func (r *anycastRun) stopRPKI(logger *slog.Logger) {
	if r.rpki == nil {
		return
	}
	if err := r.rpki.Stop(); err != nil {
		logger.Warn("anycast: stopping the rpki validator failed", slog.Any("error", err))
	}
}

// stop ends the owner's rounds, waits for the last one and stops the RPKI
// validator. It withdraws nothing.
func (r *anycastRun) stop(logger *slog.Logger) {
	if r == nil {
		return
	}
	r.cancel()
	<-r.done
	r.stopRPKI(logger)
}
