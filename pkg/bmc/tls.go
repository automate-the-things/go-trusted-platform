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

package bmc

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ipmiBMCPort is the standard IPMI over LAN port. When a Config whose
// protocol is not Redfish carries this port number in a context where
// HTTPS connectivity is needed, httpsEndpoint falls back to port 443. A
// Redfish config is dialled on its own port, 623 included.
const ipmiBMCPort = 623

// TLSProvider produces a *tls.Config for a specific BMC endpoint.
//
// It is wired by the daemon as a closure over the platform trust
// resolver's ClassBMC chain, allowing pkg/bmc to build verified TLS
// connections against BMCs without coupling the package to pkg/trust.
// The endpoint argument is a host:port string derived from the Config.
type TLSProvider interface {
	TLSConfig(ctx context.Context, endpoint string) (*tls.Config, error)
}

// ErrTLSProvider is returned when a TLSProvider call fails.
type ErrTLSProvider struct {
	Endpoint string
	Err      error
}

func (e ErrTLSProvider) Error() string {
	if e.Endpoint != "" {
		return fmt.Sprintf("bmc: TLS provider failed for %s: %v", e.Endpoint, e.Err)
	}
	return fmt.Sprintf("bmc: TLS provider failed: %v", e.Err)
}

func (e ErrTLSProvider) Unwrap() error { return e.Err }

// httpsEndpoint derives the host:port string used when building a TLS
// connection to a BMC. A zero port becomes 443 for every protocol. Port
// 623, the standard IPMI port, becomes 443 unless cfg.Protocol is
// ProtocolRedfish: such a config was made for IPMI and its HTTPS service
// is on 443, while the Redfish transport dials cfg.Port, so trust is
// resolved for the port it connects to. Any other port is kept.
func httpsEndpoint(cfg *Config) string {
	port := cfg.Port
	if port == 0 || (port == ipmiBMCPort && cfg.Protocol != ProtocolRedfish) {
		port = 443
	}
	return net.JoinHostPort(cfg.Address, strconv.Itoa(port))
}

// HTTPSEndpoint returns the host:port string suitable for HTTPS connections
// to the BMC described by cfg, with the port rule of httpsEndpoint (623
// becomes 443 unless the protocol is Redfish). It is the exported form of httpsEndpoint for
// callers outside the bmc package (e.g. pkg/app).
func HTTPSEndpoint(cfg *Config) string {
	return httpsEndpoint(cfg)
}

// BuildTLSConfig returns a *tls.Config suitable for connecting to the
// BMC described by cfg.
//
// Provider path: when cfg.TLS is non-nil, TLSConfig is called on the
// provider with the HTTPS endpoint derived from cfg. A copy of the
// provider's result that offers TLS 1.3 only is returned (TLS13Only): a
// management controller without TLS 1.3 is refused.
//
// Secure default: when cfg.TLS is nil, a standard verified TLS config
// is returned (system roots, TLS 1.3 only, no InsecureSkipVerify). Connections
// to BMCs presenting self-signed or private-CA certificates will fail;
// operators must supply a TLSProvider (e.g. via the platform trust resolver
// ClassBMC scope with an spki, ca-file, or tofu strategy).
func BuildTLSConfig(ctx context.Context, cfg *Config) (*tls.Config, error) {
	if cfg.TLS != nil {
		endpoint := httpsEndpoint(cfg)
		tlsCfg, err := cfg.TLS.TLSConfig(ctx, endpoint)
		if err != nil {
			return nil, ErrTLSProvider{Endpoint: endpoint, Err: err}
		}
		return TLS13Only(tlsCfg), nil
	}

	// No provider configured: return a secure system-roots default.
	// Callers must inject a TLSProvider for BMCs with private-CA or
	// self-signed certificates.
	return TLS13Only(nil), nil
}

// tlsAlertProtocolVersion is the alert a peer sends when it shares no
// protocol version with the client (RFC 8446 section 6.2).
const tlsAlertProtocolVersion tls.AlertError = 70

// ErrTLS13Required is returned when a peer does not speak TLS 1.3. Every
// link to a management controller, and to the other equipment and
// services the company does not make (a time server among them), offers
// TLS 1.3 only, and a peer that
// answers with an older version is refused: no connection is made and no
// request is sent. Address is the peer's host:port. Callers test for it
// with errors.As.
type ErrTLS13Required struct {
	Address string
	Err     error
}

func (e ErrTLS13Required) Error() string {
	return fmt.Sprintf("tls: %s does not speak TLS 1.3; a peer without TLS 1.3 is refused: %v", e.Address, e.Err)
}

func (e ErrTLS13Required) Unwrap() error { return e.Err }

// TLS13Only returns a copy of cfg that offers TLS 1.3 and nothing else.
// A nil cfg yields a verified system-roots configuration. cfg itself is
// never modified: a TLSProvider may hand the same *tls.Config to every
// caller.
func TLS13Only(cfg *tls.Config) *tls.Config {
	out := &tls.Config{}
	if cfg != nil {
		out = cfg.Clone()
	}
	out.MinVersion = tls.VersionTLS13
	out.MaxVersion = tls.VersionTLS13
	return out
}

// TLS13Refusal returns ErrTLS13Required for address when err is a
// handshake that failed because the peer does not speak TLS 1.3, and err
// unchanged otherwise (nil stays nil).
func TLS13Refusal(address string, err error) error {
	if err == nil || !isVersionRefusal(err) {
		return err
	}
	var already ErrTLS13Required
	if errors.As(err, &already) {
		return err
	}
	return ErrTLS13Required{Address: address, Err: err}
}

// isVersionRefusal reports whether err is a handshake failure over the
// protocol version: the peer sent the protocol_version alert, or it chose
// a version the client did not offer.
func isVersionRefusal(err error) bool {
	var alert tls.AlertError
	if errors.As(err, &alert) && alert == tlsAlertProtocolVersion {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "protocol version not supported") ||
		strings.Contains(msg, "unsupported protocol version")
}

// tcpDialTimeout, tcpKeepAlive and tlsHandshakeTimeout bound a TLS 1.3 dial.
// They are the values of http.DefaultTransport, which does not apply its own
// to a custom DialTLSContext.
const (
	tcpDialTimeout      = 30 * time.Second
	tcpKeepAlive        = 30 * time.Second
	tlsHandshakeTimeout = 10 * time.Second
)

// tcpDialer returns the dialer of every connection of a TLS 1.3 transport.
func tcpDialer() *net.Dialer {
	return &net.Dialer{Timeout: tcpDialTimeout, KeepAlive: tcpKeepAlive}
}

// DialTLS13 returns a DialTLSContext function that offers TLS 1.3 only
// and turns a refused version into ErrTLS13Required for the dialled
// address. A peer that does not answer fails the dial after the timeouts of
// http.DefaultTransport.
func DialTLS13(cfg *tls.Config) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialTLS13(cfg, tlsHandshakeTimeout)
}

func dialTLS13(cfg *tls.Config, handshakeTimeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	cfg = TLS13Only(cfg)
	dialer := tcpDialer()
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		connCfg := cfg
		if connCfg.ServerName == "" {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, errors.Join(err, raw.Close())
			}
			connCfg = cfg.Clone()
			connCfg.ServerName = host
		}
		handshakeCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		conn := tls.Client(raw, connCfg)
		if err := conn.HandshakeContext(handshakeCtx); err != nil {
			_ = raw.Close() // the handshake error is the one to report
			return nil, TLS13Refusal(addr, err)
		}
		return conn, nil
	}
}

// NewTLS13Transport returns an *http.Transport whose HTTPS connections
// offer TLS 1.3 only (cfg is copied, not modified). A peer that does not
// speak TLS 1.3 fails the request with ErrTLS13Required. Behind an HTTP
// CONNECT proxy the transport makes the peer's handshake itself, with the
// same configuration: a caller that sets Proxy passes the request's error
// through TLS13Refusal.
func NewTLS13Transport(cfg *tls.Config) *http.Transport {
	cfg = TLS13Only(cfg)
	return &http.Transport{
		TLSClientConfig:     cfg,
		DialContext:         tcpDialer().DialContext,
		DialTLSContext:      DialTLS13(cfg),
		TLSHandshakeTimeout: tlsHandshakeTimeout,
	}
}
