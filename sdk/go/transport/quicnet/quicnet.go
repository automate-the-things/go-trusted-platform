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

package quicnet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math"
	"net"

	"github.com/quic-go/quic-go"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// hybridCurves is the only key exchange either side offers: the hybrid
// X25519 + ML-KEM-768 group. There is no classical fallback.
var hybridCurves = []tls.CurveID{tls.X25519MLKEM768}

// Config carries the deployment's certificates and the listener's
// pre-authentication protections. The same type configures Listen and Dial;
// fields that apply to one side only say so.
type Config struct {
	// Certificates is this unit's certificate chain and key. Required for
	// Listen; Dial presents it as the client certificate.
	Certificates []tls.Certificate

	// RootCAs is the deployment's CA pool. Dial verifies the server against
	// it; Listen requires and verifies a client certificate against it.
	// Required on both sides.
	RootCAs *x509.CertPool

	// NextProtos is the ALPN list. Defaults to quicwire.ALPNProtocol.
	NextProtos []string

	// ServerName is the name Dial verifies the server certificate for.
	// Dial only; defaults to the host part of the dialed address.
	ServerName string

	// SessionCache stores TLS session tickets for resumption (and 0-RTT
	// unless Disable0RTT is set). Dial only; nil disables resumption.
	SessionCache tls.ClientSessionCache

	// RetryAboveRate is the listener-wide rate of new connection attempts
	// per second above which every further attempt must first complete a
	// QUIC Retry. 0 never sends a Retry. Listen only.
	RetryAboveRate float64

	// Disable0RTT refuses 0-RTT: the listener does not accept early data
	// and Dial never sends it.
	//
	// 0-RTT is on in the zero value. Early data can be replayed by an
	// attacker, and Accept returns a connection before its handshake
	// completes. A caller whose first request is not idempotent should set
	// Disable0RTT or wait on the connection's HandshakeComplete().
	Disable0RTT bool

	// PerSourceRate and PerSourceBurst bound new connection attempts per
	// source IP (an IPv6 source is its /64): a token bucket, tokens per
	// second and bucket size, kept in an LRU table bounded to a fixed
	// number of sources. An attempt over the budget is refused with
	// ErrSourceRateLimited before the TLS handshake. PerSourceRate 0 turns
	// the limit off; a negative or non-finite rate is a ConfigError; a
	// burst below 1 is taken as 1. Listen only.
	PerSourceRate  float64
	PerSourceBurst int

	// PerPrefixRate and PerPrefixBurst bound new connection attempts per
	// aggregated prefix: every source in the same IPv4 /PrefixBits4 or IPv6
	// /PrefixBits6 shares one token bucket, kept in an LRU table bounded
	// like the per-source one. It is checked after the per-source bucket;
	// an attempt over it is refused with ErrPrefixRateLimited before the
	// TLS handshake. PerPrefixRate 0 turns the limit off; a negative or
	// non-finite rate is a ConfigError; a burst below 1 is taken as 1.
	// PrefixBits4 (0..32) and PrefixBits6 (0..128) default to
	// DefaultPrefixBits4 and DefaultPrefixBits6 when 0; a value out of range
	// is a ConfigError. Listen only.
	PerPrefixRate  float64
	PerPrefixBurst int
	PrefixBits4    int
	PrefixBits6    int
}

// PreAuthLimit returns the per-source and per-prefix limits of c.
func (c Config) PreAuthLimit() PreAuthLimit {
	return PreAuthLimit{
		PerSourceRate:  c.PerSourceRate,
		PerSourceBurst: c.PerSourceBurst,
		PerPrefixRate:  c.PerPrefixRate,
		PerPrefixBurst: c.PerPrefixBurst,
		PrefixBits4:    c.PrefixBits4,
		PrefixBits6:    c.PrefixBits6,
	}
}

func (c Config) nextProtos() []string {
	if len(c.NextProtos) > 0 {
		return c.NextProtos
	}
	return []string{quicwire.ALPNProtocol}
}

func serverTLSConfig(cfg Config) (*tls.Config, error) {
	if len(cfg.Certificates) == 0 {
		return nil, &ConfigError{Field: "Certificates", Reason: "listener needs a certificate"}
	}
	if cfg.RootCAs == nil {
		return nil, &ConfigError{Field: "RootCAs", Reason: "listener needs the CA pool to verify clients"}
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: hybridCurves,
		Certificates:     cfg.Certificates,
		ClientCAs:        cfg.RootCAs,
		RootCAs:          cfg.RootCAs,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		NextProtos:       cfg.nextProtos(),
	}, nil
}

func clientTLSConfig(cfg Config) (*tls.Config, error) {
	if cfg.RootCAs == nil {
		return nil, &ConfigError{Field: "RootCAs", Reason: "dialer needs the CA pool to verify the server"}
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   hybridCurves,
		Certificates:       cfg.Certificates,
		RootCAs:            cfg.RootCAs,
		ServerName:         cfg.ServerName,
		NextProtos:         cfg.nextProtos(),
		ClientSessionCache: cfg.SessionCache,
	}, nil
}

// Listener accepts QUIC connections on a UDP socket it owns.
type Listener struct {
	udp     *net.UDPConn
	tr      *quic.Transport
	accept  func(context.Context) (*quic.Conn, error)
	closeLn func() error
}

// Listen opens a UDP socket on addr and listens for QUIC connections on it
// with cfg's certificates and protections.
func Listen(addr string, cfg Config) (*Listener, error) {
	return listen(addr, cfg, nil)
}

// listen is Listen with a hook that observes every admitted connection
// attempt before the per-source check (tests only).
func listen(addr string, cfg Config, hook func(*quic.ClientInfo)) (*Listener, error) {
	if r := cfg.RetryAboveRate; r < 0 || math.IsNaN(r) || math.IsInf(r, 0) {
		return nil, &ConfigError{Field: "RetryAboveRate", Reason: "must be a finite rate >= 0"}
	}
	limit := cfg.PreAuthLimit()
	if err := limit.Validate(); err != nil {
		return nil, err
	}
	tlsConf, err := serverTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}

	tr := &quic.Transport{Conn: udp}
	if cfg.RetryAboveRate > 0 {
		retry := newRateLimiter(cfg.RetryAboveRate, int(math.Ceil(cfg.RetryAboveRate)), nil)
		// Called for attempts without a valid token: once the listener-wide
		// rate is exceeded, require a Retry round trip.
		tr.VerifySourceAddress = func(net.Addr) bool { return !retry.allow() }
	}
	var admit *Admitter
	if limit.PerSourceRate > 0 || limit.PerPrefixRate > 0 {
		if admit, err = NewAdmitter(limit); err != nil {
			_ = udp.Close()
			return nil, err
		}
	}
	if hook != nil || admit != nil {
		tr.ConnContext = func(ctx context.Context, ci *quic.ClientInfo) (context.Context, error) {
			if hook != nil {
				hook(ci)
			}
			// The source bucket first, then its prefix's: both refuse
			// before the TLS handshake.
			if err := admit.Allow(ci.RemoteAddr); err != nil {
				return ctx, err
			}
			return ctx, nil
		}
	}

	qconf := &quic.Config{Allow0RTT: !cfg.Disable0RTT}
	l := &Listener{udp: udp, tr: tr}
	if cfg.Disable0RTT {
		ln, err := tr.Listen(tlsConf, qconf)
		if err != nil {
			_ = tr.Close()
			_ = udp.Close()
			return nil, err
		}
		l.accept, l.closeLn = ln.Accept, ln.Close
	} else {
		ln, err := tr.ListenEarly(tlsConf, qconf)
		if err != nil {
			_ = tr.Close()
			_ = udp.Close()
			return nil, err
		}
		l.accept, l.closeLn = ln.Accept, ln.Close
	}
	return l, nil
}

// Accept waits for the next connection.
func (l *Listener) Accept(ctx context.Context) (*quic.Conn, error) {
	return l.accept(ctx)
}

// Addr is the local address of the listener's UDP socket.
func (l *Listener) Addr() net.Addr {
	return l.udp.LocalAddr()
}

// Close stops the listener and closes the transport and UDP socket it owns.
func (l *Listener) Close() error {
	err := errors.Join(l.closeLn(), l.tr.Close())
	if uerr := l.udp.Close(); uerr != nil && !errors.Is(uerr, net.ErrClosed) {
		err = errors.Join(err, uerr)
	}
	return err
}

// Dial opens a QUIC connection to addr with cfg's certificates. Unless
// Disable0RTT is set it dials early, sending 0-RTT data when cfg's
// SessionCache holds a ticket that allows it.
func Dial(ctx context.Context, addr string, cfg Config) (*quic.Conn, error) {
	tlsConf, err := clientTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	qconf := &quic.Config{}
	if cfg.Disable0RTT {
		return quic.DialAddr(ctx, addr, tlsConf, qconf)
	}
	return quic.DialAddrEarly(ctx, addr, tlsConf, qconf)
}
