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
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tls12OnlyController is a management controller that speaks TLS 1.2 and
// nothing newer. requests counts the HTTP requests that reached it: a
// refused handshake must leave it at zero.
type tls12OnlyController struct {
	server   *httptest.Server
	requests atomic.Int64
}

func newTLS12OnlyController(t *testing.T) *tls12OnlyController {
	t.Helper()
	c := &tls12OnlyController{}
	c.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c.requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	// The refusal under test: this peer offers no version above TLS 1.2.
	c.server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	c.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	c.server.StartTLS()
	t.Cleanup(c.server.Close)
	return c
}

// addr is the controller's host:port.
func (c *tls12OnlyController) addr() string { return c.server.Listener.Addr().String() }

// trustingProvider trusts the controller's certificate, so a failure can
// only come from the version.
func (c *tls12OnlyController) trustingProvider() *fakeTLSProvider {
	pool := x509.NewCertPool()
	pool.AddCert(c.server.Certificate())
	return &fakeTLSProvider{cfg: &tls.Config{RootCAs: pool}}
}

// redfishConfig is a Redfish Config for the controller, trusting its
// certificate.
func (c *tls12OnlyController) redfishConfig(t *testing.T) *Config {
	t.Helper()
	host, _, err := net.SplitHostPort(c.addr())
	if err != nil {
		t.Fatalf("split %s: %v", c.addr(), err)
	}
	return &Config{
		Address:  host,
		Port:     serverPort(t, c.server),
		Protocol: ProtocolRedfish,
		Username: "admin",
		Password: "secret",
		TLS:      c.trustingProvider(),
	}
}

// requireTLS13Refused fails unless err carries ErrTLS13Required naming
// the controller's address.
func requireTLS13Refused(t *testing.T, c *tls12OnlyController, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected ErrTLS13Required, got nil")
	}
	var refused ErrTLS13Required
	if !errors.As(err, &refused) {
		t.Fatalf("error %v (%T) is not ErrTLS13Required", err, err)
	}
	if refused.Address != c.addr() {
		t.Errorf("ErrTLS13Required.Address = %q, want %q", refused.Address, c.addr())
	}
	if !strings.Contains(err.Error(), "does not speak TLS 1.3") {
		t.Errorf("error %q does not say the peer lacks TLS 1.3", err)
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestTLS13Only_OffersOnlyTLS13AndCopies(t *testing.T) {
	in := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "bmc.example"}
	got := TLS13Only(in)
	if got.MinVersion != tls.VersionTLS13 || got.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions = %#x..%#x, want TLS 1.3 only", got.MinVersion, got.MaxVersion)
	}
	if got.ServerName != "bmc.example" {
		t.Errorf("ServerName = %q, want the input's", got.ServerName)
	}
	if in.MinVersion != tls.VersionTLS12 || in.MaxVersion != 0 {
		t.Error("TLS13Only modified its input")
	}
	if nilCfg := TLS13Only(nil); nilCfg.MinVersion != tls.VersionTLS13 || nilCfg.InsecureSkipVerify {
		t.Errorf("TLS13Only(nil) = %+v, want verified TLS 1.3 only", nilCfg)
	}
}

func TestBuildTLSConfig_ProviderPathOffersTLS13Only(t *testing.T) {
	provided := &tls.Config{MinVersion: tls.VersionTLS12}
	got, err := BuildTLSConfig(context.Background(), &Config{Address: "192.0.2.1", TLS: &fakeTLSProvider{cfg: provided}})
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	if got.MinVersion != tls.VersionTLS13 || got.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions = %#x..%#x, want TLS 1.3 only", got.MinVersion, got.MaxVersion)
	}
	if provided.MinVersion != tls.VersionTLS12 {
		t.Error("BuildTLSConfig modified the provider's shared config")
	}
}

func TestTLS13Refusal_LeavesOtherErrors(t *testing.T) {
	if TLS13Refusal("192.0.2.1:443", nil) != nil {
		t.Error("nil must stay nil")
	}
	other := errors.New("connection refused")
	if got := TLS13Refusal("192.0.2.1:443", other); got != other {
		t.Errorf("TLS13Refusal(other) = %v, want it unchanged", got)
	}
	once := TLS13Refusal("192.0.2.1:443", tlsAlertProtocolVersion)
	if twice := TLS13Refusal("192.0.2.1:443", once); twice != once {
		t.Error("an error already refused must not be wrapped again")
	}
}

func TestDialTLS13_RefusesTLS12Controller(t *testing.T) {
	c := newTLS12OnlyController(t)
	cfg := &tls.Config{RootCAs: c.trustingProvider().cfg.RootCAs}
	conn, err := DialTLS13(cfg)(context.Background(), "tcp", c.addr())
	if conn != nil {
		_ = conn.Close()
		t.Fatal("a TLS 1.2 controller must not connect")
	}
	requireTLS13Refused(t, c, err)
}

// TestRedfishClient_TLS12ControllerRefused drives every verb of the
// Redfish client that dials (EKCertificate answers without one), with the
// certificate, vendor-probe and MAC-discovery paths, against a TLS 1.2-only
// controller: each fails with ErrTLS13Required and no request reaches it.
func TestRedfishClient_TLS12ControllerRefused(t *testing.T) {
	c := newTLS12OnlyController(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := NewDefaultClientFactory(discardLogger()).NewClient(c.redfishConfig(t))
	if err != nil {
		requireTLS13Refused(t, c, err)
		return
	}
	defer client.Close()

	verbs := map[string]func() error{
		"power-on":         func() error { return client.PowerOn(ctx) },
		"power-off":        func() error { return client.PowerOff(ctx) },
		"power-reset":      func() error { return client.PowerReset(ctx) },
		"power-cycle":      func() error { return client.PowerCycle(ctx) },
		"power-status":     func() error { _, err := client.PowerStatus(ctx); return err },
		"set-boot-device":  func() error { return client.SetBootDevice(ctx, BootDevicePXE, false) },
		"get-boot-device":  func() error { _, err := client.GetBootDevice(ctx); return err },
		"mount-iso":        func() error { return client.MountISO(ctx, "https://192.0.2.1/boot.iso") },
		"unmount-iso":      func() error { return client.UnmountISO(ctx) },
		"media-status":     func() error { _, err := client.VirtualMediaStatus(ctx); return err },
		"sensors":          func() error { _, err := client.GetSensors(ctx); return err },
		"system-info":      func() error { _, err := client.GetSystemInfo(ctx); return err },
		"identity":         func() error { _, err := client.HardwareIdentity(ctx); return err },
		"clear-uefi-boot":  func() error { return client.ClearUEFIBootEntries(ctx) },
		"event-log":        func() error { _, err := client.GetEventLog(ctx); return err },
		"unmount-vmedia":   func() error { return client.UnmountVirtualMedia(ctx) },
		"vendor-probe":     func() error { return vendorProbe(ctx, c) },
		"cert-get":         func() error { return certGet(ctx, t, c) },
		"discover-macs":    func() error { _, err := DiscoverMACs(ctx, c.redfishConfig(t), discardLogger()); return err },
		"discover-mac-ipm": func() error { return discoverViaIPMIFallthrough(ctx, t, c) },
	}
	for name, verb := range verbs {
		t.Run(name, func(t *testing.T) {
			requireTLS13Refused(t, c, verb())
		})
	}
	if n := c.requests.Load(); n != 0 {
		t.Errorf("%d requests reached the TLS 1.2 controller, want none", n)
	}
}

func vendorProbe(ctx context.Context, c *tls12OnlyController) error {
	cfg := &Config{Address: "127.0.0.1", TLS: c.trustingProvider()}
	probe, err := NewVendorProbe(cfg, discardLogger())
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.server.URL+"/redfish/v1/", nil)
	if err != nil {
		return err
	}
	resp, err := probe.httpClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return err
}

func certGet(ctx context.Context, t *testing.T, c *tls12OnlyController) error {
	m, err := NewRedfishCertManager(c.redfishConfig(t), discardLogger())
	if err != nil {
		return err
	}
	defer m.Close()
	_, err = m.GetWebCertificate(ctx)
	return err
}

// discoverViaIPMIFallthrough configures IPMI on its standard port with the
// OEM command unsupported, so discovery falls through to Redfish on the
// controller.
func discoverViaIPMIFallthrough(ctx context.Context, t *testing.T, c *tls12OnlyController) error {
	stubIPMIOEMHostMACUnsupported(t)
	setRedfishProbePort(t, serverPort(t, c.server))
	cfg := c.redfishConfig(t)
	cfg.Protocol = ProtocolIPMI
	cfg.Port = ipmiBMCPort
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := DiscoverMACs(ctx, cfg, discardLogger())
	return err
}

// TestDetectProtocol_TLS12ControllerIsRedfish: a refused version proves a
// TLS service answered, so detection names Redfish and the Redfish client
// then refuses the controller; it does not fall back to IPMI.
func TestDetectProtocol_TLS12ControllerIsRedfish(t *testing.T) {
	c := newTLS12OnlyController(t)
	setRedfishProbePort(t, serverPort(t, c.server))
	if got := DetectProtocol(context.Background(), "127.0.0.1", successProbeTimeout); got != ProtocolRedfish {
		t.Fatalf("DetectProtocol = %q, want %q", got, ProtocolRedfish)
	}
	if n := c.requests.Load(); n != 0 {
		t.Errorf("%d requests reached the TLS 1.2 controller, want none", n)
	}
}

// TestIPMIVirtualMediaStatus_TLS12ControllerRefused: the media state of a
// controller that refuses TLS 1.3 is unknown, so the status is the refusal
// and never "not mounted".
func TestIPMIVirtualMediaStatus_TLS12ControllerRefused(t *testing.T) {
	c := newTLS12OnlyController(t)
	redfish, err := newRedfishClient(c.redfishConfig(t), discardLogger())
	if err != nil {
		t.Fatalf("newRedfishClient: %v", err)
	}
	client := &ipmiClient{logger: discardLogger(), redfishClient: redfish}
	info, err := client.VirtualMediaStatus(context.Background())
	if info != nil {
		t.Errorf("status = %+v, want none", info)
	}
	requireTLS13Refused(t, c, err)
	var media ErrVirtualMedia
	if !errors.As(err, &media) || media.Operation != "status" {
		t.Errorf("error %v is not ErrVirtualMedia for the status operation", err)
	}
}

// TestIPMIVirtualMediaStatus_OtherFailureIsNotMounted: a controller whose
// Redfish service does not answer still reports an unmounted drive.
func TestIPMIVirtualMediaStatus_OtherFailureIsNotMounted(t *testing.T) {
	cfg := newTLS12OnlyController(t).redfishConfig(t)
	cfg.Port = closedTCPPort(t)
	redfish, err := newRedfishClient(cfg, discardLogger())
	if err != nil {
		t.Fatalf("newRedfishClient: %v", err)
	}
	client := &ipmiClient{logger: discardLogger(), redfishClient: redfish}
	info, err := client.VirtualMediaStatus(context.Background())
	if err != nil || info == nil || info.Mounted {
		t.Fatalf("status = (%+v, %v), want not mounted and no error", info, err)
	}
}

// TestDialTLS13_VerifiesTheDialledHost: with no ServerName from the caller the
// peer's certificate is checked against the dialled host, an IPv6 literal
// included, and the caller's configuration is not modified.
func TestDialTLS13_VerifiesTheDialledHost(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{RootCAs: x509.NewCertPool()}
	cfg.RootCAs.AddCert(server.Certificate())
	dial := DialTLS13(cfg)
	// The IPv4-mapped literal needs no IPv6 on the host.
	for _, host := range []string{"127.0.0.1", "::ffff:127.0.0.1"} {
		conn, err := dial(context.Background(), "tcp", net.JoinHostPort(host, port))
		if err != nil {
			t.Errorf("dial %s: %v", host, err)
			continue
		}
		if err := conn.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}
	if cfg.ServerName != "" {
		t.Errorf("the caller's ServerName became %q", cfg.ServerName)
	}
	named := cfg.Clone()
	named.ServerName = "other.invalid"
	conn, err := DialTLS13(named)(context.Background(), "tcp", server.Listener.Addr().String())
	if conn != nil {
		_ = conn.Close()
	}
	var mismatch x509.HostnameError
	if !errors.As(err, &mismatch) || mismatch.Host != "other.invalid" {
		t.Errorf("error = %v, want a mismatch with the caller's ServerName", err)
	}
}

// TestDialTLS13_FailedHandshakeClosesTheConnection: a peer whose certificate
// is not trusted sees the connection end.
func TestDialTLS13_FailedHandshakeClosesTheConnection(t *testing.T) {
	certs := newTLS12OnlyController(t).server.TLS.Certificates
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	ended := make(chan error, 1)
	go func() {
		raw, err := lis.Accept()
		if err != nil {
			ended <- err
			return
		}
		defer raw.Close()
		if err := raw.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
			ended <- err
			return
		}
		// The client refuses the certificate, so this handshake fails too.
		_ = tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: certs}).Handshake()
		_, err = io.Copy(io.Discard, raw)
		ended <- err
	}()
	conn, err := DialTLS13(&tls.Config{RootCAs: x509.NewCertPool()})(context.Background(), "tcp", lis.Addr().String())
	if err == nil {
		_ = conn.Close()
		t.Fatal("an untrusted peer must not connect")
	}
	if err := <-ended; err != nil {
		t.Errorf("the connection stayed open: %v", err)
	}
}

// TestDialTLS13_SilentPeerTimesOut: a peer that accepts the connection and
// never answers the handshake fails the dial, with no deadline from the caller.
func TestDialTLS13_SilentPeerTimesOut(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })

	done := make(chan error, 1)
	go func() {
		conn, err := dialTLS13(nil, 50*time.Millisecond)(context.Background(), "tcp", lis.Addr().String())
		if conn != nil {
			_ = conn.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the handshake has no timeout")
	}
}

// TestNewTLS13Transport_KeepsTheDefaultTimeouts: the custom dial replaces the
// one of http.DefaultTransport, so the transport sets that one's bounds itself.
func TestNewTLS13Transport_KeepsTheDefaultTimeouts(t *testing.T) {
	want := http.DefaultTransport.(*http.Transport).TLSHandshakeTimeout
	got := NewTLS13Transport(nil)
	if got.TLSHandshakeTimeout != want || tlsHandshakeTimeout != want {
		t.Errorf("handshake timeout = %v (dial %v), want %v", got.TLSHandshakeTimeout, tlsHandshakeTimeout, want)
	}
	if got.DialContext == nil {
		t.Error("plain and proxy connections have no dial timeout")
	}
	if d := tcpDialer(); d.Timeout != 30*time.Second || d.KeepAlive != 30*time.Second {
		t.Errorf("connect timeout = %v, keep-alive = %v, want 30s each", d.Timeout, d.KeepAlive)
	}
}
