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

package ipsec

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipsec/config"
	"github.com/vishvananda/netlink"
)

// relayConn is the connection of the endpoints greTunnel and ipipTunnel
// share.
const relayConn = "relay-192.0.2.6-203.0.113.100"

func greTunnel(name string) Tunnel {
	return Tunnel{Name: name, Local: addr("192.0.2.6"), Remote: addr("203.0.113.100"), Carrier: CarrierGRE}
}

func ipipTunnel(name string) Tunnel {
	t := greTunnel(name)
	t.Carrier = CarrierIPIP
	return t
}

// steps is one ordered record of what reached the kernel handle and charon.
type steps struct {
	mu   sync.Mutex
	list []string
}

func (s *steps) add(step string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append(s.list, step)
}

// take returns the steps since the last take.
func (s *steps) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.list
	s.list = nil
	return out
}

// loggedXFRM is a fakeXFRM that records each change that succeeded.
type loggedXFRM struct {
	*fakeXFRM
	steps *steps
}

func (x *loggedXFRM) XfrmPolicyUpdate(p *netlink.XfrmPolicy) error {
	err := x.fakeXFRM.XfrmPolicyUpdate(p)
	if err == nil {
		x.steps.add("block " + p.Dir.String() + " " + p.Proto.String())
	}
	return err
}

func (x *loggedXFRM) XfrmPolicyDel(p *netlink.XfrmPolicy) error {
	err := x.fakeXFRM.XfrmPolicyDel(p)
	if err == nil {
		x.steps.add("unblock " + p.Dir.String() + " " + p.Proto.String())
	}
	return err
}

// blocks and unblocks are the steps of protocol proto's two policies.
func blocks(proto netlink.Proto) []string {
	return []string{"block dir out " + proto.String(), "block dir in " + proto.String()}
}

func unblocks(proto netlink.Proto) []string {
	return []string{"unblock dir out " + proto.String(), "unblock dir in " + proto.String()}
}

type tunnelHarness struct {
	svc      *TunnelService
	xfrm     *fakeXFRM
	steps    *steps
	pki      *testPKI
	leaf     *x509.Certificate
	identity *fakeIdentity
	dialer   *fakeDialer
}

// newTunnelHarness is a service on fakes, detached from charon and not
// running. Its certificate names 192.0.2.6.
func newTunnelHarness(t *testing.T) *tunnelHarness {
	t.Helper()
	h := &tunnelHarness{xfrm: newFakeXFRM(), steps: &steps{}, pki: newTestPKI(t), dialer: &fakeDialer{}}
	h.identity = &fakeIdentity{id: h.certificate("192.0.2.6")}
	svc, err := newTunnelService(&config.TunnelsConfig{}, &loggedXFRM{h.xfrm, h.steps}, h.identity, h.dialer, nil)
	if err != nil {
		t.Fatalf("newTunnelService: %v", err)
	}
	h.svc = svc
	return h
}

// certificate is an identity whose certificate names locals.
func (h *tunnelHarness) certificate(locals ...string) *TunnelIdentity {
	leaf := *h.pki.leaf
	leaf.IPAddresses = nil
	for _, local := range locals {
		leaf.IPAddresses = append(leaf.IPAddresses, addr(local).AsSlice())
	}
	h.leaf = &leaf
	return &TunnelIdentity{Chain: []*x509.Certificate{&leaf, h.pki.ca}, Token: TokenKey{KeyID: []byte("ipsec")}}
}

// session is a charon whose commands are recorded with the kernel's steps.
func (h *tunnelHarness) session(held ...string) *fakeSession {
	sess := newFakeSession(held...)
	sess.onRecord = h.steps.add
	return sess
}

// attach attaches a session holding the connections held.
func (h *tunnelHarness) attach(t *testing.T, held ...string) *fakeSession {
	t.Helper()
	sess := h.session(held...)
	if err := h.svc.ctl.Attach(context.Background(), sess); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	h.steps.take()
	return sess
}

// protect protects tunnels and tells the controller of them.
func (h *tunnelHarness) protect(t *testing.T, tunnels ...Tunnel) {
	t.Helper()
	for _, tun := range tunnels {
		if err := h.svc.Protect(context.Background(), tun); err != nil {
			t.Fatalf("Protect %s: %v", tun.Name, err)
		}
	}
	h.svc.applyDirty(context.Background())
}

func (h *tunnelHarness) release(t *testing.T, tun Tunnel) {
	t.Helper()
	if err := h.svc.Release(context.Background(), tun); err != nil {
		t.Fatalf("Release %s: %v", tun.Name, err)
	}
}

// run runs the service until the test ends.
func (h *tunnelHarness) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		h.svc.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		recv(t, stopped)
	})
}

func (h *tunnelHarness) wantSteps(t *testing.T, what string, want ...string) {
	t.Helper()
	if got := h.steps.take(); !slices.Equal(got, want) {
		t.Fatalf("%s: steps = %q, want %q", what, got, want)
	}
}

// wantCarrier checks what the kernel does with a carrier packet of tun
// that no SA takes, each way.
func (h *tunnelHarness) wantCarrier(t *testing.T, tun Tunnel, want string) {
	t.Helper()
	proto := carrierProto(t, tun.Carrier)
	for _, f := range []flow{
		{dir: netlink.XFRM_DIR_OUT, src: tun.Local, dst: tun.Remote, proto: proto},
		{dir: netlink.XFRM_DIR_IN, src: tun.Remote, dst: tun.Local, proto: proto},
	} {
		if got := action(h.xfrm.lookup(f)); got != want {
			t.Fatalf("%s carrier, %s: policy = %s, want %s", tun.Carrier, f.dir, got, want)
		}
	}
}

func TestTunnelService_ProtectBlocksBeforeItConnects(t *testing.T) {
	ctx := context.Background()
	h := newTunnelHarness(t)
	sess := h.attach(t)

	// charon refuses nothing, but the kernel does: no connection is made.
	h.xfrm.updateErr = errInjected
	var tunErr *TunnelError
	err := h.svc.Protect(ctx, greTunnel("a"))
	if !errors.As(err, &tunErr) || !errors.Is(err, errInjected) {
		t.Fatalf("Protect = %v, want a TunnelError", err)
	}
	for _, part := range []string{"protect", "192.0.2.6", "203.0.113.100"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("%q does not name %s", err, part)
		}
	}
	h.svc.applyDirty(ctx)
	h.wantSteps(t, "refused block")

	h.xfrm.updateErr = nil
	h.protect(t, greTunnel("a"))
	h.wantSteps(t, "protect", append(blocks(47), "load-conn")...)
	h.wantCarrier(t, greTunnel("a"), "block")
	if got := sess.loaded(); !slices.Equal(got, []string{relayConn}) {
		t.Fatalf("connections = %v", got)
	}
}

func TestTunnelService_ReleaseUnblocksLast(t *testing.T) {
	ctx := context.Background()
	for _, failing := range []string{"", "unload-conn", "list-sas", "terminate"} {
		t.Run("failing "+failing, func(t *testing.T) {
			h := newTunnelHarness(t)
			sess := h.attach(t)
			tun := greTunnel("a")
			h.protect(t, tun)
			sess.sas[relayConn] = []IKESA{{UniqueID: "7"}}
			h.steps.take()

			if failing != "" {
				sess.fail[failing] = errInjected
				var tunErr *TunnelError
				if err := h.svc.Release(ctx, tun); !errors.As(err, &tunErr) || !errors.Is(err, errInjected) {
					t.Fatalf("Release = %v, want a TunnelError", err)
				}
				// The connection may still be there, so the block is.
				h.wantCarrier(t, tun, "block")
				delete(sess.fail, failing)
				h.steps.take()
				h.release(t, tun)
				got := h.steps.take()
				if n := len(got); n < 2 || !slices.Equal(got[n-2:], unblocks(47)) {
					t.Fatalf("second release: steps = %q, want the block removed last", got)
				}
			} else {
				h.release(t, tun)
				h.wantSteps(t, "release", append([]string{"unload-conn", "list-sas", "terminate"}, unblocks(47)...)...)
			}
			if len(sess.loaded()) != 0 || !slices.Equal(sess.killed, []string{"7"}) {
				t.Fatalf("connections = %v, ended IKE_SAs = %v", sess.loaded(), sess.killed)
			}
			h.wantCarrier(t, tun, "none")

			// Released already: nothing is left to change, and no error.
			h.release(t, tun)
			h.wantCarrier(t, tun, "none")
		})
	}
}

func TestTunnelService_TunnelsOnOnePairShareAConnection(t *testing.T) {
	h := newTunnelHarness(t)
	sess := h.attach(t)
	gre, twin, ipip := greTunnel("a"), greTunnel("b"), ipipTunnel("c")
	gre.SA = &config.TunnelSAConfig{RekeyInterval: 10 * time.Minute}
	ipip.SA = &config.TunnelSAConfig{RekeyInterval: 20 * time.Minute, ReplayWindow: 4096}

	wantConn := func(what, rekey string, window uint32, selectors ...string) {
		t.Helper()
		if got := sess.loaded(); !slices.Equal(got, []string{relayConn}) {
			t.Fatalf("%s: connections = %v, want one", what, got)
		}
		child := sess.conns[relayConn].Children["relay"]
		if child.Mode != "transport" || child.RekeyTime != rekey || child.ReplayWindow != window ||
			!slices.Equal(child.LocalTS, selectors) || !slices.Equal(child.RemoteTS, selectors) {
			t.Fatalf("%s: CHILD_SA = %+v", what, child)
		}
	}

	h.protect(t, gre)
	wantConn("one tunnel", "600s", config.MinReplayWindow, "dynamic[47]")
	h.steps.take()
	h.protect(t, ipip)
	h.wantSteps(t, "second carrier", append(blocks(4), "load-conn")...)
	wantConn("two carriers", "600s", 4096, "dynamic[4]", "dynamic[47]")

	// A second GRE tunnel needs nothing more of charon, and one of the two
	// leaving takes nothing away.
	h.protect(t, twin)
	h.wantSteps(t, "same carrier", blocks(47)...)
	h.release(t, twin)
	h.wantSteps(t, "same carrier released")
	h.wantCarrier(t, gre, "block")

	// The last GRE tunnel leaves: its protocol goes, the connection stays.
	h.release(t, gre)
	h.wantSteps(t, "carrier released", append([]string{"load-conn"}, unblocks(47)...)...)
	wantConn("one carrier left", "1200s", 4096, "dynamic[4]")
	h.wantCarrier(t, gre, "none")
	h.wantCarrier(t, ipip, "block")

	h.release(t, ipip)
	h.wantSteps(t, "last released", append([]string{"unload-conn", "list-sas"}, unblocks(4)...)...)
	if got := sess.loaded(); len(got) != 0 {
		t.Fatalf("connections = %v, want none", got)
	}
}

func TestTunnelService_ProtectWithoutCharonSucceedsAndConverges(t *testing.T) {
	ctx := context.Background()
	h := newTunnelHarness(t)
	sess, stream := h.session(), newFakeStream()
	// The first load-conn is refused, and the second does not answer
	// before the test lets it.
	loading, answer := make(chan struct{}), make(chan struct{})
	loads := 0
	sess.onRecord = func(command string) {
		h.steps.add(command)
		if command != "load-conn" {
			return
		}
		loads++
		switch loads {
		case 1:
			sess.fail["load-conn"] = errInjected
		case 2:
			delete(sess.fail, "load-conn")
			loading <- struct{}{}
			<-answer
		default:
			loading <- struct{}{}
		}
	}
	h.dialer.attempts = []attempt{{subErr: errInjected}, {stream: stream, sess: sess}}
	waits, fire := make(chan time.Duration), make(chan time.Time)
	h.svc.runner.after = func(d time.Duration) <-chan time.Time {
		waits <- d
		return fire
	}
	h.run(t)

	// charon is not there: Protect succeeds, and the carrier is blocked.
	recv(t, waits)
	if err := h.svc.Protect(ctx, greTunnel("a")); err != nil {
		t.Fatalf("Protect without charon: %v", err)
	}
	h.wantSteps(t, "without charon", blocks(47)...)
	h.wantCarrier(t, greTunnel("a"), "block")

	// It comes up, refuses the connection, and is asked again.
	fire <- time.Time{}
	recv(t, waits)
	fire <- time.Time{}
	recv(t, loading)

	// It hangs on the connection: Protect of another tunnel still returns.
	protected := make(chan error, 1)
	go func() { protected <- h.svc.Protect(ctx, ipipTunnel("b")) }()
	if err, _ := recv(t, protected); err != nil {
		t.Fatalf("Protect while charon hangs: %v", err)
	}
	close(answer)
	recv(t, loading)

	// The controller is free again once the connection is loaded.
	if got := h.svc.ctl.Status(); !got.Attached || len(got.Unsynced) != 0 {
		t.Fatalf("status = %+v, want attached and converged", got)
	}
	child := sess.conns[relayConn].Children["relay"]
	if !slices.Equal(child.LocalTS, []string{"dynamic[4]", "dynamic[47]"}) {
		t.Fatalf("selectors = %v, want both carriers", child.LocalTS)
	}
}

func TestTunnelService_SessionReadsTheInstalledChild(t *testing.T) {
	ctx := context.Background()
	h := newTunnelHarness(t)
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	h.svc.now = func() time.Time { return now }
	tun := greTunnel("a")
	tun.SA = &config.TunnelSAConfig{RekeyInterval: 30 * time.Minute}

	wantErr := func(what string, want error) {
		t.Helper()
		var tunErr *TunnelError
		if _, err := h.svc.Session(ctx, tun); !errors.As(err, &tunErr) || !errors.Is(err, want) {
			t.Fatalf("%s: err = %v, want a TunnelError of %v", what, err, want)
		}
	}
	child := func(conn, state string, age time.Duration) HeldChild {
		return HeldChild{Conn: conn, IKE: "7", Name: "relay", State: state, Age: age}
	}

	wantErr("before Protect", ErrTunnelNotProtected)
	h.protect(t, tun)
	wantErr("without charon", ErrCharonGone)
	sess := h.attach(t)
	wantErr("no CHILD_SA", ErrNoChildSA)
	sess.children = []HeldChild{
		child(relayConn, "CREATED", 0),
		child(relayConn, "REKEYED", time.Second),
		child("relay-192.0.2.6-203.0.113.101", "INSTALLED", time.Second),
	}
	wantErr("none installed on this connection", ErrNoChildSA)
	sess.fail["list-children"] = errInjected
	wantErr("charon fails", errInjected)
	delete(sess.fail, "list-children")

	sess.children = append(sess.children,
		child(relayConn, "REKEYING", 1801*time.Second), child(relayConn, "INSTALLED", 5*time.Second))
	got, err := h.svc.Session(ctx, tun)
	want := TunnelSession{Installed: now.Add(-5 * time.Second), RekeyInterval: 30 * time.Minute}
	if err != nil || got != want {
		t.Fatalf("Session = %+v, %v, want %+v", got, err, want)
	}

	// A carrier added since is not in the CHILD_SA charon has.
	if err := h.svc.Protect(ctx, ipipTunnel("b")); err != nil {
		t.Fatalf("Protect: %v", err)
	}
	tun = ipipTunnel("b")
	wantErr("carrier not selected yet", ErrNoChildSA)
	sess.fail["load-conn"] = errInjected
	h.svc.applyDirty(ctx)
	wantErr("charon refused the selectors", ErrNoChildSA)
}

// TestTunnelServiceNewLocalAddress adds a tunnel from an address the
// certificate loaded does not name: the certificate reissued for it is
// loaded with the connection, and until there is one only that tunnel is
// without.
func TestTunnelServiceNewLocalAddress(t *testing.T) {
	ctx := context.Background()
	h := newTunnelHarness(t)
	h.protect(t, greTunnel("a"))
	sess := h.attach(t)
	added := greTunnel("b")
	added.Local = addr("192.0.2.7")

	h.protect(t, added)
	h.wantSteps(t, "not named", blocks(47)...)
	if got := h.svc.ctl.Status().Unsynced; !slices.Equal(got, []netip.Addr{added.Remote}) {
		t.Fatalf("unsynced = %v", got)
	}
	h.identity.id = h.certificate("192.0.2.6", "192.0.2.7")
	if err := h.svc.ctl.Converge(ctx); err != nil {
		t.Fatalf("Converge: %v", err)
	}
	h.wantSteps(t, "reissued", "load-cert", "load-cert", "load-token", "load-conn")
	if got := sess.loaded(); !slices.Equal(got, []string{relayConn, "relay-192.0.2.7-203.0.113.100"}) {
		t.Fatalf("connections = %v", got)
	}
}

// TestTunnelServiceAttachCleansUp checks what an attach does with the
// connections an earlier session left.
func TestTunnelServiceAttachCleansUp(t *testing.T) {
	ctx := context.Background()
	h := newTunnelHarness(t)
	kept, gone := greTunnel("a"), greTunnel("b")
	gone.Remote = addr("203.0.113.101")
	const goneConn = "relay-192.0.2.6-203.0.113.101"
	h.protect(t, kept, gone)
	h.release(t, gone) // charon is away: recorded, and unblocked
	h.wantCarrier(t, gone, "none")

	sess := h.session(relayConn, goneConn, "vtep-198.51.100.1")
	sess.sas[goneConn] = []IKESA{{UniqueID: "9"}}
	sess.fail["terminate"] = errInjected
	if err := h.svc.ctl.Attach(ctx, sess); !errors.Is(err, errInjected) {
		t.Fatalf("Attach = %v, want the failed terminate", err)
	}
	if got := sess.loaded(); !slices.Equal(got, []string{relayConn, "vtep-198.51.100.1"}) {
		t.Fatalf("connections = %v", got)
	}
	// The session ends before the retry: the next one ends the IKE_SA,
	// although its connection is no longer there to be found.
	h.svc.ctl.Detach()
	delete(sess.fail, "terminate")
	if err := h.svc.ctl.Attach(ctx, sess); err != nil {
		t.Fatalf("second Attach: %v", err)
	}
	if !slices.Equal(sess.killed, []string{"9"}) {
		t.Fatalf("ended IKE_SAs = %v", sess.killed)
	}
}

func TestTunnelServiceRefusesTunnels(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name   string
		change func(*Tunnel)
		want   error
	}{
		{"unknown carrier", func(t *Tunnel) { t.Carrier = "vxlan" }, ErrUnknownCarrier},
		{"no local address", func(t *Tunnel) { t.Local = netip.Addr{} }, ErrInvalidEndpoints},
		{"no remote address", func(t *Tunnel) { t.Remote = netip.Addr{} }, ErrInvalidEndpoints},
		{"unspecified local", func(t *Tunnel) { t.Local = netip.IPv4Unspecified() }, ErrInvalidEndpoints},
		{"one address twice", func(t *Tunnel) { t.Remote = t.Local }, ErrInvalidEndpoints},
		{"two families", func(t *Tunnel) { t.Remote = addr("2001:db8:2::100") }, ErrInvalidEndpoints},
		{"gre6 over IPv4", func(t *Tunnel) { t.Carrier = CarrierGRE6 }, ErrInvalidEndpoints},
		{"gre over IPv6", func(t *Tunnel) {
			t.Local, t.Remote = addr("2001:db8:1::6"), addr("2001:db8:2::100")
		}, ErrInvalidEndpoints},
		{"rekey too short", func(t *Tunnel) {
			t.SA = &config.TunnelSAConfig{RekeyInterval: time.Second}
		}, config.ErrRekeyTooShort},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTunnelHarness(t)
			h.attach(t)
			tun := greTunnel("a")
			tt.change(&tun)
			var tunErr *TunnelError
			if err := h.svc.Protect(ctx, tun); !errors.As(err, &tunErr) || !errors.Is(err, tt.want) {
				t.Fatalf("Protect = %v, want %v", err, tt.want)
			}
			h.svc.applyDirty(ctx)
			h.wantSteps(t, "refused")
			if tt.want == config.ErrRekeyTooShort {
				// Nothing about the SA keeps a tunnel from being released.
				h.release(t, tun)
				return
			}
			if err := h.svc.Release(ctx, tun); !errors.Is(err, tt.want) {
				t.Fatalf("Release = %v, want %v", err, tt.want)
			}
			if _, err := h.svc.Session(ctx, tun); !errors.Is(err, tt.want) {
				t.Fatalf("Session = %v, want %v", err, tt.want)
			}
		})
	}

	// A block that cannot be removed is reported.
	h := newTunnelHarness(t)
	h.protect(t, greTunnel("a"))
	h.xfrm.delErr = errInjected
	if err := h.svc.Release(ctx, greTunnel("a")); !errors.Is(err, errInjected) {
		t.Fatalf("Release = %v, want the kernel's failure", err)
	}
}

func TestTunnelServiceFeedsCRLs(t *testing.T) {
	h := newTunnelHarness(t)
	sess, stream := h.session(), newFakeStream()
	h.dialer.attempts = []attempt{{stream: stream, sess: sess}}
	crl := h.pki.crl(t, 1, time.Now().Add(-time.Hour))
	path := filepath.Join(t.TempDir(), "tunnel.crl")
	if err := os.WriteFile(path, crl, 0o600); err != nil {
		t.Fatal(err)
	}
	// The missing file does not keep the other from being read.
	h.svc.crlFiles = []string{path + ".missing", path}
	waits := make(chan time.Duration)
	h.svc.after = func(d time.Duration) <-chan time.Time {
		waits <- d
		return nil
	}
	h.run(t)
	if d, _ := recv(t, waits); d != CRLRefresh {
		t.Fatalf("the feed waits %v, want %v", d, CRLRefresh)
	}
	recv(t, stream.watching)
	if got := h.svc.ctl.Status(); got.CRLs != 1 {
		t.Fatalf("status = %+v, want one CRL held", got)
	}
	if got := sess.crls(); len(got) != 1 || !bytes.Equal(got[0], crl) {
		t.Fatalf("charon holds %d CRLs, want the file's", len(got))
	}
}

func TestNewTunnelService(t *testing.T) {
	ctx := context.Background()
	pki := newTestPKI(t)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var chain []byte
	for _, cert := range []*x509.Certificate{pki.leaf, pki.ca} {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	valid := config.TunnelsConfig{
		Token:           config.TokenConfig{Handle: "6970736563", PINFile: write("pin", []byte("placeholder\n"))},
		CertificateFile: write("tunnel.pem", chain),
		CRLFiles:        []string{write("tunnel.crl", pki.crl(t, 1, time.Now()))},
	}
	anchor := &fakeAnchor{certs: []*x509.Certificate{pki.ca}}

	if _, err := NewTunnelService(nil, anchor, nil); !errors.Is(err, ErrMissingDependency) {
		t.Fatalf("no section: err = %v", err)
	}
	if _, err := NewTunnelService(&valid, nil, nil); !errors.Is(err, ErrMissingDependency) {
		t.Fatalf("no anchor: err = %v", err)
	}
	for field, change := range map[string]func(*config.TunnelsConfig){
		"crl-files":      func(c *config.TunnelsConfig) { c.CRLFiles = nil },
		"token.pin-file": func(c *config.TunnelsConfig) { c.Token.PINFile = filepath.Join(dir, "missing") },
	} {
		cfg := valid
		change(&cfg)
		_, err := NewTunnelService(&cfg, anchor, nil)
		var refused *config.ConfigError
		if !errors.As(err, &refused) || refused.Section != "gateway.tunnel-ipsec" || refused.Field != field {
			t.Fatalf("%s: err = %v, want a ConfigError of gateway.tunnel-ipsec", field, err)
		}
	}

	svc, err := NewTunnelService(&valid, anchor, nil)
	if err != nil {
		t.Fatalf("NewTunnelService: %v", err)
	}
	defer svc.Close()
	id, err := svc.ctl.currentIdentity(ctx)
	if err != nil || !id.Chain[0].Equal(pki.leaf) || string(id.Token.KeyID) != "ipsec" || id.PIN == nil {
		t.Fatalf("identity = %+v, %v", id, err)
	}
	if got := svc.ctl.cfg.reauthTime; got != valid.ReauthTime() {
		t.Fatalf("reauth time = %v, want %v", got, valid.ReauthTime())
	}

	// A chain that goes missing later is named by its key in the section.
	if err := os.Remove(filepath.Join(dir, "tunnel.pem")); err != nil {
		t.Fatal(err)
	}
	var refused *config.ConfigError
	if _, err := svc.ctl.currentIdentity(ctx); !errors.As(err, &refused) || refused.Section != "gateway.tunnel-ipsec" {
		t.Fatalf("missing chain: err = %v, want a ConfigError of gateway.tunnel-ipsec", err)
	}
	anchor.certs = nil
	write("tunnel.pem", chain)
	if _, err := svc.ctl.currentIdentity(ctx); !errors.Is(err, ErrNotAnchored) {
		t.Fatalf("foreign root: err = %v, want ErrNotAnchored", err)
	}
}
