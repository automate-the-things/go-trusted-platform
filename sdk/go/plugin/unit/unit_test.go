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

package unit

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/services/kv"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/quicnet"
	"github.com/quic-go/quic-go"
)

// serviceIP stands in for the anycast service address a node carries: a
// loopback address other than the node's own 127.0.0.1.
const serviceIP = "127.0.0.2"

// fileKV is a durable kv.Client: every write is flushed to one JSON file,
// and a new fileKV on the same path reads it back, as the system tenant's
// store does across a unit restart.
type fileKV struct {
	mu   sync.Mutex
	path string
	data map[string][]byte
}

func openFileKV(t *testing.T, path string) *fileKV {
	t.Helper()
	f := &fileKV{path: path, data: map[string][]byte{}}
	raw, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(raw, &f.data); err != nil {
			t.Fatalf("read store: %v", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read store: %v", err)
	}
	return f
}

func kvKey(et string, id uint64) string { return et + "#" + strconv.FormatUint(id, 10) }

func (f *fileKV) flush() error {
	raw, err := json.Marshal(f.data)
	if err != nil {
		return err
	}
	return os.WriteFile(f.path, raw, 0o600)
}

func (f *fileKV) entityTypes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.data {
		out = append(out, k[:strings.LastIndex(k, "#")])
	}
	return out
}

func (f *fileKV) Put(_ context.Context, req *kv.PutRequest) (*kv.PutResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.data[kvKey(req.EntityType, req.ID)] = append([]byte(nil), req.Data...)
	return &kv.PutResponse{}, f.flush()
}

func (f *fileKV) Get(_ context.Context, req *kv.GetRequest) (*kv.GetResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.data[kvKey(req.EntityType, req.ID)]
	return &kv.GetResponse{ID: req.ID, Data: d, Found: ok}, nil
}

func (f *fileKV) Delete(_ context.Context, req *kv.DeleteRequest) (*kv.DeleteResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.data, kvKey(req.EntityType, req.ID))
	return &kv.DeleteResponse{}, f.flush()
}

func (f *fileKV) List(context.Context, *kv.ListRequest) (*kv.ListResponse, error) {
	return nil, errors.New("fileKV: List not used")
}

func (f *fileKV) Watch(context.Context, string, ...kv.WatchOption) (kv.Watcher, error) {
	return nil, errors.New("fileKV: Watch not used")
}

func (f *fileKV) WatchPrefix(context.Context, string, ...kv.WatchOption) (kv.Watcher, error) {
	return nil, errors.New("fileKV: WatchPrefix not used")
}

// freePort returns a port free on ip for network ("tcp" or "udp").
func freePort(t *testing.T, network, ip string) int {
	t.Helper()
	var addr net.Addr
	if network == "udp" {
		pc, err := net.ListenPacket("udp", net.JoinHostPort(ip, "0"))
		if err != nil {
			skipNoServiceIP(t, err)
			t.Fatalf("free port: %v", err)
		}
		addr = pc.LocalAddr()
		pc.Close()
		return addr.(*net.UDPAddr).Port
	}
	l, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		skipNoServiceIP(t, err)
		t.Fatalf("free port: %v", err)
	}
	addr = l.Addr()
	l.Close()
	return addr.(*net.TCPAddr).Port
}

// skipNoServiceIP skips where loopback carries 127.0.0.1 only (macOS).
func skipNoServiceIP(t *testing.T, err error) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skipf("%s not bindable on %s: %v", serviceIP, runtime.GOOS, err)
	}
}

// testUnit is a plugin unit: it counts its starts in its state and answers
// each connection with the count.
type testUnit struct {
	host *Host
	ln   net.Listener
	runs uint64
	done chan struct{}
}

const bootKind, bootID = "boot", 1

func startTestUnit(t *testing.T, g Grant, storePath, addr string) *testUnit {
	t.Helper()
	ctx := context.Background()
	h, err := New(g, openFileKV(t, storePath))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var runs uint64
	data, found, err := h.State().Get(ctx, bootKind, bootID)
	if err != nil {
		t.Fatalf("state get: %v", err)
	}
	if found {
		runs = binary.BigEndian.Uint64(data)
	}
	runs++
	if err := h.State().Put(ctx, bootKind, bootID, binary.BigEndian.AppendUint64(nil, runs)); err != nil {
		t.Fatalf("state put: %v", err)
	}
	ln, err := h.Listen(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("listen on granted %s: %v", addr, err)
	}
	u := &testUnit{host: h, ln: ln, runs: runs, done: make(chan struct{})}
	go func() {
		defer close(u.done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			fmt.Fprintf(c, "%d\n", runs)
			c.Close()
		}
	}()
	return u
}

func (u *testUnit) stop() {
	u.ln.Close()
	<-u.done
}

func askRuns(t *testing.T, addr string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial unit at %s: %v", addr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read from unit: %v", err)
	}
	return strings.TrimSpace(line)
}

// TestUnitBindsGrantedAddressAndSurvivesRestart is the row's acceptance: a
// test plugin unit binds its configured service address, keeps its state
// across a restart, and is refused an address outside its grant.
func TestUnitBindsGrantedAddressAndSurvivesRestart(t *testing.T) {
	port := freePort(t, "tcp", serviceIP)
	addr := net.JoinHostPort(serviceIP, strconv.Itoa(port))
	g := Grant{Unit: "test-unit", Tenant: SystemTenant, Listen: []string{addr}}
	storePath := filepath.Join(t.TempDir(), "system-store.json")

	u := startTestUnit(t, g, storePath, addr)
	if got := askRuns(t, addr); got != "1" {
		t.Fatalf("first run answered %q, want 1", got)
	}

	// Outside the grant: the node's own address on the same port, another
	// port on the service address, the wildcard, and a host name.
	for _, bad := range []string{
		net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		net.JoinHostPort(serviceIP, strconv.Itoa(port+1)),
		net.JoinHostPort("0.0.0.0", strconv.Itoa(port)),
		net.JoinHostPort("localhost", strconv.Itoa(port)),
		net.JoinHostPort(serviceIP, "0"),
	} {
		ln, err := u.host.Listen(context.Background(), "tcp", bad)
		if err == nil {
			ln.Close()
			t.Fatalf("Listen(%s) bound an address outside the grant", bad)
		}
		var ae *AddressError
		if !errors.Is(err, ErrAddressNotGranted) || !errors.As(err, &ae) || ae.Addr != bad || ae.Unit != g.Unit {
			t.Fatalf("Listen(%s) = %v, want AddressError for ErrAddressNotGranted", bad, err)
		}
	}
	u.stop()

	// Restart: a new host and a new store client on the same store.
	u = startTestUnit(t, g, storePath, addr)
	defer u.stop()
	if got := askRuns(t, addr); got != "2" {
		t.Fatalf("restarted unit answered %q, want 2 (state lost across restart)", got)
	}

	// Every entity the unit wrote is inside its grant's namespace.
	for _, et := range openFileKV(t, storePath).entityTypes() {
		if !strings.HasPrefix(et, "units/test-unit/") {
			t.Fatalf("unit wrote entity type %q outside its namespace", et)
		}
	}
}

func TestListenPacketAndQUICRefuseOutsideGrant(t *testing.T) {
	port := freePort(t, "udp", serviceIP)
	addr := net.JoinHostPort(serviceIP, strconv.Itoa(port))
	other := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	h, err := New(Grant{Unit: "udp-unit", Tenant: SystemTenant, Listen: []string{addr}}, openFileKV(t, filepath.Join(t.TempDir(), "s.json")))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	pc, err := h.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		t.Fatalf("ListenPacket on granted %s: %v", addr, err)
	}
	pc.Close()
	if pc, err := h.ListenPacket(context.Background(), "udp", other); !errors.Is(err, ErrAddressNotGranted) {
		if pc != nil {
			pc.Close()
		}
		t.Fatalf("ListenPacket(%s) = %v, want ErrAddressNotGranted", other, err)
	}

	cfg := quicConfig(t)
	ql, err := h.ListenQUIC(addr, cfg)
	if err != nil {
		t.Fatalf("ListenQUIC on granted %s: %v", addr, err)
	}
	ql.Close()
	if ql, err := h.ListenQUIC(other, cfg); !errors.Is(err, ErrAddressNotGranted) {
		if ql != nil {
			ql.Close()
		}
		t.Fatalf("ListenQUIC(%s) = %v, want ErrAddressNotGranted", other, err)
	}
}

func quicConfig(t *testing.T) quicnet.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-unit"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP(serviceIP)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return quicnet.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}},
		RootCAs:      pool,
	}
}

func TestCheckComparesUnmappedAddresses(t *testing.T) {
	h, err := New(Grant{Unit: "u", Tenant: SystemTenant, Listen: []string{"203.0.113.10:443", "[2001:db8::10]:443"}}, &fileKV{data: map[string][]byte{}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, ok := range []string{"203.0.113.10:443", "[::ffff:203.0.113.10]:443", "[2001:db8::10]:443"} {
		if err := h.Check(ok); err != nil {
			t.Errorf("Check(%s) = %v, want granted", ok, err)
		}
	}
	for _, bad := range []string{"203.0.113.11:443", "203.0.113.10:444", "[2001:db8::11]:443", "example.net:443", "", ":443"} {
		if err := h.Check(bad); !errors.Is(err, ErrAddressNotGranted) {
			t.Errorf("Check(%q) = %v, want ErrAddressNotGranted", bad, err)
		}
	}
}

func TestNewRefusesUnenforceableGrant(t *testing.T) {
	store := &fileKV{data: map[string][]byte{}}
	cases := []struct {
		name  string
		g     Grant
		store kv.Client
		want  error
	}{
		{"tenant tenant", Grant{Unit: "u", Tenant: "acme"}, store, ErrNotSystemTenant},
		{"no tenant", Grant{Unit: "u"}, store, ErrNotSystemTenant},
		{"no unit", Grant{Tenant: SystemTenant}, store, ErrInvalidGrant},
		{"bad unit", Grant{Unit: "U/x", Tenant: SystemTenant}, store, ErrInvalidGrant},
		{"host name", Grant{Unit: "u", Tenant: SystemTenant, Listen: []string{"svc.example:443"}}, store, ErrInvalidGrant},
		{"port 0", Grant{Unit: "u", Tenant: SystemTenant, Listen: []string{"203.0.113.10:0"}}, store, ErrInvalidGrant},
		{"slash store", Grant{Unit: "u", Tenant: SystemTenant, Store: "/"}, store, ErrInvalidGrant},
		{"no store", Grant{Unit: "u", Tenant: SystemTenant}, nil, ErrNoStore},
		{"negative source rate", Grant{Unit: "u", Tenant: SystemTenant, RateLimit: &quicnet.PreAuthLimit{PerSourceRate: -1}}, store, ErrInvalidGrant},
		{"NaN prefix rate", Grant{Unit: "u", Tenant: SystemTenant, RateLimit: &quicnet.PreAuthLimit{PerPrefixRate: math.NaN()}}, store, ErrInvalidGrant},
		{"infinite source rate", Grant{Unit: "u", Tenant: SystemTenant, RateLimit: &quicnet.PreAuthLimit{PerSourceRate: math.Inf(1)}}, store, ErrInvalidGrant},
		{"prefix bits4 33", Grant{Unit: "u", Tenant: SystemTenant, RateLimit: &quicnet.PreAuthLimit{PrefixBits4: 33}}, store, ErrInvalidGrant},
		{"prefix bits6 129", Grant{Unit: "u", Tenant: SystemTenant, RateLimit: &quicnet.PreAuthLimit{PrefixBits6: 129}}, store, ErrInvalidGrant},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := New(tc.g, tc.store)
			if !errors.Is(err, tc.want) || h != nil {
				t.Fatalf("New = %v, %v; want %v", h, err, tc.want)
			}
		})
	}
}

// Rate-limit clients: srcA twice (its source is then over), srcB in the
// same /24 (takes the prefix's last token), srcD in the same /24 (the
// prefix is over), srcC in another /24.
const (
	srcA = "127.0.0.1"
	srcB = "127.0.0.3"
	srcD = "127.0.0.4"
	srcC = "127.0.1.1"
)

// rateLimitSteps is the order the clients try, and whether each is admitted.
var rateLimitSteps = []struct {
	src   string
	admit bool
}{{srcA, true}, {srcA, false}, {srcB, true}, {srcD, false}, {srcC, true}}

func rateLimitedHost(t *testing.T, network string) (*Host, string) {
	t.Helper()
	port := freePort(t, network, serviceIP)
	addr := net.JoinHostPort(serviceIP, strconv.Itoa(port))
	g := Grant{
		Unit: "rl-unit", Tenant: SystemTenant, Listen: []string{addr},
		RateLimit: &quicnet.PreAuthLimit{
			PerSourceRate: 0.001, PerSourceBurst: 1,
			PerPrefixRate: 0.001, PerPrefixBurst: 2,
			PrefixBits4: 24,
		},
	}
	h, err := New(g, openFileKV(t, filepath.Join(t.TempDir(), "s.json")))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h, addr
}

// TestGrantRateLimitRefusesBeforeUnit is the row's acceptance
// (plugin-listener-rate-limit): a source and a prefix over the grant's
// limits are refused before the unit's code sees the TCP connection, the
// UDP datagram or the QUIC connection attempt; another prefix is admitted.
func TestGrantRateLimitRefusesBeforeUnit(t *testing.T) {
	t.Run("tcp", func(t *testing.T) {
		h, addr := rateLimitedHost(t, "tcp")
		ln, err := h.Listen(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		seen := make(chan string, len(rateLimitSteps))
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				seen <- c.RemoteAddr().(*net.TCPAddr).IP.String()
				fmt.Fprintln(c, "ok")
				c.Close()
			}
		}()
		for i, st := range rateLimitSteps {
			d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(st.src)}}
			c, err := d.Dial("tcp", addr)
			if err != nil {
				skipNoServiceIP(t, err)
				t.Fatalf("step %d dial from %s: %v", i, st.src, err)
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			c.Close()
			if got := line == "ok\n"; got != st.admit {
				t.Fatalf("step %d from %s: admitted %v, want %v", i, st.src, got, st.admit)
			}
		}
		ln.Close()
		<-done
		close(seen)
		var got []string
		for ip := range seen {
			got = append(got, ip)
		}
		if want := []string{srcA, srcB, srcC}; strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("unit accepted %v, want %v", got, want)
		}
	})

	t.Run("udp", func(t *testing.T) {
		h, addr := rateLimitedHost(t, "udp")
		pc, err := h.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		defer pc.Close()
		raddr := pc.LocalAddr().(*net.UDPAddr)
		var want []string
		for i, st := range rateLimitSteps {
			c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(st.src)}, raddr)
			if err != nil {
				skipNoServiceIP(t, err)
				t.Fatalf("step %d socket from %s: %v", i, st.src, err)
			}
			msg := fmt.Sprintf("%d-%s", i, st.src)
			if _, err := c.Write([]byte(msg)); err != nil {
				t.Fatalf("step %d send: %v", i, err)
			}
			c.Close()
			if st.admit {
				want = append(want, msg)
			}
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		var got []string
		for len(got) < len(want) {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("ReadFrom after %v: %v", got, err)
			}
			msg := string(buf[:n])
			if !strings.HasSuffix(msg, "-"+from.(*net.UDPAddr).IP.String()) {
				t.Fatalf("datagram %q from %v", msg, from)
			}
			got = append(got, msg)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("unit read %v, want %v", got, want)
		}
	})

	t.Run("quic", func(t *testing.T) {
		h, addr := rateLimitedHost(t, "udp")
		cfg := quicConfig(t)
		cfg.NextProtos = []string{"rl-test"}
		// Looser than the grant: the grant wins.
		cfg.PerSourceRate, cfg.PerSourceBurst = 1000, 1000
		cfg.PerPrefixRate, cfg.PerPrefixBurst = 1000, 1000
		ql, err := h.ListenQUIC(addr, cfg)
		if err != nil {
			t.Fatalf("ListenQUIC: %v", err)
		}
		defer ql.Close()
		raddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		tlsConf := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			Certificates:     cfg.Certificates,
			RootCAs:          cfg.RootCAs,
			ServerName:       serviceIP,
			NextProtos:       cfg.NextProtos,
		}
		for i, st := range rateLimitSteps {
			udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(st.src)})
			if err != nil {
				skipNoServiceIP(t, err)
				t.Fatalf("step %d socket from %s: %v", i, st.src, err)
			}
			tr := &quic.Transport{Conn: udp}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			conn, err := tr.Dial(ctx, raddr, tlsConf, &quic.Config{})
			cancel()
			if err == nil {
				_ = conn.CloseWithError(0, "")
			}
			_ = tr.Close()
			_ = udp.Close()
			if got := err == nil; got != st.admit {
				t.Fatalf("step %d from %s: admitted %v (err %v), want %v", i, st.src, got, err, st.admit)
			}
		}
	})
}

func TestGrantWithoutRateLimitIsUnwrapped(t *testing.T) {
	port := freePort(t, "tcp", serviceIP)
	addr := net.JoinHostPort(serviceIP, strconv.Itoa(port))
	h, err := New(Grant{Unit: "plain", Tenant: SystemTenant, Listen: []string{addr}}, &fileKV{data: map[string][]byte{}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ln, err := h.Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	if _, ok := ln.(*net.TCPListener); !ok || h.Grant().RateLimit != nil {
		t.Fatalf("no RateLimit: listener %T, grant limit %v; want a plain listener", ln, h.Grant().RateLimit)
	}

	rl := &quicnet.PreAuthLimit{PerSourceRate: 1}
	h, err = New(Grant{Unit: "limited", Tenant: SystemTenant, RateLimit: rl}, &fileKV{data: map[string][]byte{}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rl.PerSourceRate = 0
	if g := h.Grant(); g.RateLimit == nil || g.RateLimit.PerSourceRate != 1 {
		t.Fatalf("grant limit %+v changed with the caller's copy", g.RateLimit)
	}
}

func TestStateStaysInNamespace(t *testing.T) {
	ctx := context.Background()
	store := &fileKV{path: filepath.Join(t.TempDir(), "s.json"), data: map[string][]byte{}}
	h, err := New(Grant{Unit: "u", Tenant: SystemTenant, Store: "units/agent/"}, store)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if ns := h.State().Namespace(); ns != "units/agent" || h.Grant().Store != ns {
		t.Fatalf("namespace %q, grant store %q; want units/agent", ns, h.Grant().Store)
	}
	for _, bad := range []string{"", "../other", "a/b"} {
		if err := h.State().Put(ctx, bad, 1, []byte("x")); !errors.Is(err, ErrInvalidKind) {
			t.Fatalf("Put(kind %q) = %v, want ErrInvalidKind", bad, err)
		}
		if _, _, err := h.State().Get(ctx, bad, 1); !errors.Is(err, ErrInvalidKind) {
			t.Fatalf("Get(kind %q) = %v, want ErrInvalidKind", bad, err)
		}
	}
	if err := h.State().Put(ctx, "peers", 7, []byte("x")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if got := store.entityTypes(); len(got) != 1 || got[0] != "units/agent/peers" {
		t.Fatalf("entity types %v, want [units/agent/peers]", got)
	}
	if err := h.State().Delete(ctx, "peers", 7); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, found, err := h.State().Get(ctx, "peers", 7); err != nil || found {
		t.Fatalf("Get after Delete = found %v, %v", found, err)
	}
}
