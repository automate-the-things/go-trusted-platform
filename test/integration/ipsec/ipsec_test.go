//go:build integration

package ipsec

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipsec"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipsec/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Fabric addresses (TEST-NET-1).
const (
	addrA = "192.0.2.1"
	addrB = "192.0.2.2"
)

// capNetAdmin is CAP_NET_ADMIN's bit in /proc/<pid>/status CapEff.
const capNetAdmin = 12

// espState is one SA from `ip xfrm state`.
type espState struct {
	src, dst, spi, mode, aead string
	packets                   int
}

var (
	xfrmHeader  = regexp.MustCompile(`^src (\S+) dst (\S+)$`)
	xfrmProto   = regexp.MustCompile(`proto esp spi (0x[0-9a-f]+)\S* .*mode (\S+)`)
	xfrmAEAD    = regexp.MustCompile(`aead (\S+) 0x[0-9a-f]+ \(\d+ bits\) (\d+)`)
	xfrmPackets = regexp.MustCompile(`(\d+)\(packets\)`)
)

// espStates parses `ip -s xfrm state`.
func espStates(out string) []espState {
	var states []espState
	var cur *espState
	seenLifetimeCurrent := false
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if m := xfrmHeader.FindStringSubmatch(trimmed); m != nil && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") {
			states = append(states, espState{src: m[1], dst: m[2]})
			cur = &states[len(states)-1]
			seenLifetimeCurrent = false
			continue
		}
		if cur == nil {
			continue
		}
		if m := xfrmProto.FindStringSubmatch(trimmed); m != nil {
			cur.spi, cur.mode = m[1], m[2]
		}
		if m := xfrmAEAD.FindStringSubmatch(trimmed); m != nil {
			cur.aead = m[1] + "/" + m[2]
		}
		if strings.HasPrefix(trimmed, "lifetime current:") {
			seenLifetimeCurrent = true
			continue
		}
		if seenLifetimeCurrent {
			if m := xfrmPackets.FindStringSubmatch(trimmed); m != nil {
				cur.packets, _ = strconv.Atoi(m[1]) // the regexp admits digits only
				seenLifetimeCurrent = false
			}
		}
	}
	return states
}

// pair brings up two peers, each with its own token and key, certified by
// one CA, and configured for each other. Charon is started on both.
func pair(t *testing.T, ctx context.Context) (*peer, *peer) {
	t.Helper()
	in := requireInputs(t)
	t.Logf("peers: %s", in.arch)
	a := newPeer(t, ctx, in, "a", addrA)
	b := newPeer(t, ctx, in, "b", addrB)
	link(t, ctx, a, b)
	ca := newTestCA(t)
	for i, p := range []*peer{a, b} {
		p.initToken(t, ctx)
		p.startModuleHost(t, ctx)
		p.pub = p.provisionToken(t, ctx)
		other := b
		if p == b {
			other = a
		}
		p.configure(t, ca, ca.issue(t, p, p.pub, int64(i+2)), other)
		p.startCharon(t, ctx)
	}
	return a, b
}

// loadAll loads a peer's swanctl configuration and asserts the private key
// came from the token, not a file.
func loadAll(t *testing.T, ctx context.Context, p *peer) {
	t.Helper()
	out, err := p.swanctl(ctx, "--load-all")
	require.NoError(t, err, "%s: swanctl --load-all\n%s", p.name, p.log())
	t.Logf("%s: swanctl --load-all:\n%s", p.name, out)
	assert.Regexp(t, `loaded key \S+ from token`, out, "%s: the IKE key must be loaded from the PKCS#11 token", p.name)
	// The package has no x509 plugin: the openssl plugin decodes X.509
	// certificates and CRLs (openssl_plugin.c CERT_DECODE CERT_X509,
	// CERT_X509_CRL). Both certificates must load, and charon must report
	// neither decoder missing.
	assert.Contains(t, out, "loaded certificate from '/etc/swanctl/x509/vtep.pem'", p.name)
	assert.Contains(t, out, "loaded certificate from '/etc/swanctl/x509ca/ca.pem'", p.name)
	assert.NotRegexp(t, `(?m)unmet dependency: CERT_DECODE:X509(_CRL)?$`, p.log(), "%s: X.509 or CRL decoding is unavailable", p.name)
}

// TestESPTransportThroughPKCS11Module brings up two musl charon peers
// that authenticate IKEv2 with ECDSA keys held behind the go-xkms module and
// asserts the kernel holds the transport-mode AES-GCM ESP SAs both ways,
// that traffic flows through them, and that charon runs unprivileged.
func TestESPTransportThroughPKCS11Module(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	a, b := pair(t, ctx)
	loadAll(t, ctx, a)
	loadAll(t, ctx, b)

	out, err := a.swanctl(ctx, "--initiate", "--ike", "vtep-b", "--child", "fabric", "--timeout", "60")
	require.NoError(t, err, "initiate\n%s\n--- a ---\n%s\n--- b ---\n%s", out, a.log(), b.log())
	assert.Contains(t, out, "initiate completed successfully")

	// Both sides signed with the token key and verified the other's.
	for _, p := range []*peer{a, b} {
		log := p.log()
		assert.Regexp(t, `authentication of '`+regexp.QuoteMeta(p.addr)+`' \(myself\) with ECDSA\S* successful`, log, "%s signed with its token key", p.name)
	}
	assert.Regexp(t, `authentication of '`+regexp.QuoteMeta(addrB)+`' with ECDSA\S* successful`, a.log())
	assert.Regexp(t, `authentication of '`+regexp.QuoteMeta(addrA)+`' with ECDSA\S* successful`, b.log())
	sas, err := a.swanctl(ctx, "--list-sas")
	require.NoError(t, err)
	t.Logf("a: swanctl --list-sas:\n%s", sas)
	assert.Contains(t, sas, "ESTABLISHED")
	assert.Contains(t, sas, "KE1_ML_KEM_768", "the IKE SA uses the ML-KEM-768 hybrid key exchange")

	// Traffic between the fabric addresses goes through the SAs.
	mustRun(t, ctx, "ip", "netns", "exec", a.netns, "ping", "-c", "3", "-W", "2", addrB)

	for _, p := range []*peer{a, b} {
		out := mustRun(t, ctx, "ip", "-n", p.netns, "-s", "xfrm", "state")
		// The raw output carries the SA keys; log what was parsed instead.
		states := espStates(out)
		t.Logf("%s: ESP SAs: %+v", p.name, states)
		require.Len(t, states, 2, "%s holds one inbound and one outbound ESP SA", p.name)
		for _, s := range states {
			assert.Equal(t, "transport", s.mode, "%s: SA %s", p.name, s.spi)
			assert.Equal(t, "rfc4106(gcm(aes))/128", s.aead, "%s: SA %s is AES-GCM with a 16-byte ICV", p.name, s.spi)
			assert.Positive(t, s.packets, "%s: SA %s %s->%s carried the ping", p.name, s.spi, s.src, s.dst)
		}
		assert.Contains(t, out, "anti-replay esn context", "%s: the inbound SA uses extended sequence numbers", p.name)
		assert.Contains(t, out, "replay_window 1024", "%s: the inbound SA's replay window is 1024", p.name)
		policies := mustRun(t, ctx, "ip", "-n", p.netns, "xfrm", "policy")
		assert.Contains(t, policies, "proto esp", "%s: the policies require ESP", p.name)
	}
	// The SPIs agree crosswise: a's outbound SA is b's inbound one.
	spis := func(p *peer) map[string]string {
		m := map[string]string{}
		for _, s := range espStates(mustRun(t, ctx, "ip", "-n", p.netns, "xfrm", "state")) {
			m[s.src+">"+s.dst] = s.spi
		}
		return m
	}
	assert.Equal(t, spis(a), spis(b))

	// charon dropped root after start-up, keeping CAP_NET_ADMIN.
	for _, p := range []*peer{a, b} {
		uid, gid := p.lookupUser(t, "strongswan")
		status := p.charonStatus(t)
		assert.Equal(t, strings.Fields(status["Uid"]), []string{strconv.Itoa(uid), strconv.Itoa(uid), strconv.Itoa(uid), strconv.Itoa(uid)}, "%s: charon runs as strongswan", p.name)
		assert.Equal(t, strings.Fields(status["Gid"])[1], strconv.Itoa(gid), "%s: charon's effective group is strongswan", p.name)
		capEff, err := strconv.ParseUint(status["CapEff"], 16, 64)
		require.NoError(t, err)
		t.Logf("%s: charon CapEff=%#x", p.name, capEff)
		assert.Equal(t, uint64(1)<<capNetAdmin, capEff, "%s: charon keeps CAP_NET_ADMIN and nothing else", p.name)

		// The VICI socket is the platform user's alone: charon created it for
		// its own user and the packaged service handed it over at mode 0600.
		info, err := os.Stat(p.path(viciSocket))
		require.NoError(t, err)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		platformUID, platformGID := p.lookupUser(t, platformUser)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "%s: VICI socket mode", p.name)
		assert.Equal(t, []uint32{uint32(platformUID), uint32(platformGID)}, []uint32{st.Uid, st.Gid}, "%s: VICI socket owner", p.name)

		// The module host's socket is reachable by charon's group and no one else.
		info, err = os.Stat(p.path(p11Socket))
		require.NoError(t, err)
		st, ok = info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, os.FileMode(0o660), info.Mode().Perm(), "%s: p11-kit socket mode", p.name)
		assert.Equal(t, gid, int(st.Gid), "%s: p11-kit socket group is charon's", p.name)
	}
}

// TestUntrustedPeerIsRefused gives b a certificate from a CA a does not
// trust: the exchange must fail and no SA may reach the kernel.
func TestUntrustedPeerIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	a, b := pair(t, ctx)

	// Re-issue b's certificate from a second CA and make b trust only it,
	// so each side holds a valid chain the other cannot build.
	rogue := newTestCA(t)
	b.writeFile(t, "/etc/swanctl/x509ca/ca.pem", rogue.pem, 0o644)
	b.writeFile(t, "/etc/swanctl/x509/vtep.pem", rogue.issue(t, b, b.pub, 99), 0o644)
	loadAll(t, ctx, a)
	loadAll(t, ctx, b)

	out, err := a.swanctl(ctx, "--initiate", "--ike", "vtep-b", "--child", "fabric", "--timeout", "30")
	require.Error(t, err, "an untrusted peer must not establish\n%s", out)
	assert.NotContains(t, out, "initiate completed successfully")
	for _, p := range []*peer{a, b} {
		states := espStates(mustRun(t, ctx, "ip", "-n", p.netns, "xfrm", "state"))
		assert.Empty(t, states, "%s: no SA may be installed for an unauthenticated peer", p.name)
	}
}

// nbdPort is the TCP port the port form is limited to, and httpPort one
// beside it.
const (
	nbdPort  = 10809
	httpPort = 8080
)

// inNetns runs f on a thread in the peer's network namespace. A socket
// opened by f stays in that namespace.
func (p *peer) inNetns(t *testing.T, f func(ns netns.NsHandle)) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	home, err := netns.Get()
	require.NoError(t, err)
	defer func() { assert.NoError(t, home.Close()) }()
	ns, err := netns.GetFromName(p.netns)
	require.NoError(t, err)
	defer func() { assert.NoError(t, ns.Close()) }()
	require.NoError(t, netns.Set(ns))
	defer func() { assert.NoError(t, netns.Set(home)) }()
	f(ns)
}

// installFloor puts the floor of the port form in on p, whose one peer is
// other, for nbdPort of server.
func (p *peer) installFloor(t *testing.T, ctx context.Context, other, server *peer) {
	t.Helper()
	cfg := &config.Config{
		Enabled:         true,
		FabricInterface: "veth-" + p.name,
		LocalAddress:    p.addr,
		StaticPeers:     []string{other.addr},
		Token:           config.TokenConfig{Handle: "01"},
		SinglePort:      &config.SinglePortConfig{Server: server.addr, Port: nbdPort},
	}
	p.inNetns(t, func(ns netns.NsHandle) {
		filter, err := ipsec.NewFilter(cfg, nftables.WithNetNSFd(int(ns)))
		require.NoError(t, err)
		require.NoError(t, filter.Apply(ctx), "%s: packet filter", p.name)
		block, err := ipsec.NewBlockPolicy(cfg, ns)
		require.NoError(t, err)
		defer block.Close()
		require.NoError(t, block.Install(ctx), "%s: kernel policies", p.name)
	})
}

// serveEcho answers every connection to port of p with what it sends.
func (p *peer) serveEcho(t *testing.T, port int) {
	t.Helper()
	var l net.Listener
	p.inNetns(t, func(netns.NsHandle) {
		var err error
		l, err = net.Listen("tcp4", net.JoinHostPort(p.addr, strconv.Itoa(port)))
		require.NoError(t, err)
	})
	t.Cleanup(func() { assert.NoError(t, l.Close()) })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return // the listener is closed at cleanup
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn) // the client sees a short echo
			}()
		}
	}()
}

// echo sends a line from p to port of server and reads it back.
func (p *peer) echo(t *testing.T, server *peer, port int) error {
	t.Helper()
	var conn net.Conn
	var err error
	p.inNetns(t, func(netns.NsHandle) {
		conn, err = net.DialTimeout("tcp4", net.JoinHostPort(server.addr, strconv.Itoa(port)), 3*time.Second)
	})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	const line = "one block of a disk"
	if _, err := io.WriteString(conn, line); err != nil {
		return err
	}
	got := make([]byte, len(line))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	assert.Equal(t, line, string(got))
	return nil
}

// sniffer sees what a peer puts on the wire.
type sniffer struct{ fd int }

// sniff opens a packet socket on the peer's fabric interface.
func (p *peer) sniff(t *testing.T) *sniffer {
	t.Helper()
	s := &sniffer{fd: -1}
	p.inNetns(t, func(netns.NsHandle) {
		link, err := net.InterfaceByName("veth-" + p.name)
		require.NoError(t, err)
		all := binary.BigEndian.Uint16(binary.NativeEndian.AppendUint16(nil, unix.ETH_P_ALL))
		s.fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(all))
		require.NoError(t, err)
		require.NoError(t, unix.Bind(s.fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: link.Index}))
	})
	t.Cleanup(func() { assert.NoError(t, unix.Close(s.fd)) })
	return s
}

// cleartext counts the IPv4 TCP packets to or from port the peer sent since
// the last call, whose TCP header is there to read.
func (s *sniffer) cleartext(t *testing.T, port int) int {
	t.Helper()
	count := 0
	buf := make([]byte, 65536)
	for {
		n, from, err := unix.Recvfrom(s.fd, buf, 0)
		if errors.Is(err, unix.EAGAIN) {
			return count
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		require.NoError(t, err)
		link, ok := from.(*unix.SockaddrLinklayer)
		require.True(t, ok)
		if link.Pkttype != unix.PACKET_OUTGOING || n < 20 || buf[0]>>4 != 4 || buf[9] != unix.IPPROTO_TCP {
			continue
		}
		header := int(buf[0]&0x0f) * 4
		if n < header+4 {
			continue
		}
		src, dst := binary.BigEndian.Uint16(buf[header:]), binary.BigEndian.Uint16(buf[header+2:])
		if int(src) == port || int(dst) == port {
			count++
		}
	}
}

// selectPort limits the peer's swanctl connection to nbdPort of server, with
// the selectors pkg/sdn/ipsec gives its own (TestConnection_PortSelector).
func (p *peer) selectPort(t *testing.T, server *peer) {
	t.Helper()
	client, served := "dynamic[6]", "dynamic[6/"+strconv.Itoa(nbdPort)+"]"
	local, remote := client, served
	if p == server {
		local, remote = served, client
	}
	const mode, conf = "mode = transport", "/etc/swanctl/swanctl.conf"
	before := p.readFile(conf)
	require.Equal(t, 1, strings.Count(before, mode), "%s: swanctl.conf has one CHILD_SA", p.name)
	after := strings.Replace(before, mode, mode+"\nlocal_ts = "+local+"\nremote_ts = "+remote, 1)
	p.writeFile(t, conf, []byte(after), 0o600)
}

// TestPortFormCarriesOnePortAndNoCleartext runs a client, a, and a server,
// b, whose floor and connection are limited to one TCP port. The port's
// packets cross the wire inside ESP or not at all: not before the tunnel is
// up, not from a client without a floor, and not once charon is gone. The
// rest of the interface answers in cleartext all along.
func TestPortFormCarriesOnePortAndNoCleartext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	a, b := pair(t, ctx)
	b.serveEcho(t, nbdPort)
	b.serveEcho(t, httpPort)
	wireA, wireB := a.sniff(t), b.sniff(t)

	restPasses := func(when string) {
		t.Helper()
		assert.NoError(t, a.echo(t, b, httpPort), "%s: another port", when)
		mustRun(t, ctx, "ip", "netns", "exec", a.netns, "ping", "-c", "1", "-W", "2", addrB)
	}
	portIsDark := func(when string) {
		t.Helper()
		assert.Error(t, a.echo(t, b, nbdPort), "%s: the port must not answer", when)
		assert.Zero(t, wireA.cleartext(t, nbdPort), "%s: the client sent the port's packets in cleartext", when)
		assert.Zero(t, wireB.cleartext(t, nbdPort), "%s: the server sent the port's packets in cleartext", when)
	}

	// Without a floor the port answers in cleartext, and the sniffers see it.
	require.NoError(t, a.echo(t, b, nbdPort))
	require.Positive(t, wireA.cleartext(t, nbdPort))
	require.Positive(t, wireB.cleartext(t, nbdPort))

	// The server's floor alone: the client's cleartext gets no answer.
	b.installFloor(t, ctx, a, b)
	wireB.cleartext(t, nbdPort) // the rest of the first connection
	require.Error(t, a.echo(t, b, nbdPort), "the server answered cleartext")
	assert.Positive(t, wireA.cleartext(t, nbdPort), "the client had no floor and must have sent")
	assert.Zero(t, wireB.cleartext(t, nbdPort), "the server answered cleartext")
	restPasses("the server's floor alone")

	// Both floors, and no connection loaded.
	a.installFloor(t, ctx, b, b)
	wireA.cleartext(t, nbdPort) // retransmissions from before the floor
	portIsDark("before the tunnel")
	restPasses("before the tunnel")

	for _, p := range []*peer{a, b} {
		p.selectPort(t, b)
		loadAll(t, ctx, p)
	}
	out, err := a.swanctl(ctx, "--initiate", "--ike", "vtep-b", "--child", "fabric", "--timeout", "60")
	require.NoError(t, err, "initiate\n%s\n--- a ---\n%s\n--- b ---\n%s", out, a.log(), b.log())

	// The port answers through the SAs, and only it uses them.
	require.NoError(t, a.echo(t, b, nbdPort), "the port through the tunnel")
	assert.Zero(t, wireA.cleartext(t, nbdPort), "the client sent the port's packets beside the tunnel")
	assert.Zero(t, wireB.cleartext(t, nbdPort), "the server sent the port's packets beside the tunnel")
	carried := func(p *peer) int {
		packets := 0
		states := espStates(mustRun(t, ctx, "ip", "-n", p.netns, "-s", "xfrm", "state"))
		require.Len(t, states, 2, "%s holds one inbound and one outbound ESP SA", p.name)
		for _, s := range states {
			assert.Equal(t, "transport", s.mode, "%s: SA %s", p.name, s.spi)
			assert.Positive(t, s.packets, "%s: SA %s %s->%s carried the port", p.name, s.spi, s.src, s.dst)
			packets += s.packets
		}
		return packets
	}
	carriedA := carried(a)
	carried(b)
	wireA.cleartext(t, httpPort)
	restPasses("with the tunnel up")
	assert.Positive(t, wireA.cleartext(t, httpPort), "the other port crosses in cleartext")
	// Closing the first connection may still add packets to the SAs: a FIN
	// and its ACK each way, four in all. Another connection takes at least
	// seven.
	assert.LessOrEqual(t, carried(a), carriedA+4, "the other port went through the SAs")

	// charon stops: its SAs and policies go, the floors stay.
	for _, p := range []*peer{a, b} {
		out, err := p.chroot(ctx, nil, "rc-service", "charon", "stop")
		require.NoError(t, err, "%s: stop charon\n%s", p.name, out)
	}
	portIsDark("after charon stopped")
	restPasses("after charon stopped")
}
