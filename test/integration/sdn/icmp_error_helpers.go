//go:build integration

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

package sdn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testenv"
)

const (
	icmpEchoReply       = 0
	icmpUnreachable     = 3
	icmpEchoRequest     = 8
	icmpTimeExceeded    = 11
	icmpParameterError  = 12
	icmpHostUnreachable = 1 // code of icmpUnreachable

	// quotedHeaderLen is an IPv4 header without options and the 8 bytes
	// after it, the least an error quotes (RFC 792).
	quotedHeaderLen = 20 + 8

	icmpHeaderLen = 8
)

// inNamespace runs fn in the named namespace, or where it is for "".
func inNamespace(ns string, fn func() error) error {
	if ns == "" {
		return fn()
	}
	return inNetns(ns, fn)
}

// ipIn runs ip(8) in the named namespace, or where it is for "".
func ipIn(t *testing.T, ns string, args ...string) string {
	t.Helper()
	if ns != "" {
		args = append([]string{"-n", ns}, args...)
	}
	return runCmd(t, "ip", args...)
}

// enableForwarding makes the namespace ("" for the current one) a router
// until the test ends.
func enableForwarding(t *testing.T, ns string) {
	t.Helper()
	const path = "/proc/sys/net/ipv4/ip_forward"
	var before []byte
	require.NoError(t, inNamespace(ns, func() error {
		var err error
		if before, err = os.ReadFile(path); err != nil {
			return err
		}
		return os.WriteFile(path, []byte("1"), 0o644)
	}), "enable forwarding in %q", ns)
	if ns != "" {
		return // it goes with its namespace
	}
	t.Cleanup(func() {
		if err := os.WriteFile(path, before, 0o644); err != nil {
			t.Errorf("restore %s: %v", path, err)
		}
	})
}

// attachBehindRouter creates namespace ns behind the namespace router (""
// for the current one), which it makes a router. The router's address on the
// link is gateway and the new namespace's is host, both in a /24. The router
// sends the host no packet larger than mtu, and answers one that may not be
// fragmented with an ICMP error; the interfaces keep their own MTU, so
// neither end knows the limit before an error tells it.
func attachBehindRouter(t *testing.T, router, ns, gateway, host string, mtu int) {
	t.Helper()
	routerIf, hostIf := "ver-"+ns, "vei-"+ns

	runCmdQuiet("ip", "netns", "del", ns)
	runCmdQuiet("ip", "link", "del", routerIf)
	t.Cleanup(func() {
		runCmdQuiet("ip", "link", "del", routerIf)
		runCmdQuiet("ip", "netns", "del", ns)
	})
	runCmd(t, "ip", "netns", "add", ns)
	runCmd(t, "ip", testenv.VethArgs(routerIf, hostIf)...)
	runCmd(t, "ip", "link", "set", hostIf, "netns", ns)
	if router != "" {
		runCmd(t, "ip", "link", "set", routerIf, "netns", router)
	}
	ipIn(t, router, "addr", "add", gateway+"/24", "dev", routerIf)
	ipIn(t, router, "link", "set", routerIf, "up")
	ipIn(t, ns, "link", "set", "lo", "up")
	ipIn(t, ns, "addr", "add", host+"/24", "dev", hostIf)
	ipIn(t, ns, "link", "set", hostIf, "up")
	ipIn(t, ns, "route", "add", "default", "via", gateway)
	ipIn(t, router, "route", "add", host+"/32", "dev", routerIf, "mtu", strconv.Itoa(mtu))
	enableForwarding(t, router)
}

// quotedPacket is the start of the packet an ICMP error is about.
type quotedPacket struct {
	ID    uint16 // the IPv4 identification: no translation changes it
	Proto uint8
	Src   netip.AddrPort
	Dst   netip.AddrPort
}

// icmpError is an ICMP error as a host received it.
type icmpError struct {
	From   netip.Addr
	Type   uint8
	Code   uint8
	Quoted quotedPacket
}

// internetChecksum is the checksum of RFC 1071. Over data that includes a
// correct checksum it is zero.
func internetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// marshalICMP returns an ICMP message with its checksum.
func marshalICMP(icmpType, code uint8, rest uint32, payload []byte) []byte {
	msg := make([]byte, icmpHeaderLen, icmpHeaderLen+len(payload))
	msg[0], msg[1] = icmpType, code
	binary.BigEndian.PutUint32(msg[4:], rest)
	msg = append(msg, payload...)
	binary.BigEndian.PutUint16(msg[2:], internetChecksum(msg))
	return msg
}

// marshal returns the quoted bytes: an IPv4 header and the 8 bytes that
// follow it.
func (q quotedPacket) marshal() []byte {
	b := make([]byte, quotedHeaderLen)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], 40)
	binary.BigEndian.PutUint16(b[4:], q.ID)
	b[6] = 0x40 // do not fragment
	b[8] = 63
	b[9] = q.Proto
	src, dst := q.Src.Addr().As4(), q.Dst.Addr().As4()
	copy(b[12:], src[:])
	copy(b[16:], dst[:])
	binary.BigEndian.PutUint16(b[10:], internetChecksum(b[:20]))
	binary.BigEndian.PutUint16(b[20:], q.Src.Port())
	binary.BigEndian.PutUint16(b[22:], q.Dst.Port())
	return b
}

// parseICMPError reads an ICMP error and refuses one whose checksum, or
// whose quoted header's checksum, is wrong.
func parseICMPError(from netip.Addr, msg []byte) (icmpError, error) {
	if len(msg) < icmpHeaderLen+quotedHeaderLen {
		return icmpError{}, fmt.Errorf("ICMP error from %s is %d bytes long", from, len(msg))
	}
	if sum := internetChecksum(msg); sum != 0 {
		return icmpError{}, fmt.Errorf("ICMP error from %s: wrong checksum (rest %#x)", from, sum)
	}
	quoted := msg[icmpHeaderLen:]
	headerLen := int(quoted[0]&0x0f) * 4
	if quoted[0]>>4 != 4 || headerLen < 20 || len(quoted) < headerLen+4 {
		return icmpError{}, fmt.Errorf("ICMP error from %s quotes no IPv4 packet", from)
	}
	if sum := internetChecksum(quoted[:headerLen]); sum != 0 {
		return icmpError{}, fmt.Errorf("ICMP error from %s: wrong checksum in the quoted header (rest %#x)", from, sum)
	}
	ports := quoted[headerLen:]
	return icmpError{
		From: from,
		Type: msg[0],
		Code: msg[1],
		Quoted: quotedPacket{
			ID:    binary.BigEndian.Uint16(quoted[4:]),
			Proto: quoted[9],
			Src:   netip.AddrPortFrom(netip.AddrFrom4([4]byte(quoted[12:16])), binary.BigEndian.Uint16(ports)),
			Dst:   netip.AddrPortFrom(netip.AddrFrom4([4]byte(quoted[16:20])), binary.BigEndian.Uint16(ports[2:])),
		},
	}, nil
}

// conntrackEntry is one line of ovs-appctl dpctl/dump-conntrack.
type conntrackEntry struct {
	// Proto is the protocol's name, or its number when it has none.
	Proto string

	// Orig and Reply are the two tuples as the dump writes them, without
	// their counters.
	Orig, Reply string

	// Zone is the conntrack zone; the dump leaves out zone 0.
	Zone uint16

	// Marks are the fields that are a part of the entry and change only
	// when a flow sets them: mark, labels, helper and parent.
	Marks string

	// State is the TCP state, "" for another protocol.
	State string
}

// identity is what two dumps of one entry have in common. It leaves out the
// state, which moves with the connection's packets.
func (e conntrackEntry) identity() string {
	return fmt.Sprintf("%s orig=(%s) reply=(%s) zone=%d %s", e.Proto, e.Orig, e.Reply, e.Zone, e.Marks)
}

// isICMP reports whether the entry is an ICMP one, of either family.
func (e conntrackEntry) isICMP() bool {
	return e.Proto == "icmp" || e.Proto == "icmpv6"
}

// hasField reports whether a tuple has the given field, such as
// "src=192.0.2.1".
func hasField(tuple, field string) bool {
	return slices.Contains(strings.Split(tuple, ","), field)
}

// splitFields splits a dump line at the commas outside parentheses.
func splitFields(line string) []string {
	var fields []string
	depth, start := 0, 0
	for i, c := range line {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				fields = append(fields, line[start:i])
				start = i + 1
			}
		}
	}
	return append(fields, line[start:])
}

// parseConntrackEntry reads one line of the dump. The counters, timeouts,
// timestamps and status bits that the dump's options add are left out: they
// differ between two dumps of one entry. A field it does not know is an
// error, so that no difference stays unseen.
func parseConntrackEntry(line string) (conntrackEntry, error) {
	fields := splitFields(strings.TrimSpace(line))
	entry := conntrackEntry{Proto: fields[0]}
	var marks []string
	for _, field := range fields[1:] {
		name, value, _ := strings.Cut(field, "=")
		inner := strings.TrimSuffix(strings.TrimPrefix(value, "("), ")")
		switch name {
		case "orig", "reply":
			kept := slices.DeleteFunc(strings.Split(inner, ","), func(f string) bool {
				return strings.HasPrefix(f, "packets=") || strings.HasPrefix(f, "bytes=")
			})
			if name == "orig" {
				entry.Orig = strings.Join(kept, ",")
			} else {
				entry.Reply = strings.Join(kept, ",")
			}
		case "zone":
			zone, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return conntrackEntry{}, fmt.Errorf("zone of conntrack entry %q: %w", line, err)
			}
			entry.Zone = uint16(zone)
		case "protoinfo":
			entry.State = strings.TrimPrefix(inner, "state=")
		case "mark", "labels", "helper", "parent":
			marks = append(marks, field)
		case "timeout", "status", "start", "stop", "id":
		default:
			return conntrackEntry{}, fmt.Errorf("conntrack entry %q has the unknown field %q", line, field)
		}
	}
	if entry.Orig == "" || entry.Reply == "" {
		return conntrackEntry{}, fmt.Errorf("conntrack entry %q has not both tuples", line)
	}
	entry.Marks = strings.Join(marks, ",")
	return entry, nil
}

// zoneEntries returns the entries of the given zones in a dump, in the
// dump's order. The entries of other zones are not the test's.
func zoneEntries(dump string, zones []uint16) ([]conntrackEntry, error) {
	var entries []conntrackEntry
	for _, line := range strings.Split(dump, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		entry, err := parseConntrackEntry(line)
		if err != nil {
			return nil, err
		}
		if slices.Contains(zones, entry.Zone) {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

// icmpSocket sends and receives raw ICMP messages in one namespace.
type icmpSocket struct {
	ns   string
	conn *net.IPConn
}

// openICMP opens a raw ICMP socket in the namespace ("" for the current
// one). It receives every ICMP message the namespace gets from then on.
func openICMP(t *testing.T, ns string) *icmpSocket {
	t.Helper()
	s := &icmpSocket{ns: ns}
	require.NoError(t, inNamespace(ns, func() error {
		var err error
		s.conn, err = net.ListenIP("ip4:icmp", &net.IPAddr{IP: net.IPv4zero})
		return err
	}), "open an ICMP socket in %q", ns)
	t.Cleanup(func() {
		if err := s.conn.Close(); err != nil {
			t.Errorf("close the ICMP socket in %q: %v", ns, err)
		}
	})
	return s
}

// send sends one ICMP message.
func (s *icmpSocket) send(t *testing.T, to netip.Addr, msg []byte) {
	t.Helper()
	_, err := s.conn.WriteToIP(msg, &net.IPAddr{IP: to.AsSlice()})
	require.NoError(t, err, "send an ICMP message from %q to %s", s.ns, to)
}

// sendError sends an ICMP error about the quoted packet.
func (s *icmpSocket) sendError(t *testing.T, to netip.Addr, icmpType, code uint8, quoted quotedPacket) {
	t.Helper()
	s.send(t, to, marshalICMP(icmpType, code, 0, quoted.marshal()))
}

// errICMPTimeout says that no message came in time.
var errICMPTimeout = errors.New("no ICMP message in time")

// receive returns the next ICMP message, without its IP header.
func (s *icmpSocket) receive(deadline time.Time) (netip.Addr, []byte, error) {
	if err := s.conn.SetReadDeadline(deadline); err != nil {
		return netip.Addr{}, nil, err
	}
	buf := make([]byte, 65535)
	n, from, err := s.conn.ReadFromIP(buf)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return netip.Addr{}, nil, errICMPTimeout
	}
	if err != nil {
		return netip.Addr{}, nil, err
	}
	addr, ok := netip.AddrFromSlice(from.IP)
	if !ok {
		return netip.Addr{}, nil, fmt.Errorf("source %v is no address", from)
	}
	return addr.Unmap(), buf[:n], nil
}

// errorsUntil returns the ICMP errors the namespace got, up to and with the
// first that quotes a packet with the identification last. It fails the test
// when that one does not come.
func (s *icmpSocket) errorsUntil(t *testing.T, last uint16, timeout time.Duration) []icmpError {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var got []icmpError
	for {
		from, msg, err := s.receive(deadline)
		require.NoError(t, err, "wait in %q for the error that quotes packet %d; got before it: %+v", s.ns, last, got)
		if len(msg) == 0 || (msg[0] != icmpUnreachable && msg[0] != icmpTimeExceeded && msg[0] != icmpParameterError) {
			continue
		}
		parsed, err := parseICMPError(from, msg)
		require.NoError(t, err, "error received in %q", s.ns)
		got = append(got, parsed)
		if parsed.Quoted.ID == last {
			return got
		}
	}
}

// echo sends an echo request and requires its answer, from the address asked
// and with the payload sent.
func (s *icmpSocket) echo(t *testing.T, to netip.Addr, id uint16, timeout time.Duration) {
	t.Helper()
	payload := []byte("echo through the gateway")
	rest := uint32(id)<<16 | 1
	s.send(t, to, marshalICMP(icmpEchoRequest, 0, rest, payload))
	deadline := time.Now().Add(timeout)
	for {
		from, msg, err := s.receive(deadline)
		require.NoError(t, err, "wait in %q for the echo reply of %s", s.ns, to)
		if len(msg) < icmpHeaderLen || msg[0] != icmpEchoReply || binary.BigEndian.Uint32(msg[4:]) != rest {
			continue
		}
		require.Equal(t, to, from, "source of the echo reply")
		require.Zero(t, internetChecksum(msg), "checksum of the echo reply")
		require.Equal(t, payload, msg[icmpHeaderLen:], "payload of the echo reply")
		return
	}
}
