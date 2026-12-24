package initrd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Compile-time proof that the command-driven provisioning network is the
// first step of the diskless-nbd overlay attach.
var _ NBDProvisioningNetwork = (*CommandProvisioningNetwork)(nil)

// netRunner records every command the provisioning network runs and fails
// the ones named in fail.
type netRunner struct {
	calls []string
	fail  map[string]error
}

func (r *netRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := strings.Join(append([]string{name}, args...), " ")
	r.calls = append(r.calls, call)
	if err, ok := r.fail[call]; ok {
		return []byte("boom"), err
	}
	return nil, nil
}

func newTestNetwork(t *testing.T, conf string) (*CommandProvisioningNetwork, *netRunner) {
	t.Helper()
	dir := t.TempDir()
	confPath := filepath.Join(dir, "network.conf")
	if conf != "" {
		if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := &netRunner{fail: map[string]error{}}
	return &CommandProvisioningNetwork{
		ConfPath:       confPath,
		ResolvConfPath: filepath.Join(dir, "resolv.conf"),
		Run:            r.run,
		LinkAttempts:   3,
		LinkInterval:   time.Millisecond,
	}, r
}

// TestProvisioningNetwork_StaticFromNetworkConf proves a static
// network.conf brings the named interface up with its address, default
// route, resolvers and hostname, in that order.
func TestProvisioningNetwork_StaticFromNetworkConf(t *testing.T) {
	n, r := newTestNetwork(t, "# provisioning\nINTERFACE=enp1s0\nTYPE=static\n"+
		"IPV4_ADDRESS=\"198.18.0.7\"\nIPV4_NETMASK=255.255.0.0\nIPV4_GATEWAY=198.18.0.1\n"+
		"DNS=198.18.0.2 198.18.0.3\nHOSTNAME=node-7\n")
	if err := n.Up(context.Background()); err != nil {
		t.Fatalf("Up: %v", err)
	}
	want := []string{
		"hostname node-7",
		"ip link show enp1s0",
		"ip link set enp1s0 up",
		"ip addr add 198.18.0.7/16 dev enp1s0",
		"ip route add default via 198.18.0.1 dev enp1s0",
	}
	if !reflect.DeepEqual(r.calls, want) {
		t.Errorf("calls = %q, want %q", r.calls, want)
	}
	got, err := os.ReadFile(n.ResolvConfPath)
	if err != nil {
		t.Fatalf("resolv.conf: %v", err)
	}
	if string(got) != "nameserver 198.18.0.2\nnameserver 198.18.0.3\n" {
		t.Errorf("resolv.conf = %q", got)
	}
}

// TestProvisioningNetwork_DHCPWithoutNetworkConf proves a node with no
// network.conf takes a DHCP lease on eth0 and writes no resolver itself.
func TestProvisioningNetwork_DHCPWithoutNetworkConf(t *testing.T) {
	n, r := newTestNetwork(t, "")
	if err := n.Up(context.Background()); err != nil {
		t.Fatalf("Up: %v", err)
	}
	want := []string{
		"ip link show eth0",
		"ip link set eth0 up",
		"udhcpc -i eth0 -n -q -t 5",
	}
	if !reflect.DeepEqual(r.calls, want) {
		t.Errorf("calls = %q, want %q", r.calls, want)
	}
	if _, err := os.Stat(n.ResolvConfPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("resolv.conf written on DHCP: %v", err)
	}
}

// TestProvisioningNetwork_WaitsForLink proves the step polls for a late
// interface and fails, without configuring anything, when it never shows.
func TestProvisioningNetwork_WaitsForLink(t *testing.T) {
	n, r := newTestNetwork(t, "INTERFACE=eth1\n")
	r.fail["ip link show eth1"] = errors.New("no such device")
	err := n.Up(context.Background())
	if err == nil {
		t.Fatal("Up succeeded with no link")
	}
	if len(r.calls) != 3 {
		t.Errorf("calls = %q, want 3 link polls and nothing else", r.calls)
	}
	for _, c := range r.calls {
		if c != "ip link show eth1" {
			t.Errorf("ran %q before the link appeared", c)
		}
	}
}

// TestProvisioningNetwork_StopsAtFirstFailure proves a failed command
// fails the step (no best-effort "|| true" as in the shell diagnostic) and
// nothing after it runs: the overlay must not come up on a half-configured
// provisioning network.
func TestProvisioningNetwork_StopsAtFirstFailure(t *testing.T) {
	static := "INTERFACE=eth0\nTYPE=static\nIPV4_ADDRESS=192.0.2.5/24\nIPV4_GATEWAY=192.0.2.1\n"
	cases := []struct {
		name, conf, failing string
	}{
		{"link up", "", "ip link set eth0 up"},
		{"dhcp", "", "udhcpc -i eth0 -n -q -t 5"},
		{"address", static, "ip addr add 192.0.2.5/24 dev eth0"},
		{"route", static, "ip route add default via 192.0.2.1 dev eth0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n, r := newTestNetwork(t, tc.conf)
			r.fail[tc.failing] = errors.New("exit status 1")
			err := n.Up(context.Background())
			if err == nil {
				t.Fatalf("Up succeeded with %q failing", tc.failing)
			}
			if !strings.Contains(err.Error(), "boom") {
				t.Errorf("error %q does not carry the command output", err)
			}
			if last := r.calls[len(r.calls)-1]; last != tc.failing {
				t.Errorf("ran %q after %q failed", last, tc.failing)
			}
		})
	}
}

// TestParseNBDNetworkConf pins the network.conf reading: the prefix comes
// from IPV4_PREFIX, then an address suffix, then IPV4_NETMASK, then /24;
// a static entry needs an address and a gateway; values that could be read
// as options or carry shell characters are refused.
func TestParseNBDNetworkConf(t *testing.T) {
	ok := []struct {
		name, conf, cidr string
	}{
		{"prefix key wins", "TYPE=static\nIPV4_ADDRESS=198.19.2.3/8\nIPV4_PREFIX=20\nIPV4_NETMASK=255.255.255.0\nIPV4_GATEWAY=198.19.0.1\n", "198.19.2.3/20"},
		{"suffix", "TYPE=static\nIPV4_ADDRESS=198.19.2.3/8\nIPV4_NETMASK=255.255.255.0\nIPV4_GATEWAY=198.19.0.1\n", "198.19.2.3/8"},
		{"netmask", "TYPE=static\nIPV4_ADDRESS=198.19.2.3\nIPV4_NETMASK=255.255.252.0\nIPV4_GATEWAY=198.19.0.1\n", "198.19.2.3/22"},
		{"default 24", "TYPE=static\nIPV4_ADDRESS=198.19.2.3\nIPV4_GATEWAY=198.19.0.1\n", "198.19.2.3/24"},
		{"unknown key ignored", "TYPE=static\nIPV4_ADDRESS=198.19.2.3\nIPV4_GATEWAY=198.19.0.1\nMTU=9000\n", "198.19.2.3/24"},
	}
	for _, tc := range ok {
		t.Run(tc.name, func(t *testing.T) {
			c, err := ParseNBDNetworkConf([]byte(tc.conf))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if c.Type != "static" || c.Interface != "eth0" || c.CIDR != tc.cidr {
				t.Errorf("conf = %+v, want static eth0 %s", c, tc.cidr)
			}
		})
	}
	if c, err := ParseNBDNetworkConf(nil); err != nil || c.Type != "dhcp" || c.Interface != "eth0" {
		t.Errorf("empty conf = %+v, %v; want dhcp on eth0", c, err)
	}
	bad := map[string]string{
		"static no gateway": "TYPE=static\nIPV4_ADDRESS=198.19.2.3\n",
		"static no address": "TYPE=static\nIPV4_GATEWAY=198.19.0.1\n",
		"bad type":          "TYPE=ppp\n",
		"option interface":  "INTERFACE=-all\n",
		"shell value":       "INTERFACE=eth0;reboot\n",
		"not key=value":     "eth0\n",
		"bad prefix":        "TYPE=static\nIPV4_ADDRESS=198.19.2.3\nIPV4_PREFIX=40\nIPV4_GATEWAY=198.19.0.1\n",
		"bad netmask":       "TYPE=static\nIPV4_ADDRESS=198.19.2.3\nIPV4_NETMASK=255.0.255.0\nIPV4_GATEWAY=198.19.0.1\n",
		"bad gateway":       "TYPE=static\nIPV4_ADDRESS=198.19.2.3\nIPV4_GATEWAY=gw\n",
		"bad dns":           "DNS=192.0.2.1 resolver\n",
	}
	for name, conf := range bad {
		t.Run(name, func(t *testing.T) {
			if c, err := ParseNBDNetworkConf([]byte(conf)); err == nil {
				t.Errorf("parsed %q as %+v, want an error", conf, c)
			}
		})
	}
}
