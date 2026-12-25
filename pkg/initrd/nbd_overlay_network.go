package initrd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultNBDNetworkConfPath is the network.conf the installer writes on
	// the ESP; the dracut hooks read the same file (pkg/iso/dracut_network.go).
	DefaultNBDNetworkConfPath = "/boot/efi/tpm2/network.conf"
	defaultResolvConfPath     = "/etc/resolv.conf"
	defaultNBDNetInterface    = "eth0"
	defaultNBDNetPrefix       = 24
	defaultNBDLinkAttempts    = 5
	defaultNBDLinkInterval    = time.Second
)

// nbdNetValue is the character set pkg/disklessroot.NetworkConfShell allows
// in a network.conf value; nbdNetIface is a kernel interface name that ip(8)
// cannot read as an option.
var (
	nbdNetValue = regexp.MustCompile(`^[A-Za-z0-9._:/ -]*$`)
	nbdNetIface = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)
	nbdNetHost  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// NBDNetworkConf is the provisioning network a diskless-nbd initrd brings up
// before enroll-01, read from network.conf.
type NBDNetworkConf struct {
	Interface string
	Type      string // "static" or "dhcp"
	CIDR      string // static only: "a.b.c.d/prefix"
	Gateway   string // static only
	DNS       []string
	Hostname  string
}

// ParseNBDNetworkConf reads the allow-listed KEY=value lines of a
// network.conf the way platformd_load_network_conf does, but refuses
// instead of skipping what it cannot use: the overlay must not come up on a
// provisioning network the step only half understood. Unknown keys are
// ignored. An empty file means DHCP on eth0.
func ParseNBDNetworkConf(data []byte) (NBDNetworkConf, error) {
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		key, val, ok := strings.Cut(text, "=")
		if !ok {
			return NBDNetworkConf{}, fmt.Errorf("network.conf line %d is not KEY=value", line)
		}
		if len(val) >= 2 && strings.HasPrefix(val, `"`) && strings.HasSuffix(val, `"`) {
			val = val[1 : len(val)-1]
		}
		if !nbdNetValue.MatchString(val) {
			return NBDNetworkConf{}, fmt.Errorf("network.conf %s has characters outside [A-Za-z0-9._:/ -]", key)
		}
		kv[key] = val
	}
	if err := sc.Err(); err != nil {
		return NBDNetworkConf{}, fmt.Errorf("network.conf: %w", err)
	}

	c := NBDNetworkConf{
		Interface: kv["INTERFACE"],
		Type:      kv["TYPE"],
		Hostname:  kv["HOSTNAME"],
	}
	if c.Interface == "" {
		c.Interface = defaultNBDNetInterface
	}
	if !nbdNetIface.MatchString(c.Interface) {
		return NBDNetworkConf{}, fmt.Errorf("network.conf INTERFACE %q is not an interface name", c.Interface)
	}
	if c.Hostname != "" && (len(c.Hostname) > 253 || !nbdNetHost.MatchString(c.Hostname)) {
		return NBDNetworkConf{}, fmt.Errorf("network.conf HOSTNAME %q is not a host name", c.Hostname)
	}
	for _, d := range strings.Fields(kv["DNS"]) {
		if net.ParseIP(d) == nil {
			return NBDNetworkConf{}, fmt.Errorf("network.conf DNS %q is not an IP address", d)
		}
		c.DNS = append(c.DNS, d)
	}
	switch c.Type {
	case "", "dhcp":
		c.Type = "dhcp"
		return c, nil
	case "static":
	default:
		return NBDNetworkConf{}, fmt.Errorf("network.conf TYPE %q is neither static nor dhcp", c.Type)
	}

	cidr, err := nbdStaticCIDR(kv["IPV4_ADDRESS"], kv["IPV4_PREFIX"], kv["IPV4_NETMASK"])
	if err != nil {
		return NBDNetworkConf{}, err
	}
	c.CIDR = cidr
	gw := net.ParseIP(kv["IPV4_GATEWAY"])
	if gw == nil || gw.To4() == nil {
		return NBDNetworkConf{}, fmt.Errorf("network.conf static IPV4_GATEWAY %q is not an IPv4 address", kv["IPV4_GATEWAY"])
	}
	c.Gateway = gw.To4().String()
	return c, nil
}

// nbdStaticCIDR applies the prefix once, taken in the order
// platformd_static_cidr uses: IPV4_PREFIX, the address's own suffix,
// IPV4_NETMASK, then /24. A malformed source is an error, not a fallback.
func nbdStaticCIDR(address, prefix, netmask string) (string, error) {
	bare, suffix, hasSuffix := strings.Cut(address, "/")
	ip := net.ParseIP(bare)
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("network.conf static IPV4_ADDRESS %q is not an IPv4 address", address)
	}
	bits := defaultNBDNetPrefix
	switch {
	case prefix != "":
		// fallthrough enters the next case without testing hasSuffix.
		suffix = prefix
		fallthrough
	case hasSuffix:
		n, err := strconv.Atoi(suffix)
		if err != nil || n < 0 || n > 32 {
			return "", fmt.Errorf("network.conf prefix length %q must be 0-32", suffix)
		}
		bits = n
	case netmask != "":
		m := net.ParseIP(netmask)
		if m == nil || m.To4() == nil {
			return "", fmt.Errorf("network.conf IPV4_NETMASK %q is not dotted-quad", netmask)
		}
		ones, size := net.IPMask(m.To4()).Size()
		if size == 0 {
			return "", fmt.Errorf("network.conf IPV4_NETMASK %q is not contiguous", netmask)
		}
		bits = ones
	}
	return fmt.Sprintf("%s/%d", ip.To4(), bits), nil
}

// CommandProvisioningNetwork is the diskless-nbd attach's first step
// (NBDProvisioningNetwork): it brings the provisioning network up from
// network.conf with ip(8) and busybox udhcpc, the tools
// platformdInstallNetworkShell puts in the initramfs. Unlike the shell
// diagnostic platformd_network_up, every command must succeed.
type CommandProvisioningNetwork struct {
	// ConfPath is the network.conf to read; a missing file means DHCP on
	// eth0. Empty means DefaultNBDNetworkConfPath.
	ConfPath string
	// ResolvConfPath receives a static entry's DNS servers (DHCP's lease
	// script writes its own). Empty means /etc/resolv.conf.
	ResolvConfPath string
	// Run runs one command; nil runs it with os/exec.
	Run DisklessRunner
	// LinkAttempts and LinkInterval bound the wait for a late interface;
	// zero means 5 polls a second apart.
	LinkAttempts int
	LinkInterval time.Duration
}

// Up brings the provisioning network up or returns the first failure.
func (n *CommandProvisioningNetwork) Up(ctx context.Context) error {
	confPath := n.ConfPath
	if confPath == "" {
		confPath = DefaultNBDNetworkConfPath
	}
	data, err := os.ReadFile(confPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", confPath, err)
	}
	conf, err := ParseNBDNetworkConf(data)
	if err != nil {
		return err
	}

	if conf.Hostname != "" {
		if err := n.run(ctx, "hostname", conf.Hostname); err != nil {
			return err
		}
	}
	if err := n.waitLink(ctx, conf.Interface); err != nil {
		return err
	}
	if err := n.run(ctx, "ip", "link", "set", conf.Interface, "up"); err != nil {
		return err
	}
	if conf.Type == "dhcp" {
		return n.run(ctx, "udhcpc", "-i", conf.Interface, "-n", "-q", "-t", "5")
	}
	if err := n.run(ctx, "ip", "addr", "add", conf.CIDR, "dev", conf.Interface); err != nil {
		return err
	}
	if err := n.run(ctx, "ip", "route", "add", "default", "via", conf.Gateway, "dev", conf.Interface); err != nil {
		return err
	}
	if len(conf.DNS) == 0 {
		return nil
	}
	var b strings.Builder
	for _, d := range conf.DNS {
		fmt.Fprintf(&b, "nameserver %s\n", d)
	}
	resolv := n.ResolvConfPath
	if resolv == "" {
		resolv = defaultResolvConfPath
	}
	if err := os.WriteFile(resolv, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", resolv, err)
	}
	return nil
}

// waitLink polls for the interface, which a NIC driver may register after
// the initrd starts.
func (n *CommandProvisioningNetwork) waitLink(ctx context.Context, iface string) error {
	attempts := n.LinkAttempts
	if attempts <= 0 {
		attempts = defaultNBDLinkAttempts
	}
	interval := n.LinkInterval
	if interval <= 0 {
		interval = defaultNBDLinkInterval
	}
	var err error
	for i := 0; i < attempts; i++ {
		if err = n.run(ctx, "ip", "link", "show", iface); err == nil {
			return nil
		}
		if i == attempts-1 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
	return fmt.Errorf("network interface %s did not appear: %w", iface, err)
}

func (n *CommandProvisioningNetwork) run(ctx context.Context, name string, args ...string) error {
	run := n.Run
	if run == nil {
		run = runDisklessCommand
	}
	out, err := run(ctx, name, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
