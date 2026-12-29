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

package loadbalancer

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestBackendValidate(t *testing.T) {
	tests := []struct {
		name    string
		backend Backend
		wantErr error
	}{
		{"valid", Backend{Address: netip.MustParseAddr("198.18.0.1"), Port: 80}, nil},
		{"zero address", Backend{Port: 80}, ErrInvalidBackend},
		{"valid ipv6", Backend{Address: netip.MustParseAddr("2001:db8::1"), Port: 80}, nil},
		{"link-local ipv6", Backend{Address: netip.MustParseAddr("fe80::1"), Port: 80}, ErrInvalidBackend},
		{"ipv6 with a zone", Backend{Address: netip.MustParseAddr("2001:db8::1%eth0"), Port: 80}, ErrInvalidBackend},
		{"zero port ipv6", Backend{Address: netip.MustParseAddr("2001:db8::1")}, ErrInvalidBackend},
		{"zero port", Backend{Address: netip.MustParseAddr("198.18.0.1")}, ErrInvalidBackend},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.backend.Validate(); !errors.Is(err, tt.wantErr) {
				t.Errorf("Validate = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestBackendWeightDefault(t *testing.T) {
	if got := (Backend{}).weight(); got != 1 {
		t.Errorf("zero weight = %d, want 1", got)
	}
	if got := (Backend{Weight: 5}).weight(); got != 5 {
		t.Errorf("weight = %d, want 5", got)
	}
}

func TestVIPValidate(t *testing.T) { eachFamily(t, testVIPValidate) }

func testVIPValidate(t *testing.T, f testFamily) {
	valid := f.vip()

	tests := []struct {
		name    string
		mutate  func(*VIP)
		max     int
		wantErr error
	}{
		{"valid", func(*VIP) {}, 8, nil},
		{"no limit", func(*VIP) {}, 0, nil},
		{"missing address", func(v *VIP) { v.Address = netip.Addr{} }, 8, ErrInvalidVIPAddress},
		{"zero port", func(v *VIP) { v.Port = 0 }, 8, ErrInvalidVIPPort},
		{"bad protocol", func(v *VIP) { v.Protocol = "sctp" }, 8, ErrInvalidProtocol},
		{"udp ok", func(v *VIP) { v.Protocol = ProtocolUDP }, 8, nil},
		{"least-conn rejected", func(v *VIP) { v.Algorithm = "least-conn" }, 8, ErrAlgorithmUnsupported},
		{"hash ok", func(v *VIP) { v.Algorithm = AlgorithmHash }, 8, nil},
		{"round-robin ok", func(v *VIP) { v.Algorithm = AlgorithmRoundRobin }, 8, nil},
		{"no backends", func(v *VIP) { v.Backends = nil }, 8, ErrNoBackends},
		{"too many backends", func(*VIP) {}, 1, ErrTooManyBackends},
		{"invalid backend", func(v *VIP) { v.Backends[0].Port = 0 }, 8, ErrInvalidBackend},
		{"duplicate backend", func(v *VIP) { v.Backends[1] = v.Backends[0] }, 8, ErrDuplicateBackend},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vip := valid
			vip.Backends = append([]Backend(nil), valid.Backends...)
			tt.mutate(&vip)
			if err := vip.Validate(tt.max); !errors.Is(err, tt.wantErr) {
				t.Errorf("Validate = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestVIPKeyString(t *testing.T) {
	for _, tt := range []struct {
		f    testFamily
		want string
	}{
		{testFamily{}, "tcp/198.19.100.10:443"},
		{testFamily{ipv6: true}, "tcp/[2001:db8:198:19:100::10]:443"},
	} {
		if got := tt.f.vip().key().String(); got != tt.want {
			t.Errorf("key = %q, want %q", got, tt.want)
		}
	}
}

func TestVIPValidate_BackendOfTheOtherFamily(t *testing.T) {
	eachFamily(t, func(t *testing.T, f testFamily) {
		vip := f.vip()
		vip.Backends[1] = testFamily{ipv6: !f.ipv6}.vip().Backends[1]
		if err := vip.Validate(8); !errors.Is(err, ErrBackendFamily) {
			t.Errorf("Validate = %v, want ErrBackendFamily", err)
		}
		if err := ValidateVIPSet([]VIP{vip}, 8); !errors.Is(err, ErrBackendFamily) {
			t.Errorf("ValidateVIPSet = %v, want ErrBackendFamily", err)
		}
	})
}

// TestVIPValidate_IPv6AddressesRefused: an IPv6 address that is not a
// unicast address a router forwards to is neither a VIP nor a backend.
func TestVIPValidate_IPv6AddressesRefused(t *testing.T) {
	for name, text := range map[string]string{
		"unspecified": "::",
		"loopback":    "::1",
		"multicast":   "ff0e::1",
		"link-local":  "fe80::1",
		"ipv4-mapped": "::ffff:198.18.1.5",
		"with a zone": "2001:db8::1%eth0",
	} {
		t.Run(name, func(t *testing.T) {
			vip := testFamily{ipv6: true}.vip()
			vip.Address = netip.MustParseAddr(text)
			if err := vip.Validate(8); !errors.Is(err, ErrInvalidVIPAddress) {
				t.Errorf("VIP: Validate = %v, want ErrInvalidVIPAddress", err)
			}
			vip = testFamily{ipv6: true}.vip()
			vip.Backends[1].Address = netip.MustParseAddr(text)
			if err := vip.Validate(8); !errors.Is(err, ErrInvalidBackend) {
				t.Errorf("backend: Validate = %v, want ErrInvalidBackend", err)
			}
		})
	}
}

func TestConfigValidate(t *testing.T) { eachFamily(t, testConfigValidate) }

func testConfigValidate(t *testing.T, f testFamily) {
	valid := Config{
		Bridge:              "br0",
		Algorithm:           AlgorithmRoundRobin,
		HealthCheckInterval: 10 * time.Second,
		HealthCheckTimeout:  2 * time.Second,
		MaxBackends:         4,
		VIPs:                []VIP{f.vip()},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate = %v, want nil", err)
	}

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr error
	}{
		{"empty bridge", func(c *Config) { c.Bridge = "" }, ErrEmptyBridge},
		{"least-conn", func(c *Config) { c.Algorithm = "least-conn" }, ErrAlgorithmUnsupported},
		{"zero timeout", func(c *Config) { c.HealthCheckTimeout = 0 }, ErrInvalidHealthCheck},
		{"interval below timeout", func(c *Config) { c.HealthCheckInterval = time.Second }, ErrInvalidHealthCheck},
		{"negative fall", func(c *Config) { c.Fall = -1 }, ErrInvalidHealthCheck},
		{"negative max backends", func(c *Config) { c.MaxBackends = -1 }, ErrInvalidMaxBackends},
		{"invalid vip", func(c *Config) { c.VIPs = []VIP{{}} }, ErrInvalidVIPAddress},
		{"zero hairpin prefix", func(c *Config) { c.HairpinPrefixes = []netip.Prefix{{}} }, ErrInvalidHairpinPrefix},
		{"ipv4-mapped hairpin prefix", func(c *Config) {
			c.HairpinPrefixes = []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr("::ffff:198.18.1.0"), 120)}
		}, ErrInvalidHairpinPrefix},
		{"the same vip twice", func(c *Config) { c.VIPs = []VIP{f.vip(), f.vip()} }, ErrVIPExists},
		{"backend shared by two vips", func(c *Config) {
			other := f.vip()
			other.Address = f.addr("198.19.100.11")
			c.VIPs = []VIP{f.vip(), other}
		}, ErrBackendInUse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := valid
			tt.mutate(&cfg)
			if err := cfg.Validate(); !errors.Is(err, tt.wantErr) {
				t.Errorf("Validate = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestConfigWithDefaults(t *testing.T) {
	cfg := Config{}.withDefaults()
	if cfg.Algorithm != AlgorithmHash {
		t.Errorf("Algorithm = %q, want %q", cfg.Algorithm, AlgorithmHash)
	}
	if cfg.Rise != DefaultRise || cfg.Fall != DefaultFall {
		t.Errorf("Rise/Fall = %d/%d, want %d/%d", cfg.Rise, cfg.Fall, DefaultRise, DefaultFall)
	}

	if cfg.MaxBackends != DefaultMaxBackends {
		t.Errorf("MaxBackends = %d, want %d", cfg.MaxBackends, DefaultMaxBackends)
	}

	custom := Config{Algorithm: AlgorithmRoundRobin, Rise: 5, Fall: 7, MaxBackends: 9}.withDefaults()
	if custom.Algorithm != AlgorithmRoundRobin || custom.Rise != 5 || custom.Fall != 7 || custom.MaxBackends != 9 {
		t.Errorf("withDefaults overwrote explicit values: %+v", custom)
	}
}

func TestConfigValidateZeroMaxBackendsDefaults(t *testing.T) {
	eachFamily(t, testConfigValidateZeroMaxBackendsDefaults)
}

func testConfigValidateZeroMaxBackendsDefaults(t *testing.T, f testFamily) {
	cfg := Config{
		Bridge:              "br0",
		HealthCheckInterval: 10 * time.Second,
		HealthCheckTimeout:  2 * time.Second,
		VIPs:                []VIP{f.vip()},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate with zero MaxBackends = %v, want nil (defaults to %d)", err, DefaultMaxBackends)
	}
}

func TestOpErrorWrapping(t *testing.T) {
	cause := errors.New("boom")
	err := &OpError{Op: "install", Err: cause}
	if err.Error() != "loadbalancer: install: boom" {
		t.Errorf("Error = %q", err.Error())
	}
	if !errors.Is(err, cause) {
		t.Error("OpError does not unwrap to cause")
	}
}

func TestConfigValidateAcceptsHairpinAndDistinctBackends(t *testing.T) {
	eachFamily(t, testConfigValidateAcceptsHairpinAndDistinctBackends)
}

func testConfigValidateAcceptsHairpinAndDistinctBackends(t *testing.T, f testFamily) {
	udp := f.vip()
	udp.Protocol = ProtocolUDP
	cfg := Config{
		Bridge:              "br0",
		HealthCheckInterval: 10 * time.Second,
		HealthCheckTimeout:  2 * time.Second,
		HairpinPrefixes:     []netip.Prefix{f.prefix("198.18.1.0/24")},
		// The same endpoints under UDP are a different reply tuple.
		VIPs: []VIP{f.vip(), udp},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate = %v, want nil", err)
	}
}

// TestStartRefusesADuplicateVIPBeforeProgrammingAnything is the review
// finding on #728: a config naming one VIP twice used to pass validation,
// so Start programmed the first copy and then failed on the second,
// leaving datapath state behind a service that never became active.
func TestStartRefusesADuplicateVIPBeforeProgrammingAnything(t *testing.T) {
	eachFamily(t, testStartRefusesADuplicateVIPBeforeProgrammingAnything)
}

func testStartRefusesADuplicateVIPBeforeProgrammingAnything(t *testing.T, f testFamily) {
	deps, controller, _, groups := testDeps(f.vip(), f.vip())
	if _, err := New(deps); !errors.Is(err, ErrVIPExists) {
		t.Fatalf("New = %v, want ErrVIPExists", err)
	}
	if len(controller.allRules()) != 0 || groups.additions != 0 {
		t.Error("nothing may be programmed for a refused configuration")
	}
}

func TestValidateVIPSet(t *testing.T) { eachFamily(t, testValidateVIPSet) }

func testValidateVIPSet(t *testing.T, f testFamily) {
	if err := ValidateVIPSet(nil, 4); err != nil {
		t.Errorf("an empty set is valid: %v", err)
	}
	other := f.vip()
	other.Port = 8443
	other.Backends = []Backend{{Address: f.addr("198.18.9.9"), Port: 1}}
	if err := ValidateVIPSet([]VIP{f.vip(), other}, 4); err != nil {
		t.Errorf("distinct VIPs with distinct backends: %v", err)
	}
	if err := ValidateVIPSet([]VIP{{}}, 4); !errors.Is(err, ErrInvalidVIPAddress) {
		t.Errorf("an invalid VIP surfaces its own error: %v", err)
	}
}
