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

//go:build kubernetes

package kubedns

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

const testZone = "cluster.example.com"

func rec(name, typ, value string) Record {
	return Record{Name: name, Type: typ, TTL: RecordTTL, Value: value}
}

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, a := range s {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

// checkRecords compares as sets: the order is FuzzServiceRecords' subject.
func checkRecords(t *testing.T, got, want []Record) {
	t.Helper()
	for _, r := range want {
		if !slices.Contains(got, r) {
			t.Errorf("missing %+v", r)
		}
	}
	for _, r := range got {
		if !slices.Contains(want, r) {
			t.Errorf("unexpected %+v", r)
		}
	}
	if !t.Failed() && len(got) != len(want) {
		t.Errorf("got %d records, want %d: %+v", len(got), len(want), got)
	}
}

func TestZoneRecords_SchemaVersion(t *testing.T) {
	for _, zone := range []string{testZone, testZone + "."} {
		got, err := ZoneRecords(zone)
		if err != nil {
			t.Fatalf("%s: %v", zone, err)
		}
		checkRecords(t, got, []Record{rec("dns-version.cluster.example.com.", "TXT", "1.1.0")})
	}
}

func TestServiceRecords_ClusterAddress(t *testing.T) {
	const name = "web.shop.svc.cluster.example.com."
	const rev6 = "a.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
	full := []Record{
		rec(name, "A", "10.96.0.10"),
		rec(name, "AAAA", "2001:db8::a"),
		rec("_http._tcp."+name, "SRV", "0 100 80 "+name),
		rec("_dns._udp."+name, "SRV", "0 100 53 "+name),
		rec("10.0.96.10.in-addr.arpa.", "PTR", name),
		rec(rev6, "PTR", name),
	}
	ports := []Port{
		{Name: "http", Protocol: "TCP", Number: 80},
		{Name: "dns", Protocol: "udp", Number: 53},
		{Protocol: "TCP", Number: 9090},
	}
	for _, tc := range []struct {
		name string
		svc  Service
		want []Record
	}{
		{"cluster", Service{Kind: KindCluster, Addresses: addrs("10.96.0.10", "2001:db8::a"), Ports: ports}, full},
		{"loadBalancer is named like cluster", Service{Kind: "loadBalancer", Addresses: addrs("10.96.0.10", "2001:db8::a"), Ports: ports}, full},
		{"IPv4-mapped and repeated address", Service{Kind: KindCluster, Addresses: addrs("::ffff:10.96.0.10", "10.96.0.10")},
			[]Record{full[0], full[4]}},
		{"no address yet", Service{Kind: KindCluster, Ports: ports}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.svc.Namespace, tc.svc.Name = "shop", "web"
			got, err := ServiceRecords(testZone, tc.svc)
			if err != nil {
				t.Fatal(err)
			}
			checkRecords(t, got, tc.want)
		})
	}
}

func TestServiceRecords_Headless(t *testing.T) {
	const name = "db.shop.svc.cluster.example.com."
	const rev6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
	got, err := ServiceRecords(testZone, Service{
		Namespace: "shop", Name: "db", Kind: KindHeadless,
		Ports: []Port{{Name: "sql", Protocol: "TCP", Number: 5432}, {Protocol: "TCP", Number: 9090}},
		Instances: []Instance{
			{Hostname: "db-0", Addresses: addrs("10.1.0.5", "2001:db8::1"), Ready: true},
			{Hostname: "db-1", Addresses: addrs("10.1.0.6"), Ready: true},
			{Hostname: "db-2", Addresses: addrs("10.1.0.7")},
			{Hostname: "db-3", Ready: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkRecords(t, got, []Record{
		rec(name, "A", "10.1.0.5"),
		rec(name, "A", "10.1.0.6"),
		rec(name, "AAAA", "2001:db8::1"),
		rec("db-0."+name, "A", "10.1.0.5"),
		rec("db-0."+name, "AAAA", "2001:db8::1"),
		rec("db-1."+name, "A", "10.1.0.6"),
		rec("_sql._tcp."+name, "SRV", "0 100 5432 db-0."+name),
		rec("_sql._tcp."+name, "SRV", "0 100 5432 db-1."+name),
		rec("5.0.1.10.in-addr.arpa.", "PTR", "db-0."+name),
		rec("6.0.1.10.in-addr.arpa.", "PTR", "db-1."+name),
		rec(rev6, "PTR", "db-0."+name),
	})
}

func TestServiceRecords_RefusesInvalidName(t *testing.T) {
	valid := func() (string, Service) {
		return testZone, Service{
			Namespace: "shop", Name: "db", Kind: KindHeadless,
			Ports:     []Port{{Name: "sql", Protocol: "TCP", Number: 5432}},
			Instances: []Instance{{Hostname: "db-0", Addresses: addrs("10.1.0.5"), Ready: true}},
		}
	}
	zone, svc := valid()
	if _, err := ServiceRecords(zone, svc); err != nil {
		t.Fatalf("the valid service is refused: %v", err)
	}

	check := func(t *testing.T, err error, field, value string) {
		t.Helper()
		var invalid *InvalidNameError
		if !errors.As(err, &invalid) {
			t.Fatalf("%s %q: got %v, want InvalidNameError", field, value, err)
		}
		if invalid.Field != field || invalid.Value != value {
			t.Errorf("got %+v, want field %q value %q", *invalid, field, value)
		}
	}

	long := strings.Repeat("a", 64)
	for field, set := range map[string]func(*Service, string){
		"namespace": func(s *Service, v string) { s.Namespace = v },
		"service":   func(s *Service, v string) { s.Name = v },
		"port":      func(s *Service, v string) { s.Ports[0].Name = v },
		"hostname":  func(s *Service, v string) { s.Instances[0].Hostname = v },
	} {
		for _, bad := range []string{"", "a.b", "-a", "a-", "A", "a_b", "a b", "é", "a\x00", "*", long} {
			if field == "port" && bad == "" {
				continue // an unnamed port is valid and has no SRV record
			}
			zone, svc := valid()
			set(&svc, bad)
			_, err := ServiceRecords(zone, svc)
			check(t, err, field, bad)
		}
	}
	for _, bad := range []string{"", ".", "a..b", ".a", "a..", "-a.com", "a_b.com", "a b", "Example.com",
		long + ".com", strings.Repeat("a.", 127) + "a"} {
		_, svc := valid()
		_, err := ServiceRecords(bad, svc)
		check(t, err, "zone", bad)
		_, err = ZoneRecords(bad)
		check(t, err, "zone", bad)
	}

	for _, tc := range []struct {
		field, value string
		set          func(*Service)
	}{
		// The label is "_" and the port name, so 63 characters are too many.
		{"port", long[:63], func(s *Service) { s.Ports[0].Name = long[:63] }},
		{"protocol", "icmp", func(s *Service) { s.Ports[0].Protocol = "icmp" }},
		{"port number", "0", func(s *Service) { s.Ports[0].Number = 0 }},
		{"kind", "", func(s *Service) { s.Kind = "" }},
		{"address", "invalid IP", func(s *Service) { s.Instances[0].Addresses = []netip.Addr{{}} }},
		{"address", "fe80::1%eth0", func(s *Service) { s.Instances[0].Addresses = addrs("fe80::1%eth0") }},
		{"hostname", "A", func(s *Service) {
			s.Instances = append(s.Instances, Instance{Hostname: "A"}) // refused before it is ready
		}},
	} {
		zone, svc := valid()
		tc.set(&svc)
		_, err := ServiceRecords(zone, svc)
		check(t, err, tc.field, tc.value)
	}

	// Each part is valid and the name they make is too long.
	zone, svc = valid()
	zone = strings.Repeat("a.", 119) + "aa" // 240 characters
	_, err := ServiceRecords(zone, svc)
	check(t, err, "record name", "db-0.db.shop.svc."+zone+".")
}

func FuzzServiceRecords(f *testing.F) {
	v4, v6 := []byte{10, 1, 0, 5}, netip.MustParseAddr("2001:db8::1").AsSlice()
	label := strings.Repeat("a", 63)
	f.Add(testZone, "shop", "web", "http", "TCP", "web-0", uint16(80), v4, false)
	f.Add("cluster.local.", "shop", "db", "sql", "udp", "db-0", uint16(5432), v6, true)
	f.Add("cluster.local", "default", "kubernetes", "", "TCP", "", uint16(443), v4, false)
	f.Add(label+"."+label, label, label, label[:62], "sctp", label, uint16(1), v6, true)
	f.Add(label+"."+label[:40], label, label, "p", "sctp", "h", uint16(1), v4, false)
	f.Add("a..b", "A", "-", "_", "", "é", uint16(0), []byte{}, true)

	f.Fuzz(func(t *testing.T, zone, namespace, name, port, protocol, hostname string, number uint16, ip []byte, headless bool) {
		addr, _ := netip.AddrFromSlice(ip)
		other := netip.MustParseAddr("192.0.2.1")
		svc := Service{
			Namespace: namespace, Name: name, Kind: KindCluster,
			Addresses: []netip.Addr{addr, other},
			Ports:     []Port{{Name: port, Protocol: protocol, Number: number}, {Name: "other", Protocol: "TCP", Number: 1}},
			Instances: []Instance{
				{Hostname: hostname, Addresses: []netip.Addr{addr}, Ready: true},
				{Hostname: "other", Addresses: []netip.Addr{other}, Ready: true},
			},
		}
		if headless {
			svc.Kind = KindHeadless
		}
		got, err := ServiceRecords(zone, svc)
		if err != nil {
			var invalid *InvalidNameError
			if !errors.As(err, &invalid) || got != nil {
				t.Fatalf("got %v and %v, want no records and InvalidNameError", got, err)
			}
			return
		}
		root := ".svc." + strings.TrimSuffix(zone, ".") + "."
		for _, r := range got {
			under := strings.HasSuffix(r.Name, root)
			if r.Type == "PTR" {
				under = strings.HasSuffix(r.Name, ".in-addr.arpa.") || strings.HasSuffix(r.Name, ".ip6.arpa.")
			}
			if !under {
				t.Errorf("%+v is outside the zone %q and the reverse tree", r, zone)
			}
			bare := strings.TrimSuffix(r.Name, ".")
			if len(bare) > 253 {
				t.Errorf("%q has %d characters", bare, len(bare))
			}
			for _, l := range strings.Split(bare, ".") {
				if len(l) == 0 || len(l) > 63 {
					t.Errorf("%q has the label %q", bare, l)
				}
			}
		}
		again, err := ServiceRecords(zone, svc)
		if err != nil || !slices.Equal(got, again) {
			t.Errorf("a second call gave %v, %v; the first %v", again, err, got)
		}
		// The order is the records' own, not the input's.
		slices.Reverse(svc.Addresses)
		slices.Reverse(svc.Ports)
		slices.Reverse(svc.Instances)
		again, err = ServiceRecords(zone, svc)
		if err != nil || !slices.Equal(got, again) {
			t.Errorf("the reversed input gave %v, %v; the first %v", again, err, got)
		}
	})
}
