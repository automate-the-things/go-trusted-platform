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
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Built reports whether the package was compiled in (the `kubernetes` tag).
const Built = true

// RecordTTL is the time to live of every record. It is short because a
// headless service's records follow the readiness of its instances.
const RecordTTL = 5 * time.Second

const (
	// dnsSpecVersion is the version of the Kubernetes DNS specification the
	// names follow. It is upstream's, not a format of this project.
	dnsSpecVersion = "1.1.0"

	// srvPreference is the priority and weight of every SRV record: all
	// targets of a service are equal.
	srvPreference = "0 100"

	maxLabel = 63
	maxName  = 253 // without the trailing dot
)

// Kind is a service's exposure kind, spelled as the exposure document spells
// it. A `loadBalancer` exposure has a service address too and is named exactly
// like KindCluster.
type Kind string

const (
	// KindCluster is a service with an address of its own.
	KindCluster Kind = "cluster"
	// KindHeadless is a service with no address: its name leads to its ready
	// instances.
	KindHeadless Kind = "headless"

	kindLoadBalancer Kind = "loadBalancer"
)

// Service is the state of one service the records are derived from.
type Service struct {
	Namespace string
	Name      string
	Kind      Kind
	// Addresses are the service addresses. A headless service has none.
	Addresses []netip.Addr
	Ports     []Port
	// Instances are read for a headless service only.
	Instances []Instance
}

// Port is one port of a service. A port with no name has no SRV record.
type Port struct {
	Name string
	// Protocol is TCP, UDP or SCTP, in either case.
	Protocol string
	// Number is the port a client connects to: the service's port, or for a
	// headless service the instances' port.
	Number uint16
}

// Instance is one instance behind a headless service.
type Instance struct {
	// Hostname is the instance's name within the service, always set.
	Hostname  string
	Addresses []netip.Addr
	// Ready is false for an instance that must have no record.
	Ready bool
}

// Record is one DNS record. Name is absolute, with the trailing dot, and Value
// is the record data in presentation form (a TXT value without its quotes).
type Record struct {
	Name  string
	Type  string
	TTL   time.Duration
	Value string
}

// ZoneRecords returns the records a cluster zone has whatever its services:
// the schema version of its names.
func ZoneRecords(zone string) ([]Record, error) {
	zone, err := parseZone(zone)
	if err != nil {
		return nil, err
	}
	var set recordSet
	set.add("dns-version."+zone, "TXT", dnsSpecVersion)
	return set.finish()
}

// ServiceRecords returns the records of one service in the cluster zone and in
// the reverse tree, sorted and without repeats. A service with no address, or
// with no ready instance when headless, has none. The zone is a domain name in
// lower case, with or without the trailing dot. An input that cannot be part of
// a record is refused with *InvalidNameError.
func ServiceRecords(zone string, svc Service) ([]Record, error) {
	zone, err := parseZone(zone)
	if err != nil {
		return nil, err
	}
	if err := checkLabel("namespace", svc.Namespace, maxLabel); err != nil {
		return nil, err
	}
	if err := checkLabel("service", svc.Name, maxLabel); err != nil {
		return nil, err
	}
	for _, p := range svc.Ports {
		if err := p.check(); err != nil {
			return nil, err
		}
	}

	name := svc.Name + "." + svc.Namespace + ".svc." + zone
	var set recordSet
	switch svc.Kind {
	case KindCluster, kindLoadBalancer:
		if err := checkAddresses(svc.Addresses); err != nil {
			return nil, err
		}
		set.addTarget(name, name, svc.Addresses, svc.Ports)
	case KindHeadless:
		for _, in := range svc.Instances {
			if err := checkLabel("hostname", in.Hostname, maxLabel); err != nil {
				return nil, err
			}
			if err := checkAddresses(in.Addresses); err != nil {
				return nil, err
			}
			if !in.Ready {
				continue
			}
			host := in.Hostname + "." + name
			set.addAddresses(host, in.Addresses)
			set.addTarget(name, host, in.Addresses, svc.Ports)
		}
	default:
		return nil, &InvalidNameError{Field: "kind", Value: string(svc.Kind)}
	}
	return set.finish()
}

// recordSet collects records in any order.
type recordSet []Record

func (s *recordSet) add(name, typ, value string) {
	*s = append(*s, Record{Name: name, Type: typ, TTL: RecordTTL, Value: value})
}

func (s *recordSet) addAddresses(name string, addrs []netip.Addr) {
	for _, a := range addrs {
		a = a.Unmap()
		typ := "AAAA"
		if a.Is4() {
			typ = "A"
		}
		s.add(name, typ, a.String())
	}
}

// addTarget adds what leads from the service name to target, the name that
// holds addrs: the addresses at the service name, an SRV record per named port
// and a PTR record per address. With no address there is nothing to lead to.
func (s *recordSet) addTarget(service, target string, addrs []netip.Addr, ports []Port) {
	if len(addrs) == 0 {
		return
	}
	s.addAddresses(service, addrs)
	for _, p := range ports {
		if p.Name != "" {
			s.add("_"+p.Name+"._"+strings.ToLower(p.Protocol)+"."+service, "SRV",
				fmt.Sprintf("%s %d %s", srvPreference, p.Number, target))
		}
	}
	for _, a := range addrs {
		s.add(reverseName(a.Unmap()), "PTR", target)
	}
}

// finish checks the length of every name and returns the records sorted, each
// one once.
func (s recordSet) finish() ([]Record, error) {
	for _, r := range s {
		if len(r.Name)-1 > maxName {
			return nil, &InvalidNameError{Field: "record name", Value: r.Name}
		}
	}
	slices.SortFunc(s, func(a, b Record) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Value, b.Value))
	})
	return slices.Compact(s), nil
}

// reverseName returns the name of a's PTR record.
func reverseName(a netip.Addr) string {
	raw := a.AsSlice()
	slices.Reverse(raw)
	var b strings.Builder
	for _, o := range raw {
		if a.Is4() {
			fmt.Fprintf(&b, "%d.", o)
		} else {
			fmt.Fprintf(&b, "%x.%x.", o&0xf, o>>4)
		}
	}
	if a.Is4() {
		return b.String() + "in-addr.arpa."
	}
	return b.String() + "ip6.arpa."
}

// parseZone returns zone with its trailing dot.
func parseZone(zone string) (string, error) {
	name := strings.TrimSuffix(zone, ".")
	if len(name) > maxName {
		return "", &InvalidNameError{Field: "zone", Value: zone}
	}
	for _, label := range strings.Split(name, ".") {
		if !isLabel(label, maxLabel) {
			return "", &InvalidNameError{Field: "zone", Value: zone}
		}
	}
	return name + ".", nil
}

func (p Port) check() error {
	if p.Name != "" {
		// The label in the zone is "_" and the name.
		if err := checkLabel("port", p.Name, maxLabel-1); err != nil {
			return err
		}
	}
	switch strings.ToLower(p.Protocol) {
	case "tcp", "udp", "sctp":
	default:
		return &InvalidNameError{Field: "protocol", Value: p.Protocol}
	}
	if p.Number == 0 {
		return &InvalidNameError{Field: "port number", Value: strconv.Itoa(int(p.Number))}
	}
	return nil
}

func checkAddresses(addrs []netip.Addr) error {
	for _, a := range addrs {
		if !a.IsValid() || a.Zone() != "" {
			return &InvalidNameError{Field: "address", Value: a.String()}
		}
	}
	return nil
}

func checkLabel(field, value string, limit int) error {
	if !isLabel(value, limit) {
		return &InvalidNameError{Field: field, Value: value}
	}
	return nil
}

// isLabel reports whether s is a DNS label as Kubernetes names use it (RFC
// 1123, in lower case) of at most limit characters.
func isLabel(s string, limit int) bool {
	if s == "" || len(s) > limit || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
