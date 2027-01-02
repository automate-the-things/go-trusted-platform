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

//go:build integration

// Package writerclass holds what platformd does at its start with the objects
// its configuration file declares and the API also writes: it makes the proxy
// pools, proxy routes and address pools that are missing, leaves a stored one
// as it is, and serves the file's network zones.
package writerclass

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// proxySection is a proxy: section of one pool and one route to it.
func proxySection(poolID, backendURL, routeID, host, pathPrefix string) section {
	return section{
		"pools": []section{{
			"id":       poolID,
			"backends": []section{{"url": backendURL, "weight": 3}},
		}},
		"routes": []section{{
			"id":          routeID,
			"hosts":       []string{host},
			"path-prefix": pathPrefix,
			"pool":        poolID,
			"auth":        section{"mode": "mtls"},
		}},
	}
}

// pathServices returns the services of each allow_to path of z, by zone.
func pathServices(z *platformv1.NetworkZone) map[string][]string {
	out := make(map[string][]string, len(z.GetConfig().GetAllowTo()))
	for _, p := range z.GetConfig().GetAllowTo() {
		out[p.GetZone()] = p.GetServices()
	}
	return out
}

// assertZonePolicy compares the whole policy of z: it is isolated, its port
// classes and services are those given, and it has one allow_to path, into
// itself, for the same services. msg says what a difference means.
func assertZonePolicy(t *testing.T, z *platformv1.NetworkZone, portClasses, services []string, msg string) {
	t.Helper()
	require.NotNil(t, z, msg)
	name := z.GetConfig().GetName()
	assert.Equal(t, services, z.GetConfig().GetServices(), msg)
	assert.Len(t, z.GetConfig().GetAllowTo(), 1, msg)
	assert.Equal(t, map[string][]string{name: services}, pathServices(z), msg)
	assert.True(t, z.GetConfig().GetIsolate(), msg)
	assert.Equal(t, portClasses, z.GetConfig().GetPortClasses(), msg)
}

// TestConfigFile_SectionsMakeTheirObjects starts platformd with a file that
// declares a proxy pool and a route, an address pool and a zone of the
// operator's own. The API serves each as declared, and the zone's VLAN on the
// node's bridge.
func TestConfigFile_SectionsMakeTheirObjects(t *testing.T) {
	n := startNode(t, declared{
		proxy: proxySection("made-pool", "https://127.0.0.1:18501", "made-route", "made.example.internal", "/made"),
		pools: []section{{
			"name":        "made-addresses",
			"cidr":        "192.0.2.0/24",
			"gateway":     "192.0.2.1",
			"range-start": "192.0.2.50",
			"range-end":   "192.0.2.99",
		}},
		zones: []section{{
			"name":         "lab",
			"offset":       20,
			"port_classes": []string{"hypervisor"},
			"isolate":      true,
			"services":     []string{"https"},
			"allow_to":     []section{{"zone": "lab", "services": []string{"https"}}},
		}},
	})

	pool := n.proxyPools(t)["made-pool"]
	require.NotNil(t, pool, "the start did not make the file's proxy pool")
	require.Len(t, pool.GetBackends(), 1)
	assert.Equal(t, "https://127.0.0.1:18501", pool.GetBackends()[0].GetUrl())
	assert.Equal(t, int32(3), pool.GetBackends()[0].GetWeight())

	route := n.proxyRoutes(t)["made-route"]
	require.NotNil(t, route, "the start did not make the file's proxy route")
	assert.Equal(t, []string{"made.example.internal"}, route.GetHosts())
	assert.Equal(t, "/made", route.GetPathPrefix())
	assert.Equal(t, "made-pool", route.GetPoolId())
	assert.Equal(t, "mtls", route.GetAuth().GetMode())

	addresses := n.addressPools(t)["made-addresses"]
	require.NotNil(t, addresses, "the start did not make the file's address pool")
	assert.Equal(t, "192.0.2.0/24", addresses.GetCidr())
	assert.Equal(t, "192.0.2.1", addresses.GetGateway())
	assert.Equal(t, "192.0.2.50", addresses.GetRangeStart())
	assert.Equal(t, "192.0.2.99", addresses.GetRangeEnd())

	lab := n.zones(t)["lab"]
	require.NotNil(t, lab, "the daemon does not serve the operator's own zone")
	assert.Equal(t, uint32(20), lab.GetConfig().GetOffset())
	assert.Equal(t, []string{"hypervisor"}, lab.GetConfig().GetPortClasses())
	assert.True(t, lab.GetConfig().GetIsolate())
	assert.Equal(t, []string{"https"}, lab.GetConfig().GetServices())
	assert.Equal(t, map[string][]string{"lab": {"https"}}, pathServices(lab))
	require.NotZero(t, lab.GetNumbering().GetVlan(), "the zone has no VLAN of the environment")

	bridges, err := n.sdn.ListBridges(callContext(t), &platformv1.ListBridgesRequest{})
	require.NoError(t, err)
	bridgeID := ""
	for _, b := range bridges.GetBridges() {
		if b.GetConfig().GetName() == ovsBridge {
			bridgeID = b.GetId()
		}
	}
	require.NotEmptyf(t, bridgeID, "Open vSwitch has no bridge %s: the runner makes it", ovsBridge)

	// The web service comes up after the daemon reports that it is ready, and
	// the VLANs with it.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		vlans, err := n.sdn.ListVLANs(callContext(t), &platformv1.ListVLANsRequest{BridgeId: bridgeID})
		if !assert.NoError(c, err) {
			return
		}
		names := make(map[uint32]string, len(vlans.GetVlans()))
		for _, v := range vlans.GetVlans() {
			names[v.GetConfig().GetVlanId()] = v.GetConfig().GetName()
		}
		assert.Equal(c, "lab", names[lab.GetNumbering().GetVlan()])
	}, time.Minute, pollInterval)
}

// TestConfigFile_WritesNoSecondManager changes a proxy route, a proxy pool and
// an address pool the file made, through the API, and starts platformd again
// with the same file. The daemon serves what the API wrote.
func TestConfigFile_WritesNoSecondManager(t *testing.T) {
	file := declared{
		proxy: proxySection("kept-pool", "https://127.0.0.1:18502", "kept-route", "kept.example.internal", "/file"),
		pools: []section{{"name": "kept-addresses", "cidr": "198.51.100.0/24", "gateway": "198.51.100.1"}},
	}
	first := startNode(t, file)

	route := first.proxyRoutes(t)["kept-route"]
	require.NotNil(t, route)
	require.Equal(t, "/file", route.GetPathPrefix())
	route.PathPrefix = "/api"
	route.Hosts = []string{"changed.example.internal"}
	_, err := first.proxy.UpdateRoute(callContext(t), &platformv1.UpdateProxyRouteRequest{Id: "kept-route", Route: route})
	require.NoError(t, err)

	pool := first.proxyPools(t)["kept-pool"]
	require.NotNil(t, pool)
	pool.Backends = []*platformv1.ProxyBackend{{Url: "https://127.0.0.1:18503", Weight: 7}}
	_, err = first.proxy.UpdatePool(callContext(t), &platformv1.UpdateProxyPoolRequest{Id: "kept-pool", Pool: pool})
	require.NoError(t, err)

	addresses := first.addressPools(t)["kept-addresses"]
	require.NotNil(t, addresses)
	_, err = first.gateway.UpdateIPAMPool(callContext(t), &platformv1.UpdateIPAMPoolRequest{
		Id:                        addresses.GetId(),
		Description:               "written through the API",
		DefaultLeaseDurationNanos: int64(2 * time.Hour),
	})
	require.NoError(t, err)

	first.stop(t)
	second := startNode(t, file)

	route = second.proxyRoutes(t)["kept-route"]
	require.NotNil(t, route)
	assert.Equal(t, "/api", route.GetPathPrefix(), "the restart wrote the file's route over the API's")
	assert.Equal(t, []string{"changed.example.internal"}, route.GetHosts())

	pool = second.proxyPools(t)["kept-pool"]
	require.NotNil(t, pool)
	require.Len(t, pool.GetBackends(), 1)
	assert.Equal(t, "https://127.0.0.1:18503", pool.GetBackends()[0].GetUrl(), "the restart wrote the file's pool over the API's")
	assert.Equal(t, int32(7), pool.GetBackends()[0].GetWeight())

	addresses = second.addressPools(t)["kept-addresses"]
	require.NotNil(t, addresses)
	assert.Equal(t, "198.51.100.0/24", addresses.GetCidr())
	assert.Equal(t, "written through the API", addresses.GetDescription(), "the restart wrote the file's address pool over the API's")
	assert.Equal(t, int64(2*time.Hour), addresses.GetDefaultLeaseDurationNanos())
}

// TestConfigFile_BuiltinZoneRulesAndOmission starts platformd with a file that
// changes the rules of a built-in zone and leaves an optional one out, and does
// the same to two others through the API. The daemon serves both alike. The new
// rules leave the zone's default service out, so a daemon that adds the default
// rules to them fails the test.
func TestConfigFile_BuiltinZoneRulesAndOmission(t *testing.T) {
	n := startNode(t, declared{
		zones: []section{
			{
				"name":     "storage",
				"isolate":  true,
				"services": []string{"https", "nfs"},
				"allow_to": []section{{"zone": "storage", "services": []string{"https", "nfs"}}},
			},
			{"name": "backup", "omit": true},
		},
	})

	zones := n.zones(t)
	assertZonePolicy(t, zones["storage"], []string{"hypervisor"}, []string{"https", "nfs"},
		"the zone has the file's rules, without the default ones, and keeps its identity")
	assert.NotContains(t, zones, "backup", "the daemon serves a zone the file leaves out")
	require.Contains(t, zones, "hypervisor")
	require.Contains(t, zones, "transit")

	_, err := n.sdn.UpdateNetworkZone(callContext(t), &platformv1.UpdateNetworkZoneRequest{
		Name: "hypervisor",
		Config: &platformv1.NetworkZoneConfig{
			Name:     "hypervisor",
			Isolate:  true,
			Services: []string{"https", "ssh"},
			AllowTo:  []*platformv1.NetworkZonePath{{Zone: "hypervisor", Services: []string{"https", "ssh"}}},
		},
	})
	require.NoError(t, err)
	_, err = n.sdn.DeleteNetworkZone(callContext(t), &platformv1.DeleteNetworkZoneRequest{Name: "transit"})
	require.NoError(t, err)

	zones = n.zones(t)
	assertZonePolicy(t, zones["hypervisor"], []string{"hypervisor"}, []string{"https", "ssh"},
		"the zone has the API's rules, without the default ones, and keeps its identity")
	assert.NotContains(t, zones, "transit", "the daemon serves a zone the API left out")
	assert.NotContains(t, zones, "backup", "a change through the API brought back a zone the file leaves out")
	assertZonePolicy(t, zones["storage"], []string{"hypervisor"}, []string{"https", "nfs"},
		"a change through the API undid the file's rules of another zone")
}
