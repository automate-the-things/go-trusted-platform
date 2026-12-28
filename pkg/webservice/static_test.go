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

package webservice

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// TestVirtualHost_OwnDirectoryIsServedInBothBuilds runs in both builds and
// expects the same answers: the pages of the site, on its host alone.
func TestVirtualHost_OwnDirectoryIsServedInBothBuilds(t *testing.T) {
	home := t.TempDir()
	writeFiles(t, home, map[string]string{
		"index.html":            "home of the listener",
		"site/index.html":       "site",
		"site/app.js":           "site script",
		"site/_next/chunk.js":   "site chunk",
		"site/new.html":         "site rewritten",
		"site/docs/index.html":  "site docs",
		"site/swagger/own.json": "site swagger",
	})
	vhosts := []v1.VirtualHost{{
		Hosts: []string{"site.example.com"}, Home: "site",
		RewriteRules: []*v1.RewriteRule{{Pattern: "^/old$", Target: "/new.html"}},
	}}
	server := newFullListener(t, &v1.Config{
		Name: "internal", Port: 9080, TLSPort: 9443, Home: home, Index: "index.html", VirtualHosts: &vhosts,
	})

	for path, want := range map[string]string{
		"/":                 "site",
		"/app.js":           "site script",
		"/_next/chunk.js":   "site chunk",
		"/docs/":            "site docs",
		"/old":              "site rewritten",
		"/swagger/own.json": "site swagger",
		"/no/such/page":     "site",
	} {
		answer := get(server.router, "site.example.com", path)
		assert.Equal(t, http.StatusOK, answer.Code, path)
		assert.Equal(t, want, answer.Body.String(), path)
		assert.NotEqual(t, want, get(server.router, "cp.example.com", path).Body.String(), "%s on the listener's own host", path)
	}
}

// refusedHomes are homes that are no directory of a virtual host's own.
var refusedHomes = []string{
	"", ".", "/", "./", "site/..", "swagger", "/swagger", "swagger/", "./swagger", "site/../swagger", "swagger/site",
	"..", "../other", "site/../../other", "/../other",
}

// TestVirtualHost_HomeOfTheListenerIsRefused: a virtual host that would serve
// the listener's home, its documentation or a directory outside is refused
// with *ErrVirtualHostHome, and the server does not start with it.
func TestVirtualHost_HomeOfTheListenerIsRefused(t *testing.T) {
	config := func(vhost v1.VirtualHost) *v1.Config {
		return &v1.Config{
			Name: "internal", Port: 9080, TLSPort: 9443, Home: "public_html",
			VirtualHosts: &[]v1.VirtualHost{{Hosts: []string{"good.example.com"}, Home: "good"}, vhost},
		}
	}

	// The server ends the process at start, so that runs in a child.
	const child = "GTP_TEST_VIRTUAL_HOST_HOME_CHILD"
	if os.Getenv(child) != "" {
		NewWebServerV1(context.Background(), false, newTestLogger(), &fakeTLSCA964{}, nil,
			config(v1.VirtualHost{Hosts: []string{"site.example.com"}}), jwtRegistry964{}, nil)
		return
	}

	for _, home := range refusedHomes {
		var refused *ErrVirtualHostHome
		err := validateVirtualHostHomes(config(v1.VirtualHost{Hosts: []string{"site.example.com"}, Home: home}))
		require.ErrorAs(t, err, &refused, "home %q", home)
		assert.Equal(t, ErrVirtualHostHome{Listener: "internal", Host: "site.example.com", Home: home}, *refused)
		assert.Contains(t, err.Error(), "site.example.com")
	}

	for name, vhost := range map[string]v1.VirtualHost{
		"own directory":         {Hosts: []string{"site.example.com"}, Home: "site"},
		"own nested directory":  {Hosts: []string{"site.example.com"}, Home: "sites/a"},
		"leading slash":         {Hosts: []string{"site.example.com"}, Home: "/site"},
		"swagger in the name":   {Hosts: []string{"site.example.com"}, Home: "swagger-site"},
		"a proxy has no files":  {Hosts: []string{"site.example.com"}, Proxy: &v1.ProxyConfig{Backends: []string{"http://127.0.0.1:1"}}},
		"no host is not served": {Home: ""},
	} {
		assert.NoError(t, validateVirtualHostHomes(config(vhost)), name)
	}
	assert.NoError(t, validateVirtualHostHomes(&v1.Config{}))

	cmd := exec.Command(os.Args[0], "-test.run=^TestVirtualHost_HomeOfTheListenerIsRefused$")
	cmd.Env = append(os.Environ(), child+"=1")
	output, err := cmd.CombinedOutput()
	require.Error(t, err, "the server starts with a virtual host that has no home of its own")
	assert.Contains(t, string(output), "site.example.com")
}
