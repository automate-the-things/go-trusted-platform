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
	"path/filepath"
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

// TestVirtualHost_RelativeHomeFallsBackToTheIndex: the home of a listener may
// be relative to the working directory, as the default one is.
func TestVirtualHost_RelativeHomeFallsBackToTheIndex(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFiles(t, "public_html", map[string]string{
		"site/index.html":                         "site",
		"site/devices/__placeholder__/index.html": "site device",
	})
	server := newFullListener(t, &v1.Config{
		Name: "internal", Port: 9080, TLSPort: 9443, Home: "public_html", Index: "index.html",
		VirtualHosts: &[]v1.VirtualHost{{Hosts: []string{"site.example.com"}, Home: "site"}},
	})

	for path, want := range map[string]string{"/no/such/page": "site", "/devices/7": "site device"} {
		answer := get(server.router, "site.example.com", path)
		assert.Equal(t, http.StatusOK, answer.Code, path)
		assert.Equal(t, want, answer.Body.String(), path)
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

	var refused *ErrVirtualHostHome
	server, err := NewWebServerV1(context.Background(), false, newTestLogger(), &fakeTLSCA964{}, nil,
		config(v1.VirtualHost{Hosts: []string{"site.example.com"}}), jwtRegistry964{}, nil)
	require.ErrorAs(t, err, &refused, "the server starts with a virtual host that has no home of its own")
	assert.Nil(t, server)
	assert.Equal(t, "site.example.com", refused.Host)
}

// TestVirtualHost_StaysInItsDirectory: neither a rewrite target with `..` nor
// a link reaches a file outside the directory of the virtual host.
func TestVirtualHost_StaysInItsDirectory(t *testing.T) {
	const outside = "outside the site"
	home := t.TempDir()
	writeFiles(t, home, map[string]string{
		"outside.txt":       outside,
		"other/index.html":  outside,
		"site/index.html":   "site",
		"site/a/page.txt":   "site page",
		"site/linked/x.txt": "site",
	})
	site := filepath.Join(home, "site")
	for link, target := range map[string]string{
		"relative.txt":      filepath.Join("..", "outside.txt"),
		"absolute.txt":      filepath.Join(home, "outside.txt"),
		"other":             filepath.Join("..", "other"),
		"linked/index.html": filepath.Join("..", "..", "outside.txt"),
		"__placeholder__":   filepath.Join("..", "other"),
		"inside.txt":        filepath.Join("a", "page.txt"),
	} {
		require.NoError(t, os.Symlink(target, filepath.Join(site, link)))
	}
	vhosts := []v1.VirtualHost{{
		Hosts: []string{"site.example.com"}, Home: "site",
		RewriteRules: []*v1.RewriteRule{
			{Pattern: "^/escape$", Target: "/../outside.txt"},
			{Pattern: "^/escape-below$", Target: "a/../../outside.txt"},
			{Pattern: "^/stays$", Target: "/a/../a/page.txt"},
		},
	}}
	server := newFullListener(t, &v1.Config{
		Name: "internal", Port: 9080, TLSPort: 9443, Home: home, Index: "index.html", VirtualHosts: &vhosts,
	})

	for _, path := range []string{
		"/relative.txt", "/absolute.txt", "/other/", "/other/index.html", "/linked/", "/escape", "/escape-below",
	} {
		assertUnknownPath(t, get(server.router, "site.example.com", path), path)
	}
	for _, path := range []string{"/../outside.txt", "/%2e%2e/outside.txt", "/..%2foutside.txt", "/some-id"} {
		assert.NotContains(t, get(server.router, "site.example.com", path).Body.String(), outside, path)
	}
	for _, path := range []string{"/inside.txt", "/stays"} {
		assert.Equal(t, "site page", get(server.router, "site.example.com", path).Body.String(), path)
	}
}
