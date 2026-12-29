// Copyright (c) 2026 Automate The Things, LLC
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

package publicnames

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRenderAndParse_RoundTrip(t *testing.T) {
	entries := []Entry{
		{Name: "b.key", Type: "list of string", Default: `"a b"`},
		{Name: "a.key"},
		{Name: "c.key", Type: "secret string"},
	}
	text, err := Render(KindConfigKeys, entries)
	require.NoError(t, err)
	require.Contains(t, text, RewriteCommand)
	require.Equal(t, []Entry{entries[1], entries[0], entries[2]}, Parse(text), "sorted by name, nothing lost")
}

func TestRender_RefusesANameTheFileCannotCarry(t *testing.T) {
	for name, entries := range map[string][]Entry{
		"twice":   {{Name: "x"}, {Name: "x", Type: "int"}},
		"empty":   {{Type: "int"}},
		"space":   {{Name: "x y"}},
		"comment": {{Name: "#x"}},
		"newline": {{Name: "x", Default: "a\nb"}},
	} {
		_, err := Render(KindConfigKeys, entries)
		require.Error(t, err, name)
	}
}

func TestCompare_NamesEachDifference(t *testing.T) {
	file := []Entry{{Name: "gone", Type: "int"}, {Name: "kept", Type: "int"}, {Name: "typed", Type: "int"}, {Name: "tuned", Type: "int", Default: "1"}}
	code := []Entry{{Name: "kept", Type: "int"}, {Name: "new", Type: "bool"}, {Name: "typed", Type: "string"}, {Name: "tuned", Type: "int", Default: "2"}}
	d := Compare(file, code)
	require.Equal(t, []string{"gone int"}, d.Removed)
	require.Equal(t, []string{`typed: was "int", is "string"`}, d.Changed)
	require.Equal(t, []string{"new bool"}, d.Added)
	require.Equal(t, []string{"tuned: was 1, is 2"}, d.Defaults)
	require.True(t, d.Refused())
	for _, want := range []string{"removed: gone", "changed: typed", "added: new", "release notes): tuned"} {
		require.Contains(t, d.String(), want)
	}
	require.True(t, Compare(file, file).Empty())
}

type embedded struct {
	Shared string `mapstructure:"shared"`
}

type node struct {
	Name     string  `mapstructure:"name"`
	Children []*node `mapstructure:"children"`
}

type sample struct {
	embedded `mapstructure:",squash"`
	Untagged int
	Wait     time.Duration        `mapstructure:"wait"`
	Address  net.IP               `mapstructure:"address"`
	Names    []string             `mapstructure:"names"`
	Labels   map[string]string    `mapstructure:"labels"`
	Nodes    []node               `mapstructure:"nodes"`
	ByName   map[string]*embedded `mapstructure:"by-name"`
	Pointer  *embedded            `mapstructure:"pointer"`
	Hidden   string               `mapstructure:"hidden" secret:"true"`
	Password string               `mapstructure:"password"`
	Extra    map[string]any       `mapstructure:",remain"`
	Service  interface{ Close() } `mapstructure:"service"`
	Runtime  string               `mapstructure:"-"`
	private  string
}

func TestConfigKeys_EveryShape(t *testing.T) {
	hidden := strings.Repeat("h", 8)
	got := ConfigKeys(TagMapstructure, "top", &sample{
		embedded: embedded{Shared: "s"},
		Wait:     time.Minute,
		Hidden:   hidden,
		Password: hidden,
		private:  "p",
	})
	want := []Entry{
		{Name: "top.shared", Type: "string", Default: `"s"`},
		{Name: "top.untagged", Type: "int"},
		{Name: "top.wait", Type: "duration", Default: "1m0s"},
		{Name: "top.address", Type: "text"},
		{Name: "top.names", Type: "list of string"},
		{Name: "top.labels", Type: "map of string"},
		{Name: "top.nodes[].name", Type: "string"},
		{Name: "top.nodes[].children[]", Type: "object (repeats node)"},
		{Name: "top.by-name.<key>.shared", Type: "string"},
		{Name: "top.pointer.shared", Type: "string"},
		{Name: "top.hidden", Type: "secret string", Default: secretDefault},
		{Name: "top.password", Type: "string", Default: secretDefault},
		{Name: "top.<key>", Type: "any"},
	}
	require.Equal(t, want, got)
	for _, e := range got {
		require.NotContains(t, e.String(), hidden, "a secret's value never enters the file")
	}
}

func TestConfigKeys_DefaultsOfTheFirstListElement(t *testing.T) {
	got := ConfigKeys(TagMapstructure, "", struct {
		Items []*embedded `mapstructure:"items"`
	}{Items: []*embedded{{Shared: "s"}}})
	require.Equal(t, []Entry{{Name: "items[].shared", Type: "string", Default: `"s"`}}, got)
}
