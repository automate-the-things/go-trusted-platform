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

package commands

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"sort"
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// TestPublicNames_MatchTheFile holds the settings of gatewayd's
// configuration file. LoadServeConfig names each section itself, so the
// table below is checked against the keys that function reads.
func TestPublicNames_MatchTheFile(t *testing.T) {
	var cfg ServeConfig
	keys := map[string]any{
		"gateway":          cfg.Gateway,
		"proxy":            cfg.Proxy,
		"trust":            cfg.Trust,
		"sdn":              cfg.SDN,
		"secret-store":     cfg.Secrets,
		"control-plane":    cfg.ControlPlane,
		"metrics":          cfg.Metrics,
		"process":          cfg.Process,
		"data-dir":         cfg.DataDir,
		"platform-ca-file": cfg.PlatformCAFile,
	}
	if fields := reflect.TypeOf(cfg).NumField(); fields != len(keys) {
		t.Errorf("ServeConfig has %d fields and this test lists %d keys", fields, len(keys))
	}
	names := make([]string, 0, len(keys))
	for key := range keys {
		names = append(names, key)
	}
	sort.Strings(names)
	read := keysRead(t, "assembly.go", "LoadServeConfig")
	if !reflect.DeepEqual(names, read) {
		t.Fatalf("LoadServeConfig reads the keys %q and this test lists %q", read, names)
	}

	var entries []publicnames.Entry
	for _, key := range names {
		entries = append(entries, publicnames.ConfigKeys(publicnames.TagMapstructure, key, keys[key])...)
	}
	publicnames.MatchFile(t, publicnames.KindConfigKeys, "gatewayd", entries)
}

// keysRead returns the literal keys function fn of a file asks viper, or
// config.CheckViperSection, for.
func keysRead(t *testing.T, file, fn string) []string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, decl := range parsed.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok || f.Name.Name != fn {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			for _, arg := range call.Args {
				if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					key, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					seen[key] = true
				}
			}
			return true
		})
	}
	out := make([]string, 0, len(seen))
	for key := range seen {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}
