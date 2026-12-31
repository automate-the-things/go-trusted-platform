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

package arch

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The p2p-legacy-removal row (docs/p2p/ownership.md section 6) took out the
// unwired libp2p code, its platform_p2p build tag and the WITH_P2P make
// switch. Peer-to-peer networking belongs to go-quicbaas; these checks keep
// the old stack from coming back here.
var (
	// p2pLegacyModule is a libp2p-family module path in go.mod, or (with a
	// trailing slash appended) an unquoted import path.
	p2pLegacyModule = regexp.MustCompile(`github\.com/(libp2p|multiformats|ipfs)/`)
	// p2pLegacyTag is the removed build tag on a constraint line.
	p2pLegacyTag = regexp.MustCompile(`^//\s*(go:build|\+build)\b.*\bplatform_p2p\b`)
	// p2pLegacyMake is the removed make switch.
	p2pLegacyMake = regexp.MustCompile(`\bWITH_P2P\b`)
)

// p2pLegacyFindings returns one "path:line: reason" per return of the removed
// stack: a libp2p module in go.mod, a libp2p import or a platform_p2p
// constraint in a Go file, or WITH_P2P in the Makefile. files maps a
// slash-separated repository path to its content.
func p2pLegacyFindings(files map[string]string) []string {
	var findings []string
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		for i, line := range strings.Split(files[p], "\n") {
			at := fmt.Sprintf("%s:%d", p, i+1)
			trimmed := strings.TrimSpace(line)
			switch {
			case p == "go.mod" || strings.HasSuffix(p, "/go.mod"):
				if p2pLegacyModule.MatchString(trimmed) {
					findings = append(findings, at+": libp2p module "+trimmed)
				}
			case p == "Makefile":
				if p2pLegacyMake.MatchString(trimmed) {
					findings = append(findings, at+": WITH_P2P make switch")
				}
			case strings.HasSuffix(p, ".go"):
				if p2pLegacyTag.MatchString(trimmed) {
					findings = append(findings, at+": platform_p2p build tag")
				}
			}
		}
		if strings.HasSuffix(p, ".go") {
			findings = append(findings, p2pLegacyImports(p, files[p])...)
		}
	}
	return findings
}

// p2pLegacyImports returns one "path:line: libp2p import <module>" per
// libp2p-family import declaration of the Go source src. It reads the
// import declarations themselves (parser.ImportsOnly, strconv.Unquote), as
// the OPA architecture guard does, so a raw-string import is caught and an
// ordinary string or comment naming a module path is not. A source that
// does not parse is a finding: its imports cannot be checked.
func p2pLegacyImports(path, src string) []string {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ImportsOnly)
	if err != nil {
		return []string{fmt.Sprintf("%s: Go source does not parse, imports unchecked: %v", path, err)}
	}
	var findings []string
	for _, imp := range file.Imports {
		module, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			findings = append(findings, fmt.Sprintf("%s:%d: unreadable import %s",
				path, fset.Position(imp.Pos()).Line, imp.Path.Value))
			continue
		}
		if p2pLegacyModule.MatchString(module + "/") {
			findings = append(findings, fmt.Sprintf("%s:%d: libp2p import %s",
				path, fset.Position(imp.Pos()).Line, module))
		}
	}
	return findings
}

func TestP2PLegacyFindingsFlagsEachReturn(t *testing.T) {
	files := map[string]string{
		"go.mod":   "module x\n\nrequire (\n\tgithub.com/libp2p/go-libp2p v0.36.0\n\tgithub.com/quic-go/quic-go v0.62.0\n)\n",
		"Makefile": "BUILD_TAGS ?=\nifeq ($(WITH_P2P),1)\nendif\n",
		"pkg/a/a.go": "//go:build !platform_p2p\n\npackage a\n\nimport (\n" +
			"\t\"fmt\"\n\tdht \"github.com/libp2p/go-libp2p-kad-dht\"\n)\n",
		"pkg/b/b.go": "// Package b once used github.com/libp2p/go-libp2p.\npackage b\n\n" +
			"const old = \"github.com/libp2p/go-libp2p\"\n",
		"pkg/c/c.go":    "package c\n\nimport ma `github.com/multiformats/go-multiaddr`\n",
		"sdk/go/go.mod": "module y\n\nrequire github.com/multiformats/go-multiaddr v0.13.0\n",
	}
	require.Equal(t, []string{
		"Makefile:2: WITH_P2P make switch",
		"go.mod:4: libp2p module github.com/libp2p/go-libp2p v0.36.0",
		"pkg/a/a.go:1: platform_p2p build tag",
		"pkg/a/a.go:7: libp2p import github.com/libp2p/go-libp2p-kad-dht",
		"pkg/c/c.go:3: libp2p import github.com/multiformats/go-multiaddr",
		"sdk/go/go.mod:3: libp2p module require github.com/multiformats/go-multiaddr v0.13.0",
	}, p2pLegacyFindings(files), "a comment or a string naming libp2p is not an import; a raw-string import is")
}

// TestP2PLegacyImportsUnparsable: a Go source the parser rejects is a
// finding, not a silent pass.
func TestP2PLegacyImportsUnparsable(t *testing.T) {
	findings := p2pLegacyImports("pkg/d/d.go", "package d\n\nimport (\n")
	require.Len(t, findings, 1)
	require.Contains(t, findings[0], "pkg/d/d.go: Go source does not parse")
}

// TestNoP2PLegacyStack walks the repository's Go modules, Go sources and the
// Makefile and fails on any libp2p module or import, any platform_p2p build
// tag and any WITH_P2P make switch.
// p2pLegacySelf is this file: its patterns name the removed stack.
var p2pLegacySelf = filepath.Join("pkg", "arch", "p2plegacy_test.go")

// p2pLegacySources walks the whole tree from root, so every Go module the
// repository holds is checked, nested ones outside pkg and sdk included
// (#3232), and returns the root Makefile and every go.mod and Go source by
// slash-separated path. Skipped: fixture directories (testdata), vendored
// and installed dependencies (vendor, node_modules), hidden directories
// (.git and tool caches) and this file.
func p2pLegacySources(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			switch name := d.Name(); {
			case name == "node_modules", name == "vendor", name == "testdata", strings.HasPrefix(name, "."):
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == filepath.ToSlash(p2pLegacySelf) {
			return nil
		}
		if rel != "Makefile" && !strings.HasSuffix(rel, ".go") && d.Name() != "go.mod" {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[rel] = string(data)
		return nil
	})
	require.NoError(t, err)
	return files
}

// TestP2PLegacySourcesWalksEveryModule: the walk reaches a nested module
// outside pkg and sdk, and skips fixtures, vendored and installed
// dependencies and hidden directories.
func TestP2PLegacySourcesWalksEveryModule(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
	const libp2pMod = "module z\n\nrequire github.com/libp2p/go-libp2p v0.36.0\n"
	const libp2pImport = "package z\n\nimport \"github.com/libp2p/go-libp2p\"\n"
	write("go.mod", "module x\n")
	write("Makefile", "all:\n")
	write("kubernetes/go.mod", libp2pMod)
	write("kubernetes/reader/reader.go", "//go:build platform_p2p\n\n"+libp2pImport)
	write("pkg/a/a.go", "package a\n")
	write("pkg/a/testdata/fixture.go", libp2pImport)
	write("tools/vendor/github.com/libp2p/go-libp2p/go.mod", libp2pMod)
	write("sdk/javascript/node_modules/x/x.go", libp2pImport)
	write(".cache/mod/x.go", libp2pImport)
	write("kubernetes/README.md", "github.com/libp2p/go-libp2p\n")

	files := p2pLegacySources(t, root)
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	require.ElementsMatch(t, []string{
		"Makefile", "go.mod", "kubernetes/go.mod", "kubernetes/reader/reader.go", "pkg/a/a.go",
	}, paths)
	require.Equal(t, []string{
		"kubernetes/go.mod:3: libp2p module require github.com/libp2p/go-libp2p v0.36.0",
		"kubernetes/reader/reader.go:1: platform_p2p build tag",
		"kubernetes/reader/reader.go:5: libp2p import github.com/libp2p/go-libp2p",
	}, p2pLegacyFindings(files))
}

func TestNoP2PLegacyStack(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	files := p2pLegacySources(t, root)
	require.Greater(t, len(files), 100, "the walk must reach the repository's Go sources")
	require.Contains(t, files, "kubernetes/go.mod", "the walk must reach the nested modules outside pkg and sdk")
	require.Empty(t, p2pLegacyFindings(files),
		"the libp2p stack was removed by p2p-legacy-removal (docs/p2p/ownership.md "+
			"section 6); peer-to-peer networking is go-quicbaas's. Remove these:")
}
