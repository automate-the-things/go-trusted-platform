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
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The p2p-legacy-removal row (docs/p2p/ownership.md section 6) took out the
// unwired libp2p code, its platform_p2p build tag and the WITH_P2P make
// switch. Peer-to-peer networking belongs to go-quicbaas; these checks keep
// the old stack from coming back here.
var (
	// p2pLegacyModule is a libp2p-family module path in go.mod or an import.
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
				if strings.Contains(trimmed, `"`) && p2pLegacyModule.MatchString(trimmed) &&
					!strings.HasPrefix(trimmed, "//") {
					findings = append(findings, at+": libp2p import "+trimmed)
				}
			}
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
		"pkg/b/b.go":    "// Package b once used github.com/libp2p/go-libp2p.\npackage b\n",
		"sdk/go/go.mod": "module y\n\nrequire github.com/multiformats/go-multiaddr v0.13.0\n",
	}
	require.Equal(t, []string{
		"Makefile:2: WITH_P2P make switch",
		"go.mod:4: libp2p module github.com/libp2p/go-libp2p v0.36.0",
		"pkg/a/a.go:1: platform_p2p build tag",
		`pkg/a/a.go:7: libp2p import dht "github.com/libp2p/go-libp2p-kad-dht"`,
		"sdk/go/go.mod:3: libp2p module require github.com/multiformats/go-multiaddr v0.13.0",
	}, p2pLegacyFindings(files), "a comment naming libp2p is not an import")
}

// TestNoP2PLegacyStack walks the repository's Go modules, Go sources and the
// Makefile and fails on any libp2p module or import, any platform_p2p build
// tag and any WITH_P2P make switch.
func TestNoP2PLegacyStack(t *testing.T) {
	root := repoRoot(t)
	self := filepath.Join("pkg", "arch", "p2plegacy_test.go")
	files := map[string]string{}
	for _, name := range []string{"go.mod", "Makefile"} {
		data, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err)
		files[name] = string(data)
	}
	for _, top := range []string{"cmd", "internal", "pkg", "sdk", "test", "tools"} {
		dir := filepath.Join(root, top)
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case "node_modules", "vendor", "testdata", ".git":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") && d.Name() != "go.mod" {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil || rel == self {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files[filepath.ToSlash(rel)] = string(data)
			return nil
		})
		require.NoError(t, err)
	}
	require.Greater(t, len(files), 100, "the walk must reach the repository's Go sources")
	require.Empty(t, p2pLegacyFindings(files),
		"the libp2p stack was removed by p2p-legacy-removal (docs/p2p/ownership.md "+
			"section 6); peer-to-peer networking is go-quicbaas's. Remove these:")
}
