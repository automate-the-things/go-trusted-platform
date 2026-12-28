// Copyright (c) 2026 Jeremy Hahn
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

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// rawSBOM is the shape syft writes for a Go binary.
const rawSBOM = `{
 "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
 "serialNumber": "urn:uuid:SERIAL",
 "metadata": {"timestamp": "2001-01-01T00:00:00Z", "component": {"type": "file", "name": "x"}},
 "components": [
  {"type": "library", "name": "github.com/jeremyhahn/go-trusted-platform", "version": "UNKNOWN"},
  {"type": "library", "name": "github.com/jeremyhahn/go-trusted-platform/sdk/go", "version": "UNKNOWN"},
  {"type": "library", "name": "github.com/spf13/cobra", "version": "v1.10.2", "licenses": [{"license": {"id": "Apache-2.0"}}]},
  {"type": "file", "name": "/platformd"}
 ]}`

func write(t *testing.T, path, body string) string {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

// finishFile runs finish on raw for the asset "tool" in a new directory.
func finishFile(t *testing.T, raw string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	in := write(t, filepath.Join(t.TempDir(), "raw.json"), raw)
	asset := write(t, filepath.Join(dir, "tool"), "binary")
	return dir, run([]string{"finish", "-in", in, "-out", asset + sbomSuffix, "-name", "tool",
		"-version", "1.2.3-alpha", "-time", "1700000000", "-file", asset})
}

func TestFinishBindsTheSBOMToItsArtifact(t *testing.T) {
	dir, err := finishFile(t, rawSBOM)
	require.NoError(t, err)
	doc, err := readSBOM(filepath.Join(dir, "tool"+sbomSuffix), "tool")
	require.NoError(t, err)
	require.NotContains(t, doc, "serialNumber")
	meta := object(doc["metadata"])
	require.Equal(t, "2023-11-14T22:13:20Z", meta["timestamp"])
	require.Equal(t, map[string]any{
		"type": "file", "name": "tool", "version": "1.2.3-alpha",
		"hashes": []any{map[string]any{"alg": "SHA-256", "content": "9a3a45d01531a20e89ac6ae10b0b0beb0492acd7216a368aa062d1a5fecaf9cd"}},
	}, meta["component"])
	comps := list(doc["components"])
	for _, i := range []int{0, 1} {
		require.Equal(t, "v1.2.3-alpha", object(comps[i])["version"])
		require.Equal(t, []any{map[string]any{"expression": projectLicence}}, object(comps[i])["licenses"])
	}
	require.Equal(t, "v1.10.2", object(comps[2])["version"], "a dependency keeps its own version")

	again, err := finishFile(t, strings.NewReplacer("SERIAL", "other", "2001-01-01", "2002-02-02").Replace(rawSBOM))
	require.NoError(t, err)
	first, err := os.ReadFile(filepath.Join(dir, "tool"+sbomSuffix))
	require.NoError(t, err)
	second, err := os.ReadFile(filepath.Join(again, "tool"+sbomSuffix))
	require.NoError(t, err)
	require.Equal(t, string(first), string(second), "two runs of syft give one SBOM")

	require.NoError(t, run([]string{"check", "-version", "1.2.3-alpha", "-dir", dir, "tool"}))
	require.ErrorContains(t, run([]string{"check", "-version", "1.2.4", "-dir", dir, "tool"}), "not 1.2.4")
	write(t, filepath.Join(dir, "tool"), "another binary")
	require.ErrorContains(t, run([]string{"check", "-version", "1.2.3-alpha", "-dir", dir, "tool"}), "SHA-256")
	require.ErrorIs(t, run([]string{"check", "-version", "1.2.3-alpha", "-dir", dir, "absent"}), os.ErrNotExist)
}

func TestFinishRefusesAnIncompleteSBOM(t *testing.T) {
	for name, c := range map[string]struct{ old, new, want string }{
		"another format":        {`"CycloneDX"`, `"SPDX"`, "is not CycloneDX JSON"},
		"no version":            {`"v1.10.2"`, `"UNKNOWN"`, "cobra without a version"},
		"no licence":            {`"id": "Apache-2.0"`, `"id": ""`, "cobra without a licence"},
		"no name":               {`"github.com/spf13/cobra"`, `""`, "without a name"},
		"no package":            {`"library"`, `"file"`, "lists no package"},
		"text that is not JSON": {rawSBOM, "oops", "decode the SBOM"},
		"a JSON null":           {rawSBOM, "null", "is not CycloneDX JSON"},
		"an empty file":         {rawSBOM, "", "decode the SBOM"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, err := finishFile(t, strings.ReplaceAll(rawSBOM, c.old, c.new))
			require.ErrorContains(t, err, c.want)
			require.NoFileExists(t, filepath.Join(dir, "tool"+sbomSuffix))
		})
	}
}

func TestFinishOfAnImage(t *testing.T) {
	dir := t.TempDir()
	in := write(t, filepath.Join(dir, "raw.json"), rawSBOM)
	out := filepath.Join(dir, "image.cdx.json")
	args := func(digest string) []string {
		return []string{"finish", "-in", in, "-out", out, "-name", "image", "-version", "1.2.3", "-time", "1", "-digest", digest}
	}
	require.ErrorIs(t, run(args("sha256:abc")), errDigest)
	require.NoFileExists(t, out)
	sum := strings.Repeat("ab", 32)
	require.NoError(t, run(args("sha256:"+sum)))
	doc, err := readSBOM(out, "image")
	require.NoError(t, err)
	require.NoError(t, check(doc, artifact{name: "image", version: "1.2.3", sha256: sum}))
	require.Equal(t, unknownVersion, object(list(doc["components"])[0])["version"], "an image's packages are listed as found")
}

func TestRunRefusesAnIncompleteCommand(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"sign"},
		{"check", "-version", "1.2.3", "-dir", "."},
		{"check", "-dir", ".", "tool"},
		{"finish", "-in", "a", "-out", "b", "-name", "c", "-version", "1", "-time", "1"},
		{"finish", "-in", "a", "-out", "b", "-name", "c", "-version", "1", "-time", "1", "-file", "f", "-digest", "d"},
		{"finish", "-in", "a", "-out", "b", "-name", "c", "-version", "1", "-file", "f"},
	} {
		require.ErrorIs(t, run(args), errUsage, "%q", args)
	}
}
