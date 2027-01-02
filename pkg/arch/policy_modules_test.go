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

package arch_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// policyModuleDir is the directory pkg/policy/opa embeds its modules from.
const policyModuleDir = opaEnginePackage + "/policies"

// referenceValueWords are the words that make a name the name of a measurement
// or of the value one is compared with. A policy module uses no such name.
var referenceValueWords = map[string]bool{
	"baseline": true, "baselines": true,
	"golden":      true,
	"launch":      true,
	"measurement": true, "measurements": true,
	"mrenclave": true, "mrsigner": true, "mrtd": true,
	"reference": true, "references": true,
	"rtmr": true, "rtmrs": true, "rtmr0": true, "rtmr1": true, "rtmr2": true, "rtmr3": true,
}

// registerIndexNames are the names with "pcr" in them that stand for the index
// of a register, never for what it holds. Every other name with "pcr" in it is
// taken for register values.
var registerIndexNames = map[string]bool{
	"pcr":                    true,
	"pcr_selection":          true,
	"required_pcrs":          true,
	"required_pcrs_included": true,
	"valid_pcr_selection":    true,
}

var (
	regoName = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	// regoKey is a text that can be a key of an object: data["golden_pcrs"]
	// and object.get(data, "golden_pcrs", {}) read what data.golden_pcrs reads.
	regoKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
	// digestLiteral is a digest of 20 bytes or more in hexadecimal, or of 32
	// bytes or more in base64.
	digestLiteral = regexp.MustCompile(`^(?:[A-Za-z0-9]+[:-])?(?:[0-9A-Fa-f]{40,}|[A-Za-z0-9+/_-]{43,}={0,2})$`)
)

// TestPolicyModules_HoldNoReferenceValue: go-xkms's Verifier is the one place
// that holds reference values and compares measurements with them. No module the
// policy engine ships holds one, reads one, or reads the measurement to compare.
// The modules are found by listing the directory, so a new one is covered.
func TestPolicyModules_HoldNoReferenceValue(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	modules := 0
	err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(policyModuleDir)), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".rego" {
			return nil
		}
		modules++
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, finding := range referenceValuesIn(string(source)) {
			t.Errorf("%s:%s; the Verifier compares measurements, the module takes its result", filepath.ToSlash(rel), finding)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", policyModuleDir, err)
	}
	if modules == 0 {
		t.Fatalf("%s holds no policy module", policyModuleDir)
	}
}

// TestPolicyModules_ReferenceValueIsFound pins what the scan above refuses and
// what it leaves alone.
func TestPolicyModules_ReferenceValueIsFound(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("ab", 32)
	cases := map[string]struct {
		source string
		found  bool
	}{
		"data field":                      {`golden := data.golden_pcrs`, true},
		"data key":                        {`x := data["golden_pcrs"]`, true},
		"data key in a raw text":          {"x := data[`golden_pcrs`]", true},
		"data read by a function":         {`x := object.get(data, "expected_launch_digest", "")`, true},
		"data imported":                   {`import data.reference_values as v`, true},
		"register values":                 {`input.pcr_values["7"] == x`, true},
		"registers under another name":    {`data.allowed_pcrs[i] == x`, true},
		"measurement":                     {`input.runtime_measurement == x`, true},
		"upper case":                      {`input.MRTD == x`, true},
		"digest in hexadecimal":           {`input.value == "` + digest + `"`, true},
		"digest with its algorithm":       {`input.value == "sha256:` + digest + `"`, true},
		"digest after a hash in a text":   {`x := "#"; y := "` + digest + `"`, true},
		"digest after an escaped quote":   {`x := "\""; y := "` + digest + `"`, true},
		"comment":                         {`# data.golden_pcrs holds "` + digest + `"`, false},
		"words of a message":              {`msg := "the measurement differs from the golden reference"`, false},
		"index of a register":             {`some pcr in data.required_pcrs; not pcr in input.pcr_selection`, false},
		"result of the Verifier":          {`input.verifier_result.verified == true`, false},
		"lowest firmware version":         {`data.firmware_requirements.min_version`, false},
		"digest of an image, not a value": {`not input.image_digest`, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := referenceValuesIn(c.source); (len(got) > 0) != c.found {
				t.Errorf("referenceValuesIn(%q) = %v, want found %v", c.source, got, c.found)
			}
		})
	}
}

// referenceValuesIn returns, as "line: text", each place of a module that names
// a measurement or a reference value, or writes a digest out.
func referenceValuesIn(source string) []string {
	var findings []string
	for i, line := range strings.Split(source, "\n") {
		code, texts := splitRegoLine(line)
		names := regoName.FindAllString(code, -1)
		for _, text := range texts {
			if digestLiteral.MatchString(text) {
				findings = append(findings, fmt.Sprintf("%d: writes out the digest %q", i+1, text))
			} else if regoKey.MatchString(text) {
				names = append(names, text)
			}
		}
		for _, name := range names {
			if namesReferenceValue(name) {
				findings = append(findings, fmt.Sprintf("%d: uses %q", i+1, name))
			}
		}
	}
	return findings
}

// namesReferenceValue reports whether a name is one of a measurement or of a
// value to compare one with.
func namesReferenceValue(name string) bool {
	name = strings.ToLower(name)
	if registerIndexNames[name] {
		return false
	}
	if strings.Contains(name, "pcr") {
		return true
	}
	for _, word := range strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' }) {
		if referenceValueWords[word] {
			return true
		}
	}
	return false
}

// splitRegoLine parts a line of Rego into its code, without the comment and
// with each text left out, and the texts in it.
func splitRegoLine(line string) (string, []string) {
	var code strings.Builder
	var texts []string
	for i := 0; i < len(line); i++ {
		switch c := line[i]; c {
		case '#':
			return code.String(), texts
		case '"', '`':
			start := i + 1
			for i = start; i < len(line) && line[i] != c; i++ {
				if c == '"' && line[i] == '\\' {
					i++
				}
			}
			texts = append(texts, line[start:min(i, len(line))])
			code.WriteByte(' ')
		default:
			code.WriteByte(c)
		}
	}
	return code.String(), texts
}
