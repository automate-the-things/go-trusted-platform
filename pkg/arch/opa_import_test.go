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
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// opaModule is the OPA runtime's module path.
const opaModule = "github.com/open-policy-agent/opa"

// opaEnginePackage is the one package that may import the OPA runtime.
const opaEnginePackage = "pkg/policy/opa"

// TestOPARuntime_ImportedOnlyByPolicyOPA: the platform has one
// engine. Only pkg/policy/opa imports the OPA runtime; every other package
// reaches OPA through opa.PolicyEngine.
func TestOPARuntime_ImportedOnlyByPolicyOPA(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	fset := token.NewFileSet()
	var offenders []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch name := d.Name(); {
			case path == root:
				return nil
			case name == "vendor", name == "node_modules", name == "testdata", strings.HasPrefix(name, "."):
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		importsOPA := false
		for _, spec := range file.Imports {
			p, _ := strconv.Unquote(spec.Path.Value)
			if p == opaModule || strings.HasPrefix(p, opaModule+"/") {
				importsOPA = true
				break
			}
		}
		if !importsOPA {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if filepath.ToSlash(filepath.Dir(rel)) != opaEnginePackage {
			offenders = append(offenders, rel+": imports the OPA runtime outside "+opaEnginePackage)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	for _, o := range offenders {
		t.Error(o)
	}
}
