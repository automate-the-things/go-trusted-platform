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

package kube

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// conformanceVerb is the verb group of SPEC row kubernetes-conformance, the
// only one that may speak of a conformance run.
const conformanceVerb = "conformance"

// conformanceClaim matches the words the API-compatible front is never
// described with: it is compatible.
var conformanceClaim = regexp.MustCompile(`(?i)conformant|conformance|certified`)

// helpTexts returns the texts a user can read of every command of the group,
// by command path. The verb group of kubernetes-conformance is taken out of
// the tree first, so its line in the group's own help goes with it.
func helpTexts(t *testing.T, group *cobra.Command) map[string]string {
	t.Helper()
	for _, c := range group.Commands() {
		if c.Name() == conformanceVerb {
			group.RemoveCommand(c)
		}
	}
	texts := map[string]string{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		var out bytes.Buffer
		c.SetOut(&out)
		if err := c.Help(); err != nil {
			t.Fatalf("%s: render the help: %v", c.CommandPath(), err)
		}
		// Help prints Long in place of Short; Short is read in the
		// parent's list.
		texts[c.CommandPath()] = c.Short + "\n" + out.String()
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(group)
	return texts
}

// errorTexts returns the string literals of every error the source of the
// package in dir makes, by position: the arguments of errors.New and
// fmt.Errorf, and the bodies of the Error methods. A name in one of them
// stands for the literals of the constants and variables the package declares
// under it, in any file and any scope. It reads the source, so the files of
// both tag states are covered in either.
func errorTexts(t *testing.T, dir string) map[string]string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}

	declared := map[string][]ast.Expr{}
	for _, file := range files {
		addDeclaredValues(declared, file)
	}
	texts := map[string]string{}
	resolved := map[string]bool{}
	var collect func(n ast.Node)
	collect = func(n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				// The selected name is a field's, a method's or another
				// package's, not one declared here.
				collect(n.X)
				return false
			case *ast.Ident:
				if !resolved[n.Name] {
					resolved[n.Name] = true
					for _, value := range declared[n.Name] {
						collect(value)
					}
				}
			case *ast.BasicLit:
				if n.Kind != token.STRING {
					return true
				}
				text, err := strconv.Unquote(n.Value)
				if err != nil {
					t.Fatalf("%s: %v", fset.Position(n.Pos()), err)
				}
				texts[fset.Position(n.Pos()).String()] = text
			}
			return true
		})
	}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				if n.Recv != nil && n.Name.Name == "Error" && n.Body != nil {
					collect(n.Body)
				}
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := sel.X.(*ast.Ident)
				if ok && (pkg.Name == "errors" && sel.Sel.Name == "New" || pkg.Name == "fmt" && sel.Sel.Name == "Errorf") {
					for _, arg := range n.Args {
						collect(arg)
					}
				}
			}
			return true
		})
	}
	return texts
}

// addDeclaredValues adds to declared, by name, the value expressions of every
// constant and variable declaration of the file. A name may have several: the
// files of the two tag states may each declare it.
func addDeclaredValues(declared map[string][]ast.Expr, file *ast.File) {
	ast.Inspect(file, func(n ast.Node) bool {
		decl, ok := n.(*ast.GenDecl)
		if !ok {
			return true
		}
		var values []ast.Expr
		for _, spec := range decl.Specs {
			spec, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			// A constant with no value repeats the one before it.
			if len(spec.Values) > 0 || decl.Tok != token.CONST {
				values = spec.Values
			}
			for i, name := range spec.Names {
				switch {
				case i < len(values):
					declared[name.Name] = append(declared[name.Name], values[i])
				case len(values) == 1:
					// One call gives every name its value.
					declared[name.Name] = append(declared[name.Name], values[0])
				}
			}
		}
		return true
	})
}

// The API-compatible front is described as compatible, never as conformant:
// no help and no error of the group says otherwise, in either tag state.
func TestAPIFrontIsNeverCalledConformant(t *testing.T) {
	t.Run("help", func(t *testing.T) {
		for path, text := range helpTexts(t, NewCommand()) {
			if word := conformanceClaim.FindString(text); word != "" {
				t.Errorf("the help of %q says %q; only the verb group of kubernetes-conformance may:\n%s", path, word, text)
			}
		}
	})

	t.Run("errors", func(t *testing.T) {
		texts := errorTexts(t, ".")
		var all strings.Builder
		for pos, text := range texts {
			all.WriteString(text + "\n")
			if word := conformanceClaim.FindString(text); word != "" {
				t.Errorf("%s: an error says %q: %q", pos, word, text)
			}
		}
		// One text of a sentinel, of an Error method and of a file behind
		// the tag: the scan reaches all three.
		for _, want := range []string{"is not built into this binary", "which has not shipped", "object(s) are %s or worse"} {
			if !strings.Contains(all.String(), want) {
				t.Errorf("the scan of the package's errors did not find %q", want)
			}
		}
	})

	t.Run("a claim in a named message is found", func(t *testing.T) {
		dir := t.TempDir()
		for name, source := range map[string]string{
			"messages.go": `package p

const message = "The API front is certified"

const (
	prefix = "The front: " + detail
	detail = "a conformant API"
)

var format = "%s is certified Kubernetes"

const unused = "certified, in no error"
`,
			"errors.go": `package p

import (
	"errors"
	"fmt"
)

type refusal struct{ unused string }

func (r refusal) Error() string { return prefix + r.unused }

var errFront = errors.New(message)

func check() error {
	const local = "conformance passed"
	if errFront != nil {
		return errors.New(local)
	}
	return fmt.Errorf(format, "it")
}
`,
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var claims []string
		for _, text := range errorTexts(t, dir) {
			if conformanceClaim.MatchString(text) {
				claims = append(claims, text)
			}
		}
		slices.Sort(claims)
		want := []string{"%s is certified Kubernetes", "The API front is certified", "a conformant API", "conformance passed"}
		if !slices.Equal(claims, want) {
			t.Errorf("claims found in %q, want %q", claims, want)
		}
	})

	t.Run("a claim is found and the conformance group is exempt", func(t *testing.T) {
		group := &cobra.Command{Use: "kube", Short: "Kubernetes"}
		api := &cobra.Command{Use: "api", Short: "The API front"}
		noop := func(*cobra.Command, []string) {}
		api.AddCommand(&cobra.Command{Use: "serve", Short: "Serve", Long: "Serve the certified API.", Run: noop})
		run := &cobra.Command{Use: conformanceVerb, Short: "The conformance run"}
		run.AddCommand(&cobra.Command{Use: "start", Short: "Start a conformance run", Run: noop})
		group.AddCommand(api, run)

		var claims []string
		for path, text := range helpTexts(t, group) {
			if conformanceClaim.MatchString(text) {
				claims = append(claims, path)
			}
		}
		if len(claims) != 1 || claims[0] != "kube api serve" {
			t.Errorf("claims found in %q, want only %q", claims, "kube api serve")
		}
	})
}
