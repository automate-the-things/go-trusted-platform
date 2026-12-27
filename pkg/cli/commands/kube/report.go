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

//go:build kubernetes

package kube

import (
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/kubemap"
)

// reportVersion names the shape of the assess report in JSON and YAML. Row
// public-surface-stability guards it: renaming a field or changing what it
// means is a new version.
const reportVersion = "kube-assess/v1"

// Report is what `platformctl kube assess` prints.
type Report struct {
	Version string `json:"version" yaml:"version"`
	// Summary counts the objects listed in Objects by class; an object folded
	// under its owner is not counted.
	Summary Summary `json:"summary" yaml:"summary"`
	// Objects are the objects import would create, in input order.
	Objects []ObjectResult `json:"objects" yaml:"objects"`
}

// Summary is the number of listed objects of each class.
type Summary struct {
	Native         int `json:"native" yaml:"native"`
	APIFront       int `json:"api-front" yaml:"api-front"`
	FullKubernetes int `json:"full-kubernetes" yaml:"full-kubernetes"`
	Unsupported    int `json:"unsupported" yaml:"unsupported"`
}

func (s *Summary) add(c kubemap.Class) {
	switch c {
	case kubemap.Native:
		s.Native++
	case kubemap.APIFront:
		s.APIFront++
	case kubemap.FullKubernetes:
		s.FullKubernetes++
	default:
		s.Unsupported++
	}
}

// ObjectResult is one object: its class, the worst of its findings, and
// every finding.
type ObjectResult struct {
	// Source is the file, "-" for standard input, or "cluster".
	Source     string `json:"source" yaml:"source"`
	Doc        int    `json:"doc,omitempty" yaml:"doc,omitempty"`
	APIVersion string `json:"apiVersion" yaml:"apiVersion"`
	Kind       string `json:"kind" yaml:"kind"`
	Namespace  string `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Name       string `json:"name,omitempty" yaml:"name,omitempty"`
	// Class is native, api-front, full-kubernetes or unsupported.
	Class    string    `json:"class" yaml:"class"`
	Findings []Finding `json:"findings" yaml:"findings"`
	// Owned are the objects whose chain of controller owners ends at this
	// one (a Deployment's ReplicaSets and their Pods): import creates only
	// this object, so they are listed here and not counted on their own.
	Owned []ObjectResult `json:"owned,omitempty" yaml:"owned,omitempty"`

	class kubemap.Class
}

// Finding is one kind or field with its class and why.
type Finding struct {
	// Path names the field from the document root; "kind" is the object's
	// kind itself.
	Path  string `json:"path" yaml:"path"`
	Class string `json:"class" yaml:"class"`
	// Rule is the row of the mapping table that decided it.
	Rule string `json:"rule,omitempty" yaml:"rule,omitempty"`
	// Reason is the native concept, or why the field is not native.
	Reason string `json:"reason" yaml:"reason"`
	// Note is an effect lost on import that does not change the class.
	Note string `json:"note,omitempty" yaml:"note,omitempty"`
}

// printReport prints the report: JSON and YAML carry every finding; the
// table shows, per object, the findings that decide its class (for a native
// object, its kind) and every note, then the objects it owns, then a summary.
// The summary line goes to w, the writer p was built on, and its write error
// is returned.
func printReport(p *cli.Printer, w io.Writer, format cli.OutputFormat, rep Report) error {
	if format != cli.OutputFormatTable {
		return p.Print(rep)
	}
	t := cli.NewTableData("object", "class", "field", "reason", "note")
	for _, o := range rep.Objects {
		addRows(t, o, "")
		for _, owned := range o.Owned {
			addRows(t, owned, "  owns ")
		}
	}
	if err := p.Print(t); err != nil {
		return err
	}
	s := rep.Summary
	_, err := fmt.Fprintf(w, "%d object(s): %d native, %d api-front, %d full-kubernetes, %d unsupported\n",
		len(rep.Objects), s.Native, s.APIFront, s.FullKubernetes, s.Unsupported)
	return err
}

// addRows adds an object's deciding findings and its notes to the table; the
// object and its class are named on its first row.
func addRows(t *cli.TableData, o ObjectResult, prefix string) {
	first := true
	for i, f := range o.Findings {
		deciding := f.Class == o.Class && (o.class != kubemap.Native || i == 0)
		if !deciding && f.Note == "" {
			continue
		}
		name, class := "", ""
		if first {
			name, class = prefix+tableCell(objectName(o)), o.Class
			first = false
		}
		t.AddRow(name, class, tableCell(f.Path), tableCell(f.Reason), tableCell(f.Note))
	}
	if first {
		t.AddRow(prefix+tableCell(objectName(o)), o.Class, "", "", "")
	}
}

// tableCell escapes what a terminal or the table's layout would interpret
// in a cell: control characters (tab, newline, escape sequences, C1),
// Unicode format characters (bidirectional overrides) and invalid UTF-8,
// each written as a \x or \u escape. A manifest's names and keys are
// untrusted; JSON and YAML output keep the original strings.
func tableCell(s string) string {
	clean := true
	for _, r := range s {
		if escapeRune(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i, r := range s {
		switch {
		case r == utf8.RuneError && !strings.HasPrefix(s[i:], "\uFFFD"):
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case escapeRune(r) && r < 0x100:
			fmt.Fprintf(&b, "\\x%02x", r)
		case escapeRune(r):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// escapeRune reports whether tableCell escapes r: an invalid byte, a control
// character or an invisible format character.
func escapeRune(r rune) bool {
	return r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

// objectName is "Kind namespace/name", or the source and document of an
// object with no name.
func objectName(o ObjectResult) string {
	switch {
	case o.Name == "":
		return fmt.Sprintf("%s (%s#%d)", o.Kind, o.Source, o.Doc)
	case o.Namespace == "":
		return o.Kind + " " + o.Name
	default:
		return o.Kind + " " + o.Namespace + "/" + o.Name
	}
}
