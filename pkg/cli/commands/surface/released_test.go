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

package surface

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
)

// commandFacts reads what commands.golden promises: each command, alias,
// flag, shorthand, type and default, and that a flag is inherited
// (persistent). A required flag is demanded. That a command or a flag is
// hidden or deprecated promises nothing: both still work.
func commandFacts(text string) (testutil.SurfaceFacts, error) {
	facts := testutil.SurfaceFacts{Keeps: map[string]string{}, Demands: map[string]string{}}
	command := ""
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "command "); ok {
			var words []string
			var aliases string
			for _, word := range strings.Fields(rest) {
				if a, ok := strings.CutPrefix(word, "aliases="); ok {
					aliases = a
				} else if aliases == "" && word != "hidden" && word != "deprecated" {
					words = append(words, word)
				}
			}
			command = strings.Join(words, " ")
			facts.Keeps[command] = ""
			for _, alias := range strings.Split(aliases, ",") {
				if alias != "" {
					facts.Keeps[command+" alias "+alias] = ""
				}
			}
			continue
		}
		rest, isFlag := strings.CutPrefix(line, "  flag ")
		head, tail, hasDefault := strings.Cut(rest, " default=")
		names := strings.Fields(head)
		def, err := strconv.QuotedPrefix(tail)
		if !isFlag || command == "" || !hasDefault || len(names) < 2 || err != nil {
			return facts, fmt.Errorf("cannot read the line %q", line)
		}
		flag := command + " " + names[0]
		facts.Keeps[flag] = strings.Join(names[len(names)-1:], " ") + " default=" + def
		if len(names) > 2 {
			facts.Keeps[flag+" shorthand "+names[1]] = ""
		}
		for _, mark := range strings.Fields(strings.TrimPrefix(tail, def)) {
			switch mark {
			case "persistent":
				facts.Keeps[flag+" persistent"] = ""
			case "required":
				facts.Demands[flag+" required"] = command
			case "hidden", "deprecated":
			default:
				return facts, fmt.Errorf("cannot read the mark %q in %q", mark, line)
			}
		}
	}
	return facts, nil
}

// outputFactsOf reads what a file of testdata/output/ promises: each result,
// each member of an object at any depth with its type, and that a member is
// always present, which omitempty, omitzero or optional takes away.
func outputFactsOf(text string) (testutil.SurfaceFacts, error) {
	keeps := map[string]string{}
	typ := ""
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "print ") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "result "); ok {
			name, shape, ok := strings.Cut(rest, ": ")
			if !ok {
				return testutil.SurfaceFacts{}, fmt.Errorf("cannot read the line %q", line)
			}
			shapeFacts(keeps, "result "+name, shape)
			continue
		}
		if name, ok := strings.CutPrefix(line, "type "); ok {
			typ = "type " + name
			keeps[typ] = ""
			continue
		}
		member, ok := strings.CutPrefix(line, "  ")
		if !ok || typ == "" {
			return testutil.SurfaceFacts{}, fmt.Errorf("cannot read the line %q", line)
		}
		memberFacts(keeps, typ, member)
	}
	return testutil.SurfaceFacts{Keeps: keeps}, nil
}

// memberFacts adds one "<name> <shape> [options]" member of owner.
func memberFacts(keeps map[string]string, owner, member string) {
	name, shape, _ := strings.Cut(member, " ")
	always := name != "..."
	quoted := ""
options:
	for {
		cut := strings.LastIndex(shape, " ")
		if cut < 0 {
			break
		}
		option := shape[cut+1:]
		switch {
		case option == "string" && !strings.HasSuffix(shape[:cut], " or") && !strings.HasSuffix(shape[:cut], " of"):
			quoted = " in a string"
		case option == "omitempty" || option == "omitzero" || option == "optional":
			always = false
		default:
			break options
		}
		shape = shape[:cut]
	}
	key := owner + "." + name
	shapeFacts(keeps, key, shape)
	keeps[key] += quoted
	if always {
		keeps[key+" always present"] = ""
	}
}

// shapeFacts adds the shape of key. An object written in place gives one fact
// for each member, so that a member can be added; every other shape is its
// text.
func shapeFacts(keeps map[string]string, key, shape string) {
	inner := shape
	for strings.HasPrefix(inner, "array of ") || strings.HasPrefix(inner, "object of ") {
		_, inner, _ = strings.Cut(inner, " of ")
	}
	members, ok := objectMembers(inner)
	if !ok {
		keeps[key] = shape
		return
	}
	keeps[key] = strings.TrimSuffix(shape, inner) + "{}"
	for _, m := range members {
		memberFacts(keeps, key, m)
	}
}

// objectMembers splits "{a string, b {c bool}}" at its own commas; ok is
// false when shape is not one object.
func objectMembers(shape string) (members []string, ok bool) {
	if !strings.HasPrefix(shape, "{") {
		return nil, false
	}
	depth, start := 0, 1
	for i, c := range shape {
		switch c {
		case '{', '(':
			depth++
		case '}', ')':
			depth--
			if depth == 0 {
				if i != len(shape)-1 {
					return nil, false
				}
				if start < i {
					members = append(members, shape[start:i])
				}
				return members, true
			}
		case ',':
			if depth == 1 {
				members = append(members, shape[start:i])
				start = i + 2
			}
		}
	}
	return nil, false
}

// releasedProblems compares now with released in a module whose list is
// frozen, with now as the rewritten golden file.
func releasedProblems(t *testing.T, read func(string) (testutil.SurfaceFacts, error), released, now string) []string {
	t.Helper()
	root := t.TempDir()
	for rel, text := range map[string]string{
		testutil.PublicSurfaceList: "frozen: true\nguards:\n  - id: g\n",
		"x.golden":                 now,
		"x.released.golden":        released,
	} {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	problems, err := testutil.CompareReleasedGolden(root, "g", read, "x.golden")
	if err != nil {
		t.Fatal(err)
	}
	return problems
}

// TestReleasedCommands: after the freeze a rewritten commands.golden accepts
// an addition, a deprecation and a lifted requirement, and nothing that a
// script calling platformctl would notice.
func TestReleasedCommands(t *testing.T) {
	const released = "command p\n  flag --out -o string default=\"a b\" persistent\n\ncommand p get aliases=g,show\n  flag --id string default=\"\" required\n  flag --n int default=\"1\"\n"
	for _, tc := range []struct{ name, old, now, want string }{
		{"nothing", "", "", ""},
		{"a new command with a required flag", "command p get", "command p new\n  flag --x string default=\"\" required\n\ncommand p get", ""},
		{"a new flag", "  flag --n int", "  flag --m int default=\"0\"\n  flag --n int", ""},
		{"a new alias", "g,show", "g,ls,show", ""},
		{"deprecated and hidden", "aliases=g,show", "aliases=g,show hidden deprecated", ""},
		{"a deprecated flag", "default=\"1\"", "default=\"1\" hidden deprecated", ""},
		{"no longer required", " required", "", ""},
		{"a new shorthand", "--n int", "--n -n int", ""},
		{"a removed command", "command p get aliases=g,show", "command p fetch aliases=g,show", "removed: p get"},
		{"a removed alias", "g,show", "g", "removed: p get alias show"},
		{"a removed flag", "  flag --n int default=\"1\"\n", "", "removed: p get --n int default=\"1\""},
		{"a removed shorthand", " -o", "", "removed: p --out shorthand -o"},
		{"another type", "--n int", "--n string", "changed: p get --n:"},
		{"another default", "a b", "a c", "changed: p --out:"},
		{"no longer inherited", " persistent", "", "removed: p --out persistent"},
		{"now required", "default=\"1\"", "default=\"1\" required", "now demanded: p get --n required"},
		{"a new required flag", "  flag --n int", "  flag --m int default=\"0\" required\n  flag --n int", "now demanded: p get --m required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireBreak(t, releasedProblems(t, commandFacts, released, strings.Replace(released, tc.old, tc.now, 1)), tc.want)
		})
	}
	requireUnreadable(t, commandFacts, map[string]string{
		"command p\n  flag --x string\n":                       "cannot read the line",
		"command p\n  flag --x string default=a\n":             "cannot read the line",
		"  flag --x string default=\"\"\n":                     "cannot read the line",
		"command p\n  other\n":                                 "cannot read the line",
		"command p\n  flag --x string default=\"\" repeated\n": `cannot read the mark "repeated"`,
	})
}

// TestReleasedOutput: after the freeze a rewritten output golden accepts a
// new member at any depth, and no member that goes, changes its type or may
// now be absent.
func TestReleasedOutput(t *testing.T) {
	const released = "print x.R\nprint map\n\nresult x.R: x.R\nresult map: {id string, list array of {n number, m bool optional}, v string or number}\n\ntype x.R\n  name string\n  size number string omitempty\n"
	for _, tc := range []struct{ name, old, now, want string }{
		{"nothing", "", "", ""},
		{"a new result", "result map", "result x.S: x.S\nresult map", ""},
		{"a new field", "  name string\n", "  name string\n  note string\n", ""},
		{"a new key", "{id string", "{at string(time), id string", ""},
		{"a new nested key", "{n number", "{k {z bool}, n number", ""},
		{"now always present", " omitempty", "", ""},
		{"a nested key now always present", " optional", "", ""},
		{"a removed result", "result x.R: x.R\n", "", "removed: result x.R x.R"},
		{"a removed field", "  name string\n", "", "removed: type x.R.name string"},
		{"a renamed key", "{id string", "{ID string", "removed: result map.id string"},
		{"a removed nested key", "n number, ", "", "removed: result map.list.n number"},
		{"another type", "name string", "name number", "changed: type x.R.name:"},
		{"another nested type", "n number", "n string", "changed: result map.list.n:"},
		{"another choice", "string or number", "string or bool", "changed: result map.v:"},
		{"no longer in a string", "number string omitempty", "number omitempty", "changed: type x.R.size:"},
		{"may now be absent", "name string", "name string omitempty", "removed: type x.R.name always present"},
		{"a key that may now be absent", "n number", "n number optional", "removed: result map.list.n always present"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireBreak(t, releasedProblems(t, outputFactsOf, released, strings.Replace(released, tc.old, tc.now, 1)), tc.want)
		})
	}
	requireUnreadable(t, outputFactsOf, map[string]string{
		"result x.R\n":       "cannot read the line",
		"  name string\n":    "cannot read the line",
		"type x.R\nname x\n": "cannot read the line",
	})
}

// requireUnreadable wants read to refuse each text with its error: a line that
// is skipped would accept its removal.
func requireUnreadable(t *testing.T, read func(string) (testutil.SurfaceFacts, error), texts map[string]string) {
	t.Helper()
	for text, want := range texts {
		if _, err := read(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("reading %q: want an error with %q, got %v", text, want, err)
		}
	}
}

// requireBreak wants no problem when want is empty, else one that has it.
func requireBreak(t *testing.T, problems []string, want string) {
	t.Helper()
	if want == "" {
		if len(problems) > 0 {
			t.Fatalf("want no problem, got %q", problems)
		}
		return
	}
	if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, want) }) {
		t.Fatalf("want a problem with %q, got %q", want, problems)
	}
}
