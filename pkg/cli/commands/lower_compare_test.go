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

package commands

// The comparison of platformctl with the clients of the layers below
// (docs/plans/4544.md, slice 1).
//
// testdata/lower/<program>.commands is the recorded command tree of a released
// lower client; testdata/lower/dump.go.txt says how it is made. The tree of
// platformctl is read from rootCmd, and its output fields and exit codes from
// the source of pkg/cli/commands. testdata/lower/report.golden is the result.
// Rewrite it, then review the diff:
//
//	go test -count=1 -tags "$(make -s print-build-tags)" -run '^TestLowerCompare_' \
//	  ./pkg/cli/commands -args -update-lower

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
)

var (
	updateLower = flag.Bool("update-lower", false, "rewrite testdata/lower/report.golden from the code")
	lowerSource = flag.String("lower-source", "", "PROGRAM=DIR: add the output fields and exit codes to testdata/lower/PROGRAM.commands from the released source in DIR")
)

const (
	lowerDir        = "testdata/lower/"
	lowerReport     = lowerDir + "report.golden"
	lowerTagsPrefix = "# build tags: "
	platformProgram = "platformctl"
)

// lowerPrograms are the clients of the layers below, nearest layer first.
var lowerPrograms = []string{"quicbaas", "xkmsctl", "qrdb"}

// recordedFlag is one flag of a command.
type recordedFlag struct {
	name, shorthand, kind, def string
	persistent, required       bool
}

// recordedCommand is one command of a tree.
type recordedCommand struct {
	path     string
	short    string // not in a recorded tree
	aliases  []string
	runs     bool
	args     string
	accepts  string
	run      string
	flags    map[string]recordedFlag
	behavior commandBehavior
}

// commandBehavior is what the source of a command says about its output and
// its exit codes.
type commandBehavior struct {
	// fields are the paths of the fields of the JSON document it prints.
	fields []string
	// unknown says why some of the output could not be read, "" when all was.
	unknown string
	// exits are its exit codes; "own" stands for one decided at run time.
	exits []string
}

// parseCommands reads a recorded tree. The keys are paths without the program.
func parseCommands(text string) (map[string]*recordedCommand, error) {
	tree := map[string]*recordedCommand{}
	var c *recordedCommand
	for n, line := range strings.Split(text, "\n") {
		word, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		if word == "" || strings.HasPrefix(word, "#") {
			continue
		}
		if word == "command" {
			c = &recordedCommand{flags: map[string]recordedFlag{}}
			var path []string
			for _, w := range strings.Fields(rest) {
				if list, ok := strings.CutPrefix(w, "aliases="); ok {
					c.aliases = strings.Split(list, ",")
				} else if w != "hidden" && w != "deprecated" {
					path = append(path, w)
				}
			}
			c.path = strings.Join(path[1:], " ")
			tree[c.path] = c
			continue
		}
		if c == nil {
			return nil, fmt.Errorf("line %d stands before the first command: %q", n+1, line)
		}
		switch word {
		case "args":
			quoted, accepts, ok := strings.Cut(rest, " accepts=")
			args, err := strconv.Unquote(quoted)
			if !ok || err != nil {
				return nil, fmt.Errorf("line %d: %q", n+1, line)
			}
			c.runs, c.args, c.accepts = true, args, accepts
		case "run":
			c.run = rest
		case "flag":
			f, err := parseFlag(rest)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", n+1, err)
			}
			c.flags[f.name] = f
		case "output":
			c.behavior.fields = strings.Fields(rest)
		case "output-unknown":
			c.behavior.unknown = rest
		case "exit":
			c.behavior.exits = strings.Fields(rest)
		default:
			return nil, fmt.Errorf("line %d: %q", n+1, line)
		}
	}
	return tree, nil
}

func parseFlag(text string) (recordedFlag, error) {
	head, tail, ok := strings.Cut(text, " default=")
	quoted, err := strconv.QuotedPrefix(tail)
	if !ok || err != nil {
		return recordedFlag{}, fmt.Errorf("a flag without a default: %q", text)
	}
	def, err := strconv.Unquote(quoted)
	if err != nil {
		return recordedFlag{}, err
	}
	words := strings.Fields(head)
	f := recordedFlag{name: strings.TrimPrefix(words[0], "--"), kind: words[len(words)-1], def: def}
	if len(words) == 3 {
		f.shorthand = strings.TrimPrefix(words[1], "-")
	}
	marks := strings.Fields(tail[len(quoted):])
	f.persistent = slices.Contains(marks, "persistent")
	f.required = slices.Contains(marks, "required")
	return f, nil
}

// startTree is platformTree as the program starts with it: some tests of this
// package change the flags of the commands they run.
var startTree map[string]*recordedCommand

func TestMain(m *testing.M) {
	startTree = platformTree()
	os.Exit(m.Run())
}

// platformTree is the tree root.go builds, in the form of a recorded one.
func platformTree() map[string]*recordedCommand {
	rootCmd.InitDefaultHelpCmd()
	rootCmd.InitDefaultCompletionCmd()
	home, _ := os.UserHomeDir()
	tree := map[string]*recordedCommand{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.InitDefaultHelpFlag()
		c.InitDefaultVersionFlag()
		_, path, _ := strings.Cut(c.CommandPath(), " ")
		r := &recordedCommand{path: path, short: c.Short, aliases: slices.Sorted(slices.Values(c.Aliases)), runs: c.Runnable(), flags: map[string]recordedFlag{}}
		if r.runs {
			_, r.args, _ = strings.Cut(c.Use, " ")
			r.accepts, r.run = acceptedCounts(c), runLocation(c)
		}
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			def := f.DefValue
			if home != "" && home != "/" {
				def = strings.ReplaceAll(def, home, "<home>")
			}
			req := f.Annotations[cobra.BashCompOneRequiredFlag]
			r.flags[f.Name] = recordedFlag{
				name: f.Name, shorthand: f.Shorthand, kind: f.Value.Type(), def: def,
				persistent: c.PersistentFlags().Lookup(f.Name) != nil,
				required:   len(req) == 1 && req[0] == "true",
			}
		})
		tree[path] = r
		for _, child := range c.Commands() {
			walk(child)
		}
	}
	walk(rootCmd)
	return tree
}

// runLocation is the function a command runs, as dump.go.txt writes it.
func runLocation(c *cobra.Command) string {
	var run any = c.RunE
	if c.RunE == nil {
		run = c.Run
	}
	f := runtime.FuncForPC(reflect.ValueOf(run).Pointer())
	file, line := f.FileLine(f.Entry())
	return filepath.Base(file) + ":" + strconv.Itoa(line) + " " + f.Name()
}

// acceptedCounts is how many arguments a command takes, as dump.go.txt
// writes it: "1", "0-2", "1+" or "unknown".
func acceptedCounts(c *cobra.Command) string {
	const most = 9
	first, last := -1, -1
	for n := range most + 1 {
		if takesArgs(c, n) {
			if first < 0 {
				first = n
			}
			last = n
		}
	}
	switch {
	case first < 0:
		return "unknown"
	case last == most:
		return strconv.Itoa(first) + "+"
	case first == last:
		return strconv.Itoa(first)
	}
	return strconv.Itoa(first) + "-" + strconv.Itoa(last)
}

func takesArgs(c *cobra.Command, n int) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	args := make([]string, n)
	for i := range args {
		args[i] = "a" + strconv.Itoa(i)
	}
	return c.ValidateArgs(args) == nil
}

// countRange is the counts an accepts value stands for.
func countRange(accepts string) (low, high int, known bool) {
	if start, ok := strings.CutSuffix(accepts, "+"); ok {
		low, err := strconv.Atoi(start)
		return low, 1 << 30, err == nil
	}
	start, end, ranged := strings.Cut(accepts, "-")
	low, err := strconv.Atoi(start)
	if err != nil {
		return 0, 0, false
	}
	if !ranged {
		return low, low, true
	}
	high, err = strconv.Atoi(end)
	return low, high, err == nil
}

func readLowerTrees(t *testing.T) map[string]map[string]*recordedCommand {
	t.Helper()
	trees := map[string]map[string]*recordedCommand{}
	for _, program := range lowerPrograms {
		raw, err := os.ReadFile(lowerDir + program + ".commands")
		require.NoError(t, err)
		tree, err := parseCommands(string(raw))
		require.NoError(t, err, program)
		require.Contains(t, tree, "", "%s: the recorded tree has no root", program)
		require.Greater(t, len(tree), 1, "%s: the recorded tree is empty", program)
		trees[program] = tree
	}
	return trees
}

// lowerPath is the path a command of platformctl has in a lower client: the
// same one, or the one a second name of the table stands for.
func lowerPath(names []lowerName, path string) string {
	for _, row := range names {
		if row.LowerName == "" {
			continue
		}
		if path == row.Name {
			return row.LowerName
		}
		if rest, ok := strings.CutPrefix(path, row.Name+" "); ok {
			return row.LowerName + " " + rest
		}
	}
	return path
}

// cobraOwnCommand reports a command cobra adds to every program.
func cobraOwnCommand(path string) bool {
	top, _, _ := strings.Cut(path, " ")
	return top == "completion" || top == "help"
}

// lowerNameProblems compares the table with the trees: a shared name without
// a row, and a row whose name is not shared.
func lowerNameProblems(names []lowerName, here map[string]*recordedCommand, lower map[string]map[string]*recordedCommand) []string {
	rows := map[string]bool{}
	var problems []string
	for _, row := range names {
		if rows[row.Name] {
			problems = append(problems, fmt.Sprintf("%s: the table has two rows for it", row.Name))
		}
		rows[row.Name] = true
		shared := slices.ContainsFunc(lowerPrograms, func(p string) bool {
			return lower[p][lowerPath(names, row.Name)] != nil
		})
		if here[row.Name] == nil || !shared {
			problems = append(problems, fmt.Sprintf("%s: the table has a row for it, and platformctl and the lower clients do not share it", row.Name))
		}
	}
	covered := func(path string) bool {
		for name := range rows {
			if path == name || strings.HasPrefix(path, name+" ") || strings.HasPrefix(name, path+" ") {
				return true
			}
		}
		return false
	}
	for _, path := range slices.Sorted(maps.Keys(here)) {
		if path == "" || cobraOwnCommand(path) || covered(path) {
			continue
		}
		var in []string
		for _, p := range lowerPrograms {
			if lower[p][lowerPath(names, path)] != nil {
				in = append(in, p)
			}
		}
		if len(in) > 0 {
			problems = append(problems, fmt.Sprintf("%s: platformctl shares it with %s, and it is not in the table", path, strings.Join(in, ", ")))
		}
	}
	return problems
}

// TestLowerNames_EachSharedNameIsInTheTable fails for a command name that
// platformctl shares with a lower client and that lowerNames does not have,
// and for a row whose name is no longer shared.
func TestLowerNames_EachSharedNameIsInTheTable(t *testing.T) {
	here, lower := startTree, readLowerTrees(t)
	for _, problem := range lowerNameProblems(lowerNames, here, lower) {
		t.Error(problem)
	}
	for _, row := range lowerNames {
		require.NotEmpty(t, row.Below, row.Name)
		require.NotEmpty(t, row.Here, row.Name)
		require.NotEmpty(t, row.Resolution, row.Name)
		require.Equal(t, row.Resolution == lowerMeaningStays, row.NewName != "", "%s: a new name belongs to a name whose lower meaning stays", row.Name)
		if row.Resolution == lowerSecondName {
			require.NotEmpty(t, row.LowerName, "%s: a second name names the lower command", row.Name)
		}
	}

	t.Run("a row taken out is missed", func(t *testing.T) {
		for i, row := range lowerNames {
			without := slices.Delete(slices.Clone(lowerNames), i, i+1)
			if row.LowerName != "" || slices.ContainsFunc(without, func(o lowerName) bool {
				return strings.HasPrefix(row.Name, o.Name+" ") || strings.HasPrefix(o.Name, row.Name+" ")
			}) {
				continue
			}
			require.Contains(t, strings.Join(lowerNameProblems(without, here, lower), "\n"), row.Name+": platformctl shares it with")
		}
	})
	t.Run("a row that is not shared is reported", func(t *testing.T) {
		with := append(slices.Clone(lowerNames), lowerName{Name: "bmc"})
		require.Contains(t, lowerNameProblems(with, here, lower), "bmc: the table has a row for it, and platformctl and the lower clients do not share it")
	})
}

// commandDifference is what the copy here has and the lower command has not,
// and what could not be compared.
type commandDifference struct {
	lacks       []string
	notCompared []string
}

// inheritedFlags are the persistent flags of the commands above path.
func inheritedFlags(tree map[string]*recordedCommand, path string) map[string]recordedFlag {
	flags := map[string]recordedFlag{}
	for path != "" {
		path = path[:max(strings.LastIndex(path, " "), 0)]
		if c := tree[path]; c != nil {
			for name, f := range c.flags {
				if _, nearer := flags[name]; f.persistent && !nearer {
					flags[name] = f
				}
			}
		}
	}
	return flags
}

// argumentWords are the names of the arguments of a usage line in one
// spelling: JOB_ID and <job-id> are the same.
func argumentWords(args string) string {
	return strings.NewReplacer("<", "", ">", "", "_", "-").Replace(strings.ToLower(args))
}

func compareCommand(here, below *recordedCommand, inherited map[string]recordedFlag) commandDifference {
	var d commandDifference
	lack := func(format string, a ...any) { d.lacks = append(d.lacks, fmt.Sprintf(format, a...)) }
	open := func(format string, a ...any) { d.notCompared = append(d.notCompared, fmt.Sprintf(format, a...)) }

	for _, alias := range here.aliases {
		if !slices.Contains(below.aliases, alias) {
			lack("alias %s", alias)
		}
	}
	if here.runs && !below.runs {
		lack("the command itself: below it is a group")
		return d
	}
	if here.runs {
		low, high, known := countRange(here.accepts)
		if here.args == "" && low == 0 {
			high = 0 // it ignores what it does not name
		}
		lowBelow, highBelow, knownBelow := countRange(below.accepts)
		switch {
		case !known || !knownBelow:
			open("arguments: here %q, below %q", here.args, below.args)
		case low < lowBelow || high > highBelow:
			lack("arguments %q (takes %s): below %q (takes %s)", here.args, here.accepts, below.args, below.accepts)
		case low > 0 && argumentWords(here.args) != argumentWords(below.args):
			open("meaning of the arguments: here %q, below %q", here.args, below.args)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(here.flags)) {
		if name == "help" {
			continue
		}
		f := here.flags[name]
		b, ok := below.flags[name]
		if !ok {
			b, ok = inherited[name]
		}
		if !ok {
			lack("flag --%s %s", name, f.kind)
			continue
		}
		if f.kind != b.kind {
			lack("flag --%s as %s: below %s", name, f.kind, b.kind)
		}
		if f.shorthand != "" && f.shorthand != b.shorthand {
			lack("flag -%s of --%s", f.shorthand, name)
		}
		if f.def != b.def {
			lack("default %q of --%s: below %q", f.def, name, b.def)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(below.flags)) {
		if below.flags[name].required && !here.flags[name].required {
			lack("a call without --%s, which is required below", name)
		}
	}
	if !here.runs {
		return d
	}
	if here.behavior.unknown != "" {
		open("output here: %s", here.behavior.unknown)
	}
	var missing []string
	for _, field := range here.behavior.fields {
		if !slices.Contains(below.behavior.fields, field) {
			missing = append(missing, field)
		}
	}
	switch {
	case below.behavior.unknown != "" && len(here.behavior.fields) > 0:
		open("output below: %s; not found there: %s", below.behavior.unknown, orNone(missing))
	case len(missing) > 0 && len(below.behavior.fields) == 0:
		lack("output %s: below prints no JSON or YAML", strings.Join(missing, " "))
	case len(missing) > 0:
		lack("output %s", strings.Join(missing, " "))
	}
	for _, code := range here.behavior.exits {
		if !slices.Contains(below.behavior.exits, code) {
			lack("exit code %s", code)
		}
	}
	return d
}

func orNone(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, " ")
}

// compareTrees writes the report: each command of platformctl that a lower
// client has as well, then the commands of a shared group no lower client has.
func compareTrees(names []lowerName, here map[string]*recordedCommand, lower map[string]map[string]*recordedCommand) string {
	var b strings.Builder
	var alone []string
	for _, path := range slices.Sorted(maps.Keys(here)) {
		if path == "" || cobraOwnCommand(path) {
			continue
		}
		c, below, found := here[path], lowerPath(names, path), false
		for _, program := range lowerPrograms {
			l := lower[program][below]
			if l == nil {
				continue
			}
			found = true
			if !c.runs && !l.runs && len(c.aliases) == 0 && len(c.flags) <= 1 {
				continue // two plain groups
			}
			d := compareCommand(c, l, inheritedFlags(lower[program], below))
			fmt.Fprintf(&b, "\n%s %s = %s %s\n", platformProgram, path, program, below)
			for _, line := range d.lacks {
				b.WriteString("  lacks " + line + "\n")
			}
			for _, line := range d.notCompared {
				b.WriteString("  not compared: " + line + "\n")
			}
			if len(d.lacks)+len(d.notCompared) == 0 {
				b.WriteString("  equal\n")
			}
		}
		top, _, _ := strings.Cut(below, " ")
		if !found && c.runs && slices.ContainsFunc(lowerPrograms, func(p string) bool { return lower[p][top] != nil }) {
			alone = append(alone, path)
		}
	}
	b.WriteString("\n# Commands of a shared group that no lower client has.\n")
	for _, path := range alone {
		b.WriteString("only here: " + platformProgram + " " + path + "\n")
	}
	return b.String()
}

// reportLines is the lines of a report, each with the commands it is about.
func reportLines(report string) []string {
	var lines []string
	var pair string
	for line := range strings.SplitSeq(report, "\n") {
		if said, ok := strings.CutPrefix(line, "  "); ok {
			line = pair + ": " + said
		} else {
			pair = line
		}
		lines = append(lines, line)
	}
	return lines
}

// TestLowerCompare_ReportsWhatACopyHasAndTheLowerHasNot compares each command
// platformctl shares with a lower client, by argument, flag, output field and
// exit code, with testdata/lower/report.golden.
func TestLowerCompare_ReportsWhatACopyHasAndTheLowerHasNot(t *testing.T) {
	if *lowerSource != "" {
		recordBehavior(t, *lowerSource)
		return
	}
	tags := runningTags(t)
	root, err := filepath.Abs("../../..")
	require.NoError(t, err)

	lower, here := readLowerTrees(t), startTree
	source, err := loadCommandSource(root, tags, "./pkg/cli/commands/...")
	require.NoError(t, err)
	for path, c := range here {
		if c.runs && !cobraOwnCommand(path) {
			c.behavior = source.behavior(c)
		}
	}

	var b strings.Builder
	b.WriteString("# What a command of platformctl has and the lower command of its name lacks.\n")
	b.WriteString("# Written by TestLowerCompare_ReportsWhatACopyHasAndTheLowerHasNot with -update-lower; review the diff.\n")
	b.WriteString("# Not compared: the flags of the program itself, tables and other text, the text of errors, and what a line says.\n")
	b.WriteString(lowerTagsPrefix + strings.Join(tags, " ") + "\n")
	for _, program := range lowerPrograms {
		raw, err := os.ReadFile(lowerDir + program + ".commands")
		require.NoError(t, err)
		first, _, _ := strings.Cut(string(raw), "\n")
		b.WriteString("# " + program + ": " + strings.TrimPrefix(first, "# ") + "\n")
	}
	b.WriteString(compareTrees(lowerNames, here, lower))
	got := b.String()

	if *updateLower {
		require.NoError(t, os.WriteFile(lowerReport, []byte(got), 0o600))
	}
	raw, err := os.ReadFile(lowerReport)
	require.NoError(t, err)
	want := string(raw)
	if !strings.Contains(want, "\n"+lowerTagsPrefix+strings.Join(tags, " ")+"\n") {
		// The tree depends on the tags, and one set is recorded: that of make
		// print-build-tags, as for pkg/cli/commands/surface.
		t.Logf("built with the tags %q, which are not those of %s", tags, lowerReport)
		return
	}
	wantLines, gotLines := reportLines(want), reportLines(got)
	for _, line := range wantLines {
		if !slices.Contains(gotLines, line) {
			t.Errorf("no longer so: %s", line)
		}
	}
	for _, line := range gotLines {
		if !slices.Contains(wantLines, line) {
			t.Errorf("new: %s", line)
		}
	}
	require.True(t, want == got, "%s differs from the code; rewrite it with -args -update-lower and review the diff", lowerReport)
}

// TestLowerCompare_SeesEachKindOfDifference covers the comparison itself.
func TestLowerCompare_SeesEachKindOfDifference(t *testing.T) {
	parse := func(text string) map[string]*recordedCommand {
		tree, err := parseCommands(text)
		require.NoError(t, err)
		return tree
	}
	const lower = `
command low
  flag --timeout -t duration default="30s" persistent
command low get
  args "<id>" accepts=1
  flag --kind string default="a"
  output id items[].name
  exit 0 1
`
	const same = `
command platformctl
command platformctl get
  args "<id>" accepts=1
  flag --kind string default="a"
  output id
  exit 0 1
`
	compare := func(here string) commandDifference {
		l := parse(lower)
		return compareCommand(parse(here)["get"], l["get"], inheritedFlags(l, "get"))
	}
	require.Equal(t, commandDifference{}, compare(same))
	for name, c := range map[string]struct{ old, now, lacks string }{
		"argument":        {"accepts=1", "accepts=1-2", `arguments "<id>" (takes 1-2): below "<id>" (takes 1)`},
		"flag":            {`  flag --kind string default="a"`, "  flag --kind string default=\"a\"\n  flag --all bool default=\"false\"", "flag --all bool"},
		"type":            {"--kind string", "--kind int", "flag --kind as int: below string"},
		"shorthand":       {"--kind string", "--kind -k string", "flag -k of --kind"},
		"default":         {`default="a"`, `default="b"`, `default "b" of --kind: below "a"`},
		"inherited flag":  {`  flag --kind string default="a"`, `  flag --timeout -t int default="30s"`, "flag --timeout as int: below duration"},
		"alias":           {"platformctl get", "platformctl get aliases=show", "alias show"},
		"output":          {"output id", "output id items[].size", "output items[].size"},
		"exit code":       {"exit 0 1", "exit 0 1 7", "exit code 7"},
		"nested the same": {"output id", "output items[].name", ""},
	} {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, same, c.old)
			d := compare(strings.Replace(same, c.old, c.now, 1))
			require.Equal(t, c.lacks, strings.Join(d.lacks, "\n"))
			require.Empty(t, d.notCompared)
		})
	}
	unknown := compare(strings.Replace(same, "  output id", "  output-unknown it is read at run time", 1))
	require.Equal(t, commandDifference{notCompared: []string{"output here: it is read at run time"}}, unknown)
	meaning := compare(strings.Replace(same, `"<id>"`, `"<name>"`, 1))
	require.Equal(t, commandDifference{notCompared: []string{`meaning of the arguments: here "<name>", below "<id>"`}}, meaning)
	require.Equal(t, argumentWords("<job-id>"), argumentWords("JOB_ID"))
	ignores := parse("command platformctl list\n  args \"\" accepts=0+\n")["list"]
	refuses := parse("command low list\n  args \"\" accepts=0\n")["list"]
	require.Equal(t, commandDifference{}, compareCommand(ignores, refuses, nil), "an argument it ignores is none it has")
	_, err := parseCommands("  flag --x string default=\"\"")
	require.Error(t, err)
}

// runningTags are the build tags of this test binary, sorted.
func runningTags(t *testing.T) []string {
	t.Helper()
	info, ok := debug.ReadBuildInfo()
	require.True(t, ok, "the test binary has no build info")
	for _, s := range info.Settings {
		if s.Key == "-tags" {
			tags := strings.FieldsFunc(s.Value, func(r rune) bool { return r == ',' || r == ' ' })
			slices.Sort(tags)
			return slices.Compact(tags)
		}
	}
	return nil
}

// recordBehavior replaces the run lines of testdata/lower/PROGRAM.commands
// with the output fields and exit codes the source in DIR gives.
func recordBehavior(t *testing.T, arg string) {
	t.Helper()
	program, dir, ok := strings.Cut(arg, "=")
	require.True(t, ok && slices.Contains(lowerPrograms, program), "-lower-source is PROGRAM=DIR")
	file := lowerDir + program + ".commands"
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	tree, err := parseCommands(string(raw))
	require.NoError(t, err)
	_, tags, _ := strings.Cut(string(raw), lowerTagsPrefix)
	tags, _, _ = strings.Cut(tags, "\n")
	patterns := []string{"./cmd/" + program + "/..."}
	if _, err := os.Stat(filepath.Join(dir, "pkg", "cli")); err == nil {
		patterns = append(patterns, "./pkg/cli/...")
	}
	source, err := loadCommandSource(dir, strings.Fields(tags), patterns...)
	require.NoError(t, err)

	var b strings.Builder
	var c *recordedCommand
	for _, line := range strings.SplitAfter(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "command "); ok {
			words := strings.Fields(rest)
			n := len(words)
			for n > 1 && tree[strings.Join(words[1:n], " ")] == nil {
				n--
			}
			c = tree[strings.Join(words[1:n], " ")]
		}
		if !strings.HasPrefix(line, "  run ") {
			b.WriteString(line)
			continue
		}
		if cobraOwnCommand(c.path) {
			continue
		}
		got := source.behavior(c)
		if len(got.fields) > 0 {
			b.WriteString("  output " + strings.Join(got.fields, " ") + "\n")
		}
		if got.unknown != "" {
			b.WriteString("  output-unknown " + got.unknown + "\n")
		}
		if len(got.exits) > 0 {
			b.WriteString("  exit " + strings.Join(got.exits, " ") + "\n")
		}
	}
	require.NoError(t, os.WriteFile(file, []byte(b.String()), 0o600))
}

// commandSource is the type-checked source of the commands of one program.
type commandSource struct {
	fset  *token.FileSet
	funcs map[string]*sourceFunc // declared functions, by types.Func.FullName
	nodes map[ast.Node]*sourceFunc
	// methods are the declared methods, by signatureOf.
	methods map[string][]*sourceFunc
	info    *types.Info // of every package
	defs    map[types.Object][]definition
	owner   map[types.Object]paramOf
}

// sourceFunc is a declared function or a function literal.
type sourceFunc struct {
	name  string
	node  ast.Node
	pkg   string
	sig   string // of a method: its name and signature
	typ   *ast.FuncType
	body  *ast.BlockStmt
	outer *sourceFunc
}

// definition is a value given to a variable: result index of an expression,
// inside the elements at path.
type definition struct {
	expr  ast.Expr
	index int
	path  string
}

// paramOf is the place of a parameter.
type paramOf struct {
	fn       *sourceFunc
	index    int
	variadic bool
}

// loadCommandSource type-checks the packages of patterns in dir from their
// source, against the export data the go command builds.
func loadCommandSource(dir string, tags []string, patterns ...string) (*commandSource, error) {
	args := []string{"list", "-e", "-export", "-deps", "-json=ImportPath,Dir,GoFiles,CgoFiles,Export,DepOnly,Error", "-tags", strings.Join(tags, ",")}
	cmd := exec.Command("go", append(args, patterns...)...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list in %s: %w: %s", dir, err, strings.TrimSpace(stderr.String()))
	}
	type listed struct {
		ImportPath, Dir, Export string
		GoFiles, CgoFiles       []string
		DepOnly                 bool
		Error                   *struct{ Err string }
	}
	exports := map[string]string{}
	var targets []listed
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var p listed
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		if p.Error != nil && !p.DepOnly {
			return nil, fmt.Errorf("go list %s: %s", p.ImportPath, p.Error.Err)
		}
		exports[p.ImportPath] = p.Export
		if !p.DepOnly {
			targets = append(targets, p)
		}
	}
	s := &commandSource{
		fset: token.NewFileSet(), funcs: map[string]*sourceFunc{}, nodes: map[ast.Node]*sourceFunc{}, methods: map[string][]*sourceFunc{},
		info: &types.Info{
			Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{},
			Uses: map[*ast.Ident]types.Object{}, Implicits: map[ast.Node]types.Object{}, Instances: map[*ast.Ident]types.Instance{},
		},
		defs: map[types.Object][]definition{}, owner: map[types.Object]paramOf{},
	}
	imp := importer.ForCompiler(s.fset, "gc", func(path string) (io.ReadCloser, error) {
		if exports[path] == "" {
			return nil, fmt.Errorf("go list built no export data for %s", path)
		}
		return os.Open(exports[path])
	})
	for _, p := range targets {
		var files []*ast.File
		for _, name := range slices.Concat(p.GoFiles, p.CgoFiles) {
			f, err := parser.ParseFile(s.fset, filepath.Join(p.Dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				return nil, err
			}
			files = append(files, f)
		}
		conf := types.Config{Importer: imp, FakeImportC: true}
		if _, err := conf.Check(p.ImportPath, s.fset, files, s.info); err != nil {
			return nil, fmt.Errorf("type-check %s: %w", p.ImportPath, err)
		}
		for _, f := range files {
			s.index(f, p.ImportPath)
		}
	}
	return s, nil
}

// index records the functions, parameters and definitions of a file of pkg.
func (s *commandSource) index(f *ast.File, pkg string) {
	var enclosing []*sourceFunc
	var stack []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			if fn := s.nodes[stack[len(stack)-1]]; fn != nil {
				enclosing = enclosing[:len(enclosing)-1]
			}
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		switch n := n.(type) {
		case *ast.FuncDecl:
			obj, _ := s.info.Defs[n.Name].(*types.Func)
			fn := &sourceFunc{name: n.Name.Name, node: n, pkg: pkg, typ: n.Type, body: n.Body}
			if obj != nil {
				fn.name = obj.FullName()
				s.funcs[fn.name] = fn
				if n.Recv != nil {
					fn.sig = signatureOf(obj)
					s.methods[fn.sig] = append(s.methods[fn.sig], fn)
				}
			}
			s.addFunc(n, fn)
			enclosing = append(enclosing, fn)
		case *ast.FuncLit:
			fn := &sourceFunc{name: "a function literal", node: n, pkg: pkg, typ: n.Type, body: n.Body}
			if len(enclosing) > 0 {
				fn.outer = enclosing[len(enclosing)-1]
			}
			s.addFunc(n, fn)
			enclosing = append(enclosing, fn)
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				s.define(lhs, n.Rhs, i)
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				if len(n.Values) > 0 {
					s.define(name, n.Values, i)
				}
			}
		case *ast.RangeStmt:
			if n.Value != nil {
				if id, ok := n.Value.(*ast.Ident); ok {
					if obj := s.object(id); obj != nil {
						s.defs[obj] = append(s.defs[obj], definition{expr: n.X, path: "[]"})
					}
				}
			}
		case *ast.TypeSwitchStmt:
			if assign, ok := n.Assign.(*ast.AssignStmt); ok {
				if assert, ok := ast.Unparen(assign.Rhs[0]).(*ast.TypeAssertExpr); ok {
					for _, clause := range n.Body.List {
						if obj := s.info.Implicits[clause]; obj != nil {
							s.defs[obj] = append(s.defs[obj], definition{expr: assert.X})
						}
					}
				}
			}
		case *ast.KeyValueExpr:
			if id, ok := n.Key.(*ast.Ident); ok {
				if v, ok := s.info.Uses[id].(*types.Var); ok && v.IsField() {
					s.defs[v] = append(s.defs[v], definition{expr: n.Value})
				}
			}
		}
		return true
	})
}

func (s *commandSource) addFunc(n ast.Node, fn *sourceFunc) {
	s.nodes[n] = fn
	i := 0
	for _, field := range fn.typ.Params.List {
		_, variadic := field.Type.(*ast.Ellipsis)
		for _, name := range field.Names {
			if obj := s.info.Defs[name]; obj != nil {
				s.owner[obj] = paramOf{fn: fn, index: i, variadic: variadic}
			}
			i++
		}
		if len(field.Names) == 0 {
			i++
		}
	}
}

func (s *commandSource) object(id *ast.Ident) types.Object {
	if obj := s.info.Defs[id]; obj != nil {
		return obj
	}
	return s.info.Uses[id]
}

// define records what an assignment gives to its left side. A value given to
// m["key"] is recorded as a part of m.
func (s *commandSource) define(lhs ast.Expr, rhs []ast.Expr, i int) {
	d := definition{expr: rhs[0], index: i}
	if len(rhs) > 1 {
		if i >= len(rhs) {
			return
		}
		d = definition{expr: rhs[i]}
	}
	switch l := ast.Unparen(lhs).(type) {
	case *ast.Ident:
		if obj := s.object(l); obj != nil {
			s.defs[obj] = append(s.defs[obj], d)
		}
	case *ast.SelectorExpr:
		if obj := s.info.Uses[l.Sel]; obj != nil {
			s.defs[obj] = append(s.defs[obj], d)
		}
	case *ast.IndexExpr:
		if id, ok := ast.Unparen(l.X).(*ast.Ident); ok {
			if key, ok := s.constantText(l.Index); ok {
				d.path = "." + key
				s.defs[s.object(id)] = append(s.defs[s.object(id)], d)
			} else if types.IsInterface(s.typeOf(l)) {
				d.path = "{}"
				s.defs[s.object(id)] = append(s.defs[s.object(id)], d)
			}
		}
	}
}

func (s *commandSource) typeOf(e ast.Expr) types.Type {
	if t := s.info.Types[e].Type; t != nil {
		return t
	}
	if id, ok := e.(*ast.Ident); ok {
		if obj := s.object(id); obj != nil {
			return obj.Type()
		}
	}
	return types.Typ[types.Invalid]
}

func (s *commandSource) constantText(e ast.Expr) (string, bool) {
	v := s.info.Types[e].Value
	if v == nil || v.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(v), true
}

// callee is the declared function or method a call names, nil for any other.
func (s *commandSource) callee(call *ast.CallExpr) *types.Func {
	fun := ast.Unparen(call.Fun)
	switch f := fun.(type) {
	case *ast.IndexExpr:
		fun = f.X
	case *ast.IndexListExpr:
		fun = f.X
	}
	var id *ast.Ident
	switch f := fun.(type) {
	case *ast.Ident:
		id = f
	case *ast.SelectorExpr:
		id = f.Sel
	default:
		return nil
	}
	fn, _ := s.info.Uses[id].(*types.Func)
	if fn == nil {
		return nil
	}
	return fn.Origin()
}

func signatureOf(fn *types.Func) string { return fn.Name() + types.TypeString(fn.Type(), nil) }

// source is the declaration of fn. For a method of an interface it is the one
// method of its name and signature in the source; several is true when there
// is more than one.
func (s *commandSource) source(fn *types.Func) (declared *sourceFunc, several bool) {
	if declared = s.funcs[fn.FullName()]; declared != nil {
		return declared, false
	}
	recv := fn.Type().(*types.Signature).Recv()
	if recv == nil || !types.IsInterface(recv.Type()) {
		return nil, false
	}
	found := s.methods[signatureOf(fn)]
	if len(found) == 1 {
		return found[0], false
	}
	return nil, len(found) > 1
}

// commandTrace follows one command from the function it runs.
type commandTrace struct {
	*commandSource
	reached map[*sourceFunc]bool
	calls   []*ast.CallExpr
	fields  map[string]bool
	unknown map[string]bool
	exits   map[string]bool
	seen    map[string]bool
	// empty is set for a document without fields.
	empty bool
}

// behavior reads the output fields and exit codes of a command.
func (s *commandSource) behavior(c *recordedCommand) commandBehavior {
	location, name, _ := strings.Cut(c.run, " ")
	roots := s.running(location, name)
	if len(roots) == 0 {
		return commandBehavior{unknown: "the function it runs, " + name + ", is not in the source"}
	}
	tr := &commandTrace{
		commandSource: s, reached: map[*sourceFunc]bool{}, fields: map[string]bool{}, unknown: map[string]bool{},
		exits: map[string]bool{"0": true, "1": true}, seen: map[string]bool{},
	}
	tr.reach(roots[0])
	// A run function that a helper makes calls what the helper was given: the
	// call of the helper that names the command says what that is.
	if maker := roots[0].outer; maker != nil && tr.callsParameterOf(roots[0], maker) {
		sites := s.callsNaming(maker, c.path[strings.LastIndex(c.path, " ")+1:], c.short)
		if len(sites) != 1 {
			return commandBehavior{unknown: "it runs a function that " + maker.name + " makes for several commands"}
		}
		tr.reachIn(sites[0])
		tr.calls = append(tr.calls, sites[0])
	}
	tr.sinks()
	return commandBehavior{
		fields:  slices.Sorted(maps.Keys(tr.fields)),
		unknown: strings.Join(slices.Sorted(maps.Keys(tr.unknown)), "; "),
		exits:   slices.Sorted(maps.Keys(tr.exits)),
	}
}

// running are the functions at a location the runtime gives, the innermost
// first. The runtime names the package of a program "main".
func (s *commandSource) running(location, name string) []*sourceFunc {
	if strings.HasSuffix(name, "-fm") {
		return s.methodValue(name)
	}
	file, text, _ := strings.Cut(location, ":")
	line, err := strconv.Atoi(text)
	if err != nil {
		return nil
	}
	dir, base := "", name
	if i := strings.LastIndex(name, "/"); i >= 0 {
		dir, base = name[:i+1], name[i+1:]
	}
	base, _, _ = strings.Cut(base, ".")
	var found []*sourceFunc
	for node, fn := range s.nodes {
		from, to := s.fset.Position(node.Pos()), s.fset.Position(node.End())
		if filepath.Base(from.Filename) == file && from.Line <= line && line <= to.Line && (dir+base == "main" || fn.pkg == dir+base) {
			found = append(found, fn)
		}
	}
	slices.SortFunc(found, func(a, b *sourceFunc) int { return cmp.Compare(b.node.Pos(), a.node.Pos()) })
	return found
}

// methodValue is the method behind a method value, which the runtime names
// "main.(*T).Method-fm" and gives no line.
func (s *commandSource) methodValue(name string) []*sourceFunc {
	_, method, ok := strings.Cut(strings.TrimSuffix(name, "-fm"), "(*")
	if !ok || !strings.HasSuffix(name, "-fm") {
		return nil
	}
	var found []*sourceFunc
	for full, fn := range s.funcs {
		if strings.HasSuffix(full, "."+method) {
			found = append(found, fn)
		}
	}
	if len(found) != 1 {
		return nil
	}
	return found
}

// callsParameterOf reports a use in fn of a function parameter of maker.
func (tr *commandTrace) callsParameterOf(fn, maker *sourceFunc) bool {
	found := false
	ast.Inspect(fn.body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			if obj := tr.info.Uses[id]; obj != nil && tr.owner[obj].fn == maker {
				if _, ok := obj.Type().Underlying().(*types.Signature); ok && !returnsClient(obj.Type()) {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// returnsClient reports a function whose result is used, such as one that
// opens a connection: it prints nothing.
func returnsClient(t types.Type) bool {
	results := t.Underlying().(*types.Signature).Results()
	return results.Len() > 0 && !isError(results.At(0).Type())
}

func isError(t types.Type) bool { return types.Identical(t, types.Universe.Lookup("error").Type()) }

// callsNaming are the calls of maker with the name of a command as the first
// word of an argument, and with its short text where that is known.
func (s *commandSource) callsNaming(maker *sourceFunc, name, short string) []*ast.CallExpr {
	var sites []*ast.CallExpr
	for node := range s.nodes {
		decl, ok := node.(*ast.FuncDecl)
		if !ok || decl.Body == nil || s.funcs[s.nodes[node].name] != s.nodes[node] {
			continue
		}
		ast.Inspect(decl.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if fn := s.callee(call); fn == nil || s.funcs[fn.FullName()] != maker {
				return true
			}
			named, described := false, short == ""
			for _, arg := range call.Args {
				if text, ok := s.constantText(arg); ok {
					first, _, _ := strings.Cut(text, " ")
					named = named || first == name
					described = described || text == short
				}
			}
			if named && described {
				sites = append(sites, call)
			}
			return true
		})
	}
	return sites
}

func (tr *commandTrace) reach(fn *sourceFunc) {
	if fn == nil || fn.body == nil || tr.reached[fn] {
		return
	}
	tr.reached[fn] = true
	tr.reachIn(fn.body)
}

// reachIn follows every function named in n. A function in a variable or a
// field is followed to the values the source gives it.
func (tr *commandTrace) reachIn(n ast.Node) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			tr.reached[tr.nodes[n]] = true
		case *ast.CallExpr:
			tr.calls = append(tr.calls, n)
			tr.exitCode(n)
		case *ast.CompositeLit:
			tr.exitLiteral(n)
		case *ast.Ident:
			switch obj := tr.info.Uses[n].(type) {
			case *types.Func:
				declared, several := tr.source(obj.Origin())
				if several && strings.Contains(types.TypeString(obj.Type(), nil), "io.Writer") {
					tr.unknown[obj.Name()+" is a method of several types"] = true
				}
				tr.reach(declared)
			case *types.Var:
				if _, ok := obj.Type().Underlying().(*types.Signature); !ok || returnsClient(obj.Type()) {
					return true
				}
				if obj.IsField() && len(tr.defs[obj]) > 1 {
					return true
				}
				for _, d := range tr.defs[obj] {
					if lit, ok := ast.Unparen(d.expr).(*ast.FuncLit); ok {
						if fn := tr.nodes[lit]; !tr.reached[fn] {
							tr.reach(fn)
						}
					} else if id, ok := ast.Unparen(d.expr).(*ast.Ident); ok {
						if fn, ok := tr.info.Uses[id].(*types.Func); ok {
							tr.reach(tr.funcs[fn.Origin().FullName()])
						}
					}
				}
			}
		}
		return true
	})
}

func (tr *commandTrace) exitCode(call *ast.CallExpr) {
	if fn := tr.callee(call); fn != nil && fn.FullName() == "os.Exit" {
		tr.addExit(call.Args[0])
	}
}

func (tr *commandTrace) addExit(e ast.Expr) {
	if v := tr.info.Types[e].Value; v != nil {
		tr.exits[v.ExactString()] = true
		return
	}
	tr.exits["own"] = true
}

// exitLiteral records an error that names its exit code: the Code field of
// cli.ExitError, or the constant its ExitCode method returns.
func (tr *commandTrace) exitLiteral(lit *ast.CompositeLit) {
	named, ok := types.Unalias(tr.typeOf(lit)).(*types.Named)
	if !ok {
		return
	}
	method, _, _ := types.LookupFieldOrMethod(types.NewPointer(named), true, named.Obj().Pkg(), "ExitCode")
	if fn, ok := method.(*types.Func); ok && tr.funcs[fn.FullName()] != nil {
		for _, value := range tr.returned(tr.funcs[fn.FullName()], 0) {
			tr.addExit(value)
		}
		return
	}
	if named.Obj().Name() != "ExitError" {
		return
	}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Code" {
				tr.addExit(kv.Value)
			}
		}
	}
}

// returned are the expressions a function returns as its result i.
func (tr *commandTrace) returned(fn *sourceFunc, i int) []ast.Expr {
	var values []ast.Expr
	if fn.body == nil {
		return nil
	}
	ast.Inspect(fn.body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			if i < len(n.Results) {
				values = append(values, n.Results[i])
			}
		}
		return true
	})
	return values
}

var yamlPackage = regexp.MustCompile(`(^|[/.])yaml(\.v\d+)?(/|$)`)

// sinks follows each value that is written as a JSON or YAML document.
func (tr *commandTrace) sinks() {
	var yamlValues []ast.Expr
	found := false
	for _, call := range tr.calls {
		fn := tr.callee(call)
		if fn == nil || fn.Pkg() == nil || len(call.Args) == 0 {
			continue
		}
		pkg, name := fn.Pkg().Path(), fn.Name()
		switch {
		case strings.HasSuffix(pkg, "/pkg/cli") && (name == "Print" || name == "Output") && strings.Contains(pkg, "go-trusted-platform"),
			pkg == "encoding/json" && (name == "Encode" || name == "MarshalIndent"):
			found = true
			tr.value(call.Args[0], "")
		case strings.HasSuffix(pkg, "encoding/protojson") && name == "Marshal":
			found = true
			tr.message(call)
		case yamlPackage.MatchString(pkg) && (name == "Encode" || name == "Marshal"):
			yamlValues = append(yamlValues, call.Args[0])
		}
	}
	if !found {
		for _, v := range yamlValues {
			tr.value(v, "")
		}
	}
	if (found || len(yamlValues) > 0) && len(tr.fields)+len(tr.unknown) == 0 && !tr.empty {
		tr.unknown["the value it prints could not be followed"] = true
	}
}

// message follows a protobuf message written with the field names of its
// .proto file, which are those of its json tags.
func (tr *commandTrace) message(call *ast.CallExpr) {
	named := false
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		options := []ast.Expr{sel.X}
		if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
			for _, d := range tr.defs[tr.object(id)] {
				options = append(options, d.expr)
			}
		}
		for _, o := range options {
			if lit, ok := ast.Unparen(o).(*ast.CompositeLit); ok {
				for _, elt := range lit.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok && types.ExprString(kv.Key) == "UseProtoNames" && types.ExprString(kv.Value) == "true" {
						named = true
					}
				}
			}
		}
	}
	if !named {
		tr.unknown["a protobuf message with the names of protojson"] = true
		return
	}
	tr.value(call.Args[0], "")
}

// loose reports a type that does not name its fields: an interface, a map,
// raw bytes, or a list of these.
func loose(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Interface:
		return true
	case *types.Map:
		return true
	case *types.Slice:
		if b, ok := u.Elem().Underlying().(*types.Basic); ok && b.Kind() == types.Byte {
			return true
		}
		return loose(u.Elem())
	case *types.Pointer:
		return loose(u.Elem())
	}
	_, param := types.Unalias(t).(*types.TypeParam)
	return param
}

func (tr *commandTrace) add(path string) {
	path = strings.TrimPrefix(path, ".")
	if path == "" {
		path = "(value)"
	}
	tr.fields[path] = true
}

// lost records a value whose fields the source does not name. Below a named
// field the name is still known.
func (tr *commandTrace) lost(e ast.Expr, path string) {
	if m, ok := tr.typeOf(e).Underlying().(*types.Map); ok && !loose(m.Elem()) {
		tr.typed(m, path, nil)
		return
	}
	if strings.Contains(path, ".") {
		tr.add(path)
		return
	}
	text := types.ExprString(e)
	if len(text) > 60 {
		text = text[:60] + "..."
	}
	tr.unknown["the fields of "+strings.Join(strings.Fields(text), " ")+" are not named in the source"] = true
}

// value records the fields of an expression that is printed at path.
func (tr *commandTrace) value(e ast.Expr, path string) {
	e = ast.Unparen(e)
	key := fmt.Sprintf("%d %d %s", e.Pos(), e.End(), path)
	if tr.seen[key] || strings.Count(path, ".") > 8 {
		return
	}
	tr.seen[key] = true
	tv := tr.info.Types[e]
	if id, ok := e.(*ast.Ident); ok {
		if _, isNil := tr.info.Uses[id].(*types.Nil); isNil {
			return
		}
	}
	t := tr.typeOf(e)
	if param, ok := types.Unalias(t).(*types.TypeParam); ok && tr.instance(param, path) {
		return
	}
	if tv.Value != nil || !loose(t) {
		tr.typed(t, path, nil)
		return
	}
	switch e := e.(type) {
	case *ast.CompositeLit:
		tr.literal(e, path)
	case *ast.UnaryExpr:
		tr.value(e.X, path)
	case *ast.StarExpr:
		tr.value(e.X, path)
	case *ast.Ident:
		tr.variable(e, path)
	case *ast.CallExpr:
		tr.call(e, 0, path)
	case *ast.SliceExpr:
		tr.value(e.X, path)
	case *ast.IndexExpr:
		tr.lost(e, path)
	default:
		tr.lost(e, path)
	}
}

// instance records the types the calls of the command give a type parameter.
func (tr *commandTrace) instance(param *types.TypeParam, path string) bool {
	found := false
	for _, call := range tr.calls {
		fn := tr.callee(call)
		if fn == nil {
			continue
		}
		params := fn.Type().(*types.Signature).TypeParams()
		if params.Len() <= param.Index() || params.At(param.Index()) != param {
			continue
		}
		fun := ast.Unparen(call.Fun)
		if index, ok := fun.(*ast.IndexExpr); ok {
			fun = index.X
		} else if index, ok := fun.(*ast.IndexListExpr); ok {
			fun = index.X
		}
		id, ok := fun.(*ast.Ident)
		if !ok {
			continue
		}
		if args := tr.info.Instances[id].TypeArgs; args.Len() > param.Index() {
			found = true
			if outer, ok := types.Unalias(args.At(param.Index())).(*types.TypeParam); !ok {
				tr.typed(args.At(param.Index()), path, nil)
			} else if outer != param {
				tr.instance(outer, path)
			}
		}
	}
	return found
}

func (tr *commandTrace) literal(lit *ast.CompositeLit, path string) {
	_, isMap := tr.typeOf(lit).Underlying().(*types.Map)
	for _, elt := range lit.Elts {
		kv, keyed := elt.(*ast.KeyValueExpr)
		switch {
		case isMap && keyed:
			if text, ok := tr.constantText(kv.Key); ok {
				tr.add(path + "." + text)
				tr.value(kv.Value, path+"."+text)
			} else {
				tr.value(kv.Value, path+"{}")
			}
		case keyed:
			tr.value(kv.Value, path+"[]")
		default:
			tr.value(elt, path+"[]")
		}
	}
}

func (tr *commandTrace) variable(id *ast.Ident, path string) {
	obj := tr.object(id)
	if obj == nil {
		return
	}
	if p, ok := tr.owner[obj]; ok {
		if !tr.arguments(p, path) {
			tr.lost(id, path)
		}
		return
	}
	defs := tr.defs[obj]
	if len(defs) == 0 {
		if v, ok := obj.(*types.Var); !ok || v.IsField() {
			tr.lost(id, path)
		}
		return // declared without a value: nil
	}
	for _, d := range defs {
		switch {
		case strings.HasPrefix(d.path, "."):
			tr.add(path + d.path)
			tr.value(d.expr, path+d.path)
		case d.path == "[]":
			tr.lost(id, path)
		case isTuple(tr.typeOf(d.expr)):
			if call, ok := ast.Unparen(d.expr).(*ast.CallExpr); ok {
				tr.call(call, d.index, path)
			} else if d.index == 0 {
				tr.lost(id, path) // from a map or a type assertion
			}
		default:
			tr.value(d.expr, path+d.path)
		}
	}
}

func isTuple(t types.Type) bool {
	_, ok := t.(*types.Tuple)
	return ok
}

// arguments follows a parameter to the calls the command makes.
func (tr *commandTrace) arguments(p paramOf, path string) bool {
	found := false
	for _, call := range tr.calls {
		var target *sourceFunc
		if fn := tr.callee(call); fn != nil {
			target, _ = tr.source(fn)
		} else if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
			for _, d := range tr.defs[tr.object(id)] {
				if lit, ok := ast.Unparen(d.expr).(*ast.FuncLit); ok && tr.nodes[lit] == p.fn {
					target = p.fn
				}
			}
		}
		if target != p.fn || p.index >= len(call.Args) {
			continue
		}
		found = true
		if !p.variadic || call.Ellipsis.IsValid() {
			tr.value(call.Args[p.index], path)
			continue
		}
		for _, arg := range call.Args[p.index:] {
			tr.value(arg, path+"[]")
		}
	}
	return found
}

// call follows result i of a call.
func (tr *commandTrace) call(call *ast.CallExpr, i int, path string) {
	if tr.info.Types[call.Fun].IsType() {
		if len(call.Args) == 1 {
			tr.value(call.Args[0], path)
		}
		return
	}
	if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
		switch tr.info.Uses[id].(type) {
		case *types.Builtin:
			if id.Name == "append" {
				tr.value(call.Args[0], path)
				for _, arg := range call.Args[1:] {
					if call.Ellipsis.IsValid() {
						tr.value(arg, path)
					} else {
						tr.value(arg, path+"[]")
					}
				}
			}
			return // make and new hold nothing yet
		}
	}
	fn := tr.callee(call)
	if fn == nil {
		tr.lost(call, path)
		return
	}
	if fn.Pkg() != nil && strings.HasSuffix(fn.Pkg().Path(), "encoding/protojson") {
		return // a sink of its own
	}
	if fn.FullName() == "encoding/json.Marshal" {
		tr.value(call.Args[0], path)
		return
	}
	if results := fn.Type().(*types.Signature).Results(); i < results.Len() && !loose(results.At(i).Type()) {
		tr.typed(results.At(i).Type(), path, nil)
		return
	}
	source, _ := tr.source(fn)
	if source == nil {
		tr.lost(call, path)
		return
	}
	tr.reach(source)
	for _, value := range tr.returned(source, i) {
		tr.value(value, path)
	}
}

// typed records the fields a type names in JSON.
func (tr *commandTrace) typed(t types.Type, path string, within []types.Type) {
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	if named, ok := types.Unalias(t).(*types.Named); ok {
		if named.Obj().Name() == "TableData" {
			return // the table form of a result that is printed as data as well
		}
		if pkg := named.Obj().Pkg(); pkg != nil && (strings.HasSuffix(pkg.Path(), "/timestamppb") || strings.HasSuffix(pkg.Path(), "/durationpb")) {
			tr.add(path) // one text in the JSON of a message
			return
		}
		for _, method := range []string{"MarshalJSON", "MarshalText"} {
			if m, _, _ := types.LookupFieldOrMethod(types.NewPointer(named), true, named.Obj().Pkg(), method); m != nil {
				if _, ok := m.(*types.Func); ok {
					if path == "" {
						tr.unknown[named.Obj().Name()+" writes its own JSON"] = true
						return
					}
					tr.add(path)
					return
				}
			}
		}
	}
	if slices.ContainsFunc(within, func(o types.Type) bool { return types.Identical(o, t) }) {
		tr.add(path)
		return
	}
	within = append(slices.Clone(within), t)
	switch u := t.Underlying().(type) {
	case *types.Struct:
		tr.structFields(u, path, within)
	case *types.Slice:
		if b, ok := u.Elem().Underlying().(*types.Basic); ok && b.Kind() == types.Byte {
			tr.add(path)
			return
		}
		tr.typed(u.Elem(), path+"[]", within)
	case *types.Array:
		tr.typed(u.Elem(), path+"[]", within)
	case *types.Map:
		tr.typed(u.Elem(), path+"{}", within)
	default:
		tr.add(path)
	}
}

func (tr *commandTrace) structFields(u *types.Struct, path string, within []types.Type) {
	tr.empty = tr.empty || u.NumFields() == 0 || path == ""
	for i := range u.NumFields() {
		f := u.Field(i)
		if choice := reflect.StructTag(u.Tag(i)).Get("protobuf_oneof"); choice != "" {
			tr.unknown["the choice "+choice+" of a message"] = true
			continue
		}
		tag, _, _ := strings.Cut(reflect.StructTag(u.Tag(i)).Get("json"), ",")
		if f.Embedded() && tag == "" {
			tr.typed(f.Type(), path, within)
			continue
		}
		if !f.Exported() || tag == "-" {
			continue
		}
		if tag == "" {
			tag = f.Name()
		}
		tr.typed(f.Type(), path+"."+tag, within)
	}
}
