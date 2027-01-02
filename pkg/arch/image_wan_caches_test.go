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

package arch

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/require"
)

// Image builds go through the WAN caches (#2859): every Dockerfile RUN that
// runs apt-get mounts the BuildKit secret aptproxy, reads it from
// aptProxySecret and, when it is set, writes it as Acquire::http::Proxy into
// aptProxyConf inside that same RUN, then removes the file, so the image keeps
// no proxy. The address never travels as a build argument or ENV, which
// BuildKit would record in the image history and build metadata (#2953). Every
// RUN that runs `npm ci` or `npm install` takes ARG NPM_CONFIG_REGISTRY, which
// npm reads from its environment. No Dockerfile runs npm since the web console
// left this repository, so the Makefile passes the aptproxy secret alone, and
// only when APT_PROXY is set.
const (
	aptProxyConf   = "/etc/apt/apt.conf.d/00apt-proxy"
	aptProxyName   = "APT_PROXY"
	aptProxyID     = "aptproxy"
	aptProxySecret = "/run/secrets/" + aptProxyID
	npmRegistryArg = "NPM_CONFIG_REGISTRY"

	// minAptDockerfiles is the Dockerfiles that run apt-get today (Infra's
	// count in #2859, without the two of a removed copy of the localhost
	// example); fewer means the walk missed them. There is no npm
	// floor: the Dockerfiles that ran npm were the web console's, deleted
	// with it, and any Dockerfile that runs npm still has to take the registry.
	minAptDockerfiles = 10
)

var (
	aptGetCommand  = regexp.MustCompile(`\bapt-get\s+(update|upgrade|install|dist-upgrade)\b`)
	npmInstallWord = regexp.MustCompile(`\bnpm\s+(ci|install)\b`)

	// aptProxyRead is the shell statement that takes APT_PROXY from the mounted
	// secret, empty when the build passes none.
	aptProxyRead = regexp.MustCompile(`(?:^|[\s;])APT_PROXY="\$\(cat\s+` + regexp.QuoteMeta(aptProxySecret) + `(?:\s+2>\s*/dev/null)?(?:\s*\|\|\s*(?::|true))?\s*\)"\s*;`)
	// aptProxyWrite is the statement that writes that value, and nothing else,
	// into aptProxyConf when it is set. It has to follow aptProxyRead directly:
	// a statement in between could give APT_PROXY another value.
	aptProxyWrite = regexp.MustCompile(`^\s*if\s+\[\s+-n\s+"\$APT_PROXY"\s+\]\s*;\s*then\s+` +
		`printf\s+'Acquire::http::Proxy "%s";\\n'\s+"\$APT_PROXY"\s*>\s*` + regexp.QuoteMeta(aptProxyConf) + `\s*;\s*fi\s*(?:;|&&)`)
	aptProxyRedirect = regexp.MustCompile(`>\s*` + regexp.QuoteMeta(aptProxyConf))
)

// dockerRun is one RUN instruction of a Dockerfile: its text with the line
// continuations joined, and the ARGs its stage declared before it.
type dockerRun struct {
	Line int
	Text string
	Args map[string]bool
}

// dockerInstruction is one instruction of a Dockerfile: its upper-cased word
// and the rest of its text, with the line continuations joined and, for a RUN,
// its here-documents appended. Names holds the variables an ARG or ENV
// declares.
type dockerInstruction struct {
	Line  int
	Word  string
	Rest  string
	Names []string
}

var (
	dockerDirective = regexp.MustCompile(`^#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.+?)\s*$`)
	dockerHeredoc   = regexp.MustCompile(`(?:^|\s)\d*<<(-?)["']?([A-Za-z_][\w.]*)["']?(?:\s|$)`)
)

// dockerfileEscape returns the escape character of a Dockerfile: a backslash,
// or the one its escape parser directive names. Directives come before every
// other line.
func dockerfileEscape(lines []string) byte {
	for _, line := range lines {
		m := dockerDirective.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			break
		}
		if strings.EqualFold(m[1], "escape") && m[2] == "`" {
			return '`'
		}
	}
	return '\\'
}

// cutSpace splits text at its first run of whitespace of any kind.
func cutSpace(text string) (word, rest string) {
	text = strings.TrimSpace(text)
	if i := strings.IndexFunc(text, unicode.IsSpace); i >= 0 {
		return text[:i], strings.TrimSpace(text[i:])
	}
	return text, ""
}

// dockerfileSteps returns every instruction of a Dockerfile in order. An
// ONBUILD instruction is returned as the instruction it triggers. Comment and
// empty lines inside a continued instruction are dropped, and continued lines
// are joined with nothing between them, as BuildKit does.
func dockerfileSteps(data string) []dockerInstruction {
	var out []dockerInstruction
	lines := strings.Split(data, "\n")
	escape := dockerfileEscape(lines)
	for i := 0; i < len(lines); i++ {
		start := i
		var joined strings.Builder
		for ; i < len(lines); i++ {
			line := strings.TrimRightFunc(lines[i], unicode.IsSpace)
			if trimmed := strings.TrimSpace(line); trimmed == "" || trimmed[0] == '#' {
				if joined.Len() == 0 {
					break
				}
				continue
			}
			if line[len(line)-1] != escape {
				joined.WriteString(line)
				break
			}
			joined.WriteString(line[:len(line)-1])
		}
		word, rest := cutSpace(joined.String())
		if word == "" {
			continue
		}
		word = strings.ToUpper(word)
		if word == "ONBUILD" {
			word, rest = cutSpace(rest)
			word = strings.ToUpper(word)
		}
		in := dockerInstruction{Line: start + 1, Word: word, Rest: rest}
		switch word {
		case "ARG", "ENV":
			in.Names = declaredNames(word, rest, escape)
		case "RUN", "COPY", "ADD":
			for _, doc := range dockerHeredoc.FindAllStringSubmatch(rest, -1) {
				for i++; i < len(lines); i++ {
					line := strings.TrimSuffix(lines[i], "\r")
					if doc[1] == "-" {
						line = strings.TrimLeft(line, "\t")
					}
					if line == doc[2] {
						break
					}
					if word == "RUN" {
						in.Rest += "\n" + line
					}
				}
			}
		}
		out = append(out, in)
	}
	return out
}

// declaredNames returns the variables an ARG or ENV instruction declares. ENV's
// legacy form, whose first word has no "=", declares that word alone: the rest
// of the line is its value.
func declaredNames(word, rest string, escape byte) []string {
	words := dockerWords(rest, escape)
	if word == "ENV" && len(words) > 0 && !strings.Contains(words[0], "=") {
		words = words[:1]
	}
	names := make([]string, 0, len(words))
	for _, decl := range words {
		key, _, _ := strings.Cut(decl, "=")
		names = append(names, strings.Trim(key, `"'`))
	}
	return names
}

// dockerWords splits an instruction's text at the whitespace outside quotes,
// keeping quotes and escapes in the words.
func dockerWords(text string, escape byte) []string {
	var words []string
	var word strings.Builder
	var quote byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == escape && quote != '\'' && i+1 < len(text):
			word.WriteByte(c)
			i++
			word.WriteByte(text[i])
			continue
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case unicode.IsSpace(rune(c)):
			if word.Len() > 0 {
				words = append(words, word.String())
				word.Reset()
			}
			continue
		}
		word.WriteByte(c)
	}
	if word.Len() > 0 {
		words = append(words, word.String())
	}
	return words
}

// mountsSecret reports whether a RUN's flags mount the BuildKit secret id at
// its default path, /run/secrets/<id>. A --mount after the first word of the
// command is an argument of the command and mounts nothing.
func mountsSecret(run, id string) bool {
	for _, field := range strings.Fields(run) {
		if !strings.HasPrefix(field, "--") {
			return false
		}
		opts, ok := strings.CutPrefix(field, "--mount=")
		if !ok {
			continue
		}
		set := map[string]string{}
		for _, opt := range strings.Split(opts, ",") {
			key, value, _ := strings.Cut(opt, "=")
			set[key] = value
		}
		path := "/run/secrets/" + id
		for _, key := range []string{"target", "dst", "destination"} {
			if value, ok := set[key]; ok {
				path = value
			}
		}
		// With env= the secret is an environment variable, and a file only
		// when a target is given too; the RUNs read the file.
		_, asEnv := set["env"]
		if set["type"] == "secret" && set["id"] == id && path == "/run/secrets/"+id && !asEnv {
			return true
		}
	}
	return false
}

// dockerfileRuns returns every RUN instruction of a Dockerfile. A FROM starts
// a new stage, whose RUNs see only the ARGs declared after it.
func dockerfileRuns(data string) []dockerRun {
	var runs []dockerRun
	args := map[string]bool{}
	for _, in := range dockerfileSteps(data) {
		switch in.Word {
		case "FROM":
			args = map[string]bool{}
		case "ARG":
			for _, name := range in.Names {
				args[name] = true
			}
		case "RUN":
			seen := make(map[string]bool, len(args))
			for k := range args {
				seen[k] = true
			}
			runs = append(runs, dockerRun{Line: in.Line, Text: in.Rest, Args: seen})
		}
	}
	return runs
}

// dockerfileCacheFindings reports every ARG or ENV named APT_PROXY, every
// apt-get RUN that does not go through the aptproxy secret and every npm RUN without NPM_CONFIG_REGISTRY, and whether the file
// runs apt-get and npm at all.
func dockerfileCacheFindings(rel, data string) (findings []string, apt, npm bool) {
	for _, in := range dockerfileSteps(data) {
		if slices.Contains(in.Names, aptProxyName) {
			findings = append(findings, fmt.Sprintf("%s:%d: the Dockerfile declares %s as an %s, which the image history and build metadata record; it must arrive only as the secret %s", rel, in.Line, aptProxyName, in.Word, aptProxyID))
		}
	}
	for _, run := range dockerfileRuns(data) {
		if aptGetCommand.MatchString(run.Text) {
			apt = true
			var written bool
			read := aptProxyRead.FindStringIndex(run.Text)
			if read != nil {
				written = aptProxyWrite.MatchString(run.Text[read[1]:])
			}
			writes := aptProxyRedirect.FindAllStringIndex(run.Text, -1)
			remove := strings.LastIndex(run.Text, "rm -f "+aptProxyConf)
			gets := aptGetCommand.FindAllStringIndex(run.Text, -1)
			first, last := gets[0][0], gets[len(gets)-1][0]
			switch {
			case !mountsSecret(run.Text, aptProxyID):
				findings = append(findings, fmt.Sprintf("%s:%d: the RUN runs apt-get but mounts no secret %s", rel, run.Line, aptProxyID))
			case read == nil:
				findings = append(findings, fmt.Sprintf("%s:%d: the RUN mounts the secret %s but does not read APT_PROXY from %s", rel, run.Line, aptProxyID, aptProxySecret))
			case len(writes) > 0 && writes[0][0] > first:
				findings = append(findings, fmt.Sprintf("%s:%d: the RUN writes %s after its first apt-get", rel, run.Line, aptProxyConf))
			case !written || len(writes) != 1:
				findings = append(findings, fmt.Sprintf("%s:%d: the RUN does not write a set %s, as the secret gave it, as Acquire::http::Proxy into %s and nothing else there", rel, run.Line, aptProxyName, aptProxyConf))
			case remove < last:
				findings = append(findings, fmt.Sprintf("%s:%d: the RUN does not remove %s after its last apt-get, so the image keeps the proxy", rel, run.Line, aptProxyConf))
			}
		}
		if npmInstallWord.MatchString(run.Text) {
			npm = true
			if !run.Args[npmRegistryArg] {
				findings = append(findings, fmt.Sprintf("%s:%d: the RUN runs npm ci/install but its stage declares no ARG %s", rel, run.Line, npmRegistryArg))
			}
		}
	}
	return findings, apt, npm
}

func TestDockerfilesTakeTheAptAndNpmCaches(t *testing.T) {
	root := repoRoot(t)
	aptFiles, npmFiles := 0, 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "work", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasPrefix(d.Name(), "Dockerfile") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		findings, apt, npm := dockerfileCacheFindings(rel, string(data))
		for _, f := range findings {
			t.Error(f)
		}
		if apt {
			aptFiles++
		}
		if npm {
			npmFiles++
		}
		return nil
	})
	require.NoError(t, err)
	require.GreaterOrEqual(t, aptFiles, minAptDockerfiles, "too few Dockerfiles run apt-get")
	t.Logf("%d Dockerfiles run apt-get, %d run npm", aptFiles, npmFiles)
}

func TestDockerfileCacheFindingsRefuseAnUnwiredRun(t *testing.T) {
	const wired = `FROM debian:bookworm
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; \
    if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y curl \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy
ARG NPM_CONFIG_REGISTRY=https://registry.npmjs.org/
RUN npm ci
`
	findings, apt, npm := dockerfileCacheFindings("wired", wired)
	require.Empty(t, findings)
	require.True(t, apt)
	require.True(t, npm)

	const mount = `--mount=type=secret,id=aptproxy`
	const read = `APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; `
	const write = `if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; `
	const remove = `rm -f /etc/apt/apt.conf.d/00apt-proxy`
	wiredRun := "RUN " + mount + " " + read + write + "apt-get update && " + remove + "\n"
	cases := map[string]struct {
		file string
		want string
	}{
		"no secret mount": {
			file: "FROM debian\nRUN apt-get update\n",
			want: "wired:2: the RUN runs apt-get but mounts no secret aptproxy",
		},
		"a mount of another secret": {
			file: "FROM debian\nRUN --mount=type=secret,id=goproxy " + read + write + "apt-get update && " + remove + "\n",
			want: "mounts no secret aptproxy",
		},
		"a cache mount named aptproxy": {
			file: "FROM debian\nRUN --mount=type=cache,id=aptproxy,target=/var/cache/apt " + read + write + "apt-get update && " + remove + "\n",
			want: "mounts no secret aptproxy",
		},
		"secret mounted but never read": {
			file: "FROM debian\nRUN " + mount + " " + write + "apt-get update && " + remove + "\n",
			want: "wired:2: the RUN mounts the secret aptproxy but does not read APT_PROXY from /run/secrets/aptproxy",
		},
		"secret read but no proxy file": {
			file: "FROM debian\nRUN " + mount + " " + read + "apt-get update && apt-get install -y curl\n",
			want: "does not write a set APT_PROXY",
		},
		"proxy file written unguarded": {
			file: "FROM debian\nRUN " + mount + " " + read + "printf 'Acquire::http::Proxy \"%s\";' \"$APT_PROXY\" > /etc/apt/apt.conf.d/00apt-proxy; apt-get update && " + remove + "\n",
			want: "does not write a set APT_PROXY",
		},
		"secret mounted at another path": {
			file: "FROM debian\nRUN " + mount + ",target=/tmp/proxy " + read + write + "apt-get update && " + remove + "\n",
			want: "mounts no secret aptproxy",
		},
		"secret mounted as a variable": {
			file: "FROM debian\nRUN " + mount + ",env=OTHER " + read + write + "apt-get update && " + remove + "\n",
			want: "mounts no secret aptproxy",
		},
		"a mount flag inside the command": {
			file: "FROM debian\nRUN echo " + mount + " ; " + read + write + "apt-get update && " + remove + "\n",
			want: "mounts no secret aptproxy",
		},
		"another secret's path read": {
			file: "FROM debian\nRUN " + mount + " " + strings.ReplaceAll(read, "secrets/aptproxy", "secrets/aptproxy-old") + write + "apt-get update && " + remove + "\n",
			want: "does not read APT_PROXY from /run/secrets/aptproxy",
		},
		"secret path named but not read": {
			file: "FROM debian\nRUN " + mount + " " + `echo /run/secrets/aptproxy; APT_PROXY="http://cache:3142"; ` + write + "apt-get update && " + remove + "\n",
			want: "does not read APT_PROXY from /run/secrets/aptproxy",
		},
		"secret read into another variable": {
			file: "FROM debian\nRUN " + mount + " OTHER_" + read + write + "apt-get update && " + remove + "\n",
			want: "does not read APT_PROXY from /run/secrets/aptproxy",
		},
		"hard-coded proxy value": {
			file: "FROM debian\nRUN " + mount + " " + read + strings.ReplaceAll(write, `"%s";\n' "$APT_PROXY"`, `"http://cache:3142";\n'`) + "apt-get update && " + remove + "\n",
			want: "does not write a set APT_PROXY",
		},
		"another variable's value written": {
			file: "FROM debian\nRUN " + mount + " " + read + strings.ReplaceAll(write, `\n' "$APT_PROXY"`, `\n' "$OTHER"`) + "apt-get update && " + remove + "\n",
			want: "does not write a set APT_PROXY",
		},
		"value replaced after the read": {
			file: "FROM debian\nRUN " + mount + " " + read + `APT_PROXY="http://cache:3142"; ` + write + "apt-get update && " + remove + "\n",
			want: "does not write a set APT_PROXY",
		},
		"proxy file overwritten": {
			file: "FROM debian\nRUN " + mount + " " + read + write + `echo 'Acquire::http::Proxy "http://cache:3142";' > /etc/apt/apt.conf.d/00apt-proxy; ` + "apt-get update && " + remove + "\n",
			want: "does not write a set APT_PROXY",
		},
		"another apt setting written": {
			file: "FROM debian\nRUN " + mount + " " + read + strings.ReplaceAll(write, "http::Proxy", "https::Proxy") + "apt-get update && " + remove + "\n",
			want: "does not write a set APT_PROXY",
		},
		"proxy file after apt-get": {
			file: "FROM debian\nRUN " + mount + " " + read + "apt-get update; " + write + remove + "\n",
			want: "after its first apt-get",
		},
		"proxy kept in the image": {
			file: "FROM debian\nRUN " + mount + " " + read + write + "apt-get update\n",
			want: "does not remove",
		},
		"proxy removed before the last apt-get": {
			file: "FROM debian\nRUN " + mount + " " + read + write + "apt-get update && " + remove + " && apt-get install -y curl\n",
			want: "after its last apt-get",
		},
		"an ARG APT_PROXY": {
			file: "FROM debian\nARG APT_PROXY\n" + wiredRun,
			want: "wired:2: the Dockerfile declares APT_PROXY as an ARG",
		},
		"an ARG APT_PROXY with a default": {
			file: "FROM debian\nARG OTHER=1 APT_PROXY=http://cache:3142\n" + wiredRun,
			want: "declares APT_PROXY as an ARG",
		},
		"an ENV APT_PROXY": {
			file: "FROM debian\nENV APT_PROXY=http://cache:3142\n" + wiredRun,
			want: "wired:2: the Dockerfile declares APT_PROXY as an ENV",
		},
		"an ENV APT_PROXY in the legacy form": {
			file: "FROM debian\nENV APT_PROXY http://cache:3142\n" + wiredRun,
			want: "declares APT_PROXY as an ENV",
		},
		"npm without the registry": {
			file: "FROM node\nRUN cd web && \\\n    npm install\n",
			want: "wired:2: the RUN runs npm ci/install but its stage declares no ARG NPM_CONFIG_REGISTRY",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			findings, _, _ := dockerfileCacheFindings("wired", tc.file)
			require.Len(t, findings, 1)
			require.Contains(t, findings[0], tc.want)
		})
	}
}

// TestDockerfileStepsFollowDockerfileSyntax holds the parser to BuildKit's
// reading of whitespace, continuations, declaration keys and here-documents.
func TestDockerfileStepsFollowDockerfileSyntax(t *testing.T) {
	names := map[string]struct {
		file string
		want []string
	}{
		"tab after ARG":                 {"ARG\tAPT_PROXY\n", []string{"APT_PROXY"}},
		"tab after ENV":                 {"ENV\tAPT_PROXY=x\n", []string{"APT_PROXY"}},
		"tab in the legacy ENV":         {"ENV \t APT_PROXY\tx\n", []string{"APT_PROXY"}},
		"lower case and indented":       {"  env  A=1\t\tAPT_PROXY=x\n", []string{"A", "APT_PROXY"}},
		"several ARGs":                  {"ARG A B=2 APT_PROXY\n", []string{"A", "B", "APT_PROXY"}},
		"quoted key":                    {"ENV \"APT_PROXY\"=x\n", []string{"APT_PROXY"}},
		"legacy ENV value":              {"ENV NOTE set APT_PROXY or APT_PROXY=x\n", []string{"NOTE"}},
		"double-quoted value":           {"ENV NOTE=\"set APT_PROXY=x here\" B=1\n", []string{"NOTE", "B"}},
		"escaped quote in a value":      {"ENV NOTE=\"a \\\" APT_PROXY=x\" B=1\n", []string{"NOTE", "B"}},
		"single-quoted value":           {"ARG NOTE='a \\' APT_PROXY\n", []string{"NOTE", "APT_PROXY"}},
		"escaped space in a value":      {"ENV NOTE=a\\ APT_PROXY=x\n", []string{"NOTE"}},
		"continued declaration":         {"ENV A=1 \\\n\tAPT_PROXY=x\n", []string{"A", "APT_PROXY"}},
		"name split by a continuation":  {"ARG APT_\\\nPROXY\n", []string{"APT_PROXY"}},
		"comment inside a continuation": {"ENV A=1 \\\n# note\n\n  APT_PROXY=x\n", []string{"A", "APT_PROXY"}},
		"escape directive":              {"# escape=`\nENV A=C:\\ `\n  APT_PROXY=x\n", []string{"A", "APT_PROXY"}},
		"ONBUILD":                       {"ONBUILD\tARG APT_PROXY\n", []string{"APT_PROXY"}},
	}
	for name, tc := range names {
		t.Run(name, func(t *testing.T) {
			steps := dockerfileSteps(tc.file)
			require.Len(t, steps, 1)
			require.Equal(t, tc.want, steps[0].Names)
		})
	}

	steps := dockerfileSteps("FROM\tdebian\r\nRUN <<EOF\napt-get update\nENV APT_PROXY=x\nEOF\nCOPY <<-'A' /a\n\tARG APT_PROXY\n\tA\n# end\nrun\ttrue\n")
	require.Equal(t, []dockerInstruction{
		{Line: 1, Word: "FROM", Rest: "debian"},
		{Line: 2, Word: "RUN", Rest: "<<EOF\napt-get update\nENV APT_PROXY=x"},
		{Line: 6, Word: "COPY", Rest: "<<-'A' /a"},
		{Line: 10, Word: "RUN", Rest: "true"},
	}, steps)

	for name, file := range map[string]string{
		"tab after RUN":              "FROM debian\nRUN\tapt-get update\n",
		"apt-get in a here-document": "FROM debian\nRUN <<EOF\napt-get update\nEOF\n",
	} {
		t.Run(name, func(t *testing.T) {
			findings, apt, _ := dockerfileCacheFindings("wired", file)
			require.True(t, apt)
			require.Len(t, findings, 1)
			require.Contains(t, findings[0], "wired:2: the RUN runs apt-get but mounts no secret aptproxy")
		})
	}
}

var (
	shellSeparator = regexp.MustCompile(`\n|;|&&|\|\|`)
	dockerBuild    = regexp.MustCompile(`(?:^|\s)((?:[A-Za-z_]\w*=\S*\s+)*)docker\s+(buildx\s+)?build\s+(.*)$`)
)

// imageBuildFindings reports every docker build of a make -n output that does
// not take the secret aptproxy from the exported APT_PROXY, or that BuildKit,
// which alone reads secrets, may not run. It returns how many builds it saw.
func imageBuildFindings(output string) (findings []string, builds int) {
	for _, command := range shellSeparator.Split(strings.ReplaceAll(output, "\\\n", " "), -1) {
		m := dockerBuild.FindStringSubmatch(command)
		if m == nil {
			continue
		}
		builds++
		env, args := strings.Fields(m[1]), strings.Fields(m[3])
		secrets := 0
		for i, arg := range args {
			if arg == "--secret" && i+1 < len(args) && args[i+1] == "id="+aptProxyID+",env="+aptProxyName {
				secrets++
			}
		}
		if secrets != 1 {
			findings = append(findings, fmt.Sprintf("build %d passes the secret %s %d times, want once: %s", builds, aptProxyID, secrets, strings.TrimSpace(command)))
		}
		if m[2] == "" && !slices.Contains(env, "DOCKER_BUILDKIT=1") {
			findings = append(findings, fmt.Sprintf("build %d does not ask for BuildKit: %s", builds, strings.TrimSpace(command)))
		}
		for _, assignment := range env {
			if strings.HasPrefix(assignment, aptProxyName+"=") {
				findings = append(findings, fmt.Sprintf("build %d replaces the exported %s: %s", builds, aptProxyName, strings.TrimSpace(command)))
			}
		}
	}
	return findings, builds
}

func TestImageBuildFindingsCheckEachBuild(t *testing.T) {
	const secret = "--secret id=aptproxy,env=APT_PROXY "
	cases := map[string]struct {
		output string
		builds int
		want   string
	}{
		"both wired":             {"docker buildx build \\\n\t" + secret + "-t a .\nif x; then \\\n  DOCKER_BUILDKIT=1 docker build " + secret + "-t b . || exit 1; fi\n", 2, ""},
		"no build":               {"docker run --rm a\ndocker create b\n", 0, ""},
		"second without":         {"docker buildx build " + secret + "-t a .\ndocker buildx build -t b .\n", 2, "build 2 passes the secret aptproxy 0 times"},
		"first without, chained": {"docker buildx build -t a . && docker buildx build " + secret + "-t b .\n", 2, "build 1 passes the secret aptproxy 0 times"},
		"both on one build":      {"docker buildx build " + secret + secret + "-t a .\n", 1, "2 times"},
		"another source":         {"docker buildx build --secret id=aptproxy,env=OTHER -t a .\n", 1, "0 times"},
		"no BuildKit":            {"docker build " + secret + "-t a .\n", 1, "does not ask for BuildKit"},
		"variable replaced":      {"APT_PROXY= docker buildx build " + secret + "-t a .\n", 1, "replaces the exported APT_PROXY"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			findings, builds := imageBuildFindings(tc.output)
			require.Equal(t, tc.builds, builds)
			if tc.want == "" {
				require.Empty(t, findings)
				return
			}
			require.Len(t, findings, 1)
			require.Contains(t, findings[0], tc.want)
		})
	}
}

// TestMakefilePassesTheCacheBuildArgs drives the image builds of the top-level
// Makefile and of the standalone ones with make -n: when APT_PROXY is set,
// every docker build of the target takes it as the BuildKit secret aptproxy
// read from the exported variable, so neither the address nor an APT_PROXY
// build argument is on the command line; nothing is passed when it is empty;
// and no build takes NPM_CONFIG_REGISTRY (no image runs npm), even with it in
// the environment.
func TestMakefilePassesTheCacheBuildArgs(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	root := repoRoot(t)
	const proxy, registry = "http://apt-cache.example:3142", "http://npm-cache.example:4873/"
	const nfs, pxe, platform = "build/docker/nfs-server", "build/docker/pxe-server", "build/docker/trusted-platform"
	dryRun := func(t *testing.T, dir, target string, vars ...string) string {
		t.Helper()
		args := append([]string{"-s", "-n", "-C", filepath.Join(root, dir), target, "APT_REFRESH=fixed", "MODULE_ENV_FILE=/nonexistent"}, vars...)
		cmd := exec.Command("make", args...)
		cmd.Env = append(os.Environ(), "APT_PROXY=", "NPM_CONFIG_REGISTRY=")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "make -n -C %s %s: %s", dir, target, out)
		return string(out)
	}
	// builds is the docker build commands the target issues; a loop over the
	// architectures is one command.
	for _, tc := range []struct {
		dir, target string
		builds      int
		vars        []string
	}{
		{dir: ".", target: "docker-build-toolchain", builds: 2},
		{dir: ".", target: "docker-build-integration", builds: 1},
		{dir: ".", target: "docker-build-it", builds: 1},
		{dir: ".", target: "build-devcontainer", builds: 1},
		{dir: ".", target: "docker-builder-load-amd64", builds: 1},
		{dir: ".", target: "docker-builder-load-amd64", builds: 1, vars: []string{"DOCKER_BUILDER_BASE=debian"}},
		{dir: ".", target: "docker-builder-load-aarch64", builds: 1},
		{dir: ".", target: "docker-builder-load-aarch64", builds: 1, vars: []string{"DOCKER_BUILDER_BASE=debian"}},
		{dir: ".", target: "docker-builder-push", builds: 2},
		{dir: ".", target: "ipsec-module-host", builds: 1},
		{dir: nfs, target: "build", builds: 1},
		{dir: nfs, target: "push", builds: 1},
		{dir: pxe, target: "build", builds: 2},
		{dir: pxe, target: "push", builds: 1},
		{dir: platform, target: "build-debian", builds: 2},
	} {
		t.Run(strings.Join(append([]string{tc.dir, tc.target}, tc.vars...), " "), func(t *testing.T) {
			t.Parallel()
			set := dryRun(t, tc.dir, tc.target, append([]string{"APT_PROXY=" + proxy, "NPM_CONFIG_REGISTRY=" + registry}, tc.vars...)...)
			findings, builds := imageBuildFindings(set)
			require.Empty(t, findings)
			require.Equal(t, tc.builds, builds, "docker builds in: %s", set)
			require.NotContains(t, set, proxy)
			require.NotContains(t, set, `--build-arg "APT_PROXY`)
			require.NotContains(t, set, "--build-arg APT_PROXY")
			require.NotContains(t, set, "NPM_CONFIG_REGISTRY")
			unset := dryRun(t, tc.dir, tc.target, tc.vars...)
			require.NotContains(t, unset, "APT_PROXY")
			require.NotContains(t, unset, "aptproxy")
			require.NotContains(t, unset, "NPM_CONFIG_REGISTRY")
		})
	}
}
