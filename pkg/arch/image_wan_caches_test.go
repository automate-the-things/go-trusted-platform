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
	"strings"
	"testing"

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
	aptProxyGuard  = `[ -n "$APT_PROXY" ]`
	aptProxyName   = "APT_PROXY"
	aptProxyID     = "aptproxy"
	aptProxySecret = "/run/secrets/" + aptProxyID
	npmRegistryArg = "NPM_CONFIG_REGISTRY"

	// minAptDockerfiles is the Dockerfiles that run apt-get today (Infra's
	// count in #2859); fewer means the walk missed them. There is no npm
	// floor: the Dockerfiles that ran npm were the web console's, deleted
	// with it, and any Dockerfile that runs npm still has to take the registry.
	minAptDockerfiles = 12
)

var (
	aptGetCommand  = regexp.MustCompile(`\bapt-get\s+(update|upgrade|install|dist-upgrade)\b`)
	npmInstallWord = regexp.MustCompile(`\bnpm\s+(ci|install)\b`)
)

// dockerRun is one RUN instruction of a Dockerfile: its text with the line
// continuations joined, and the ARGs its stage declared before it.
type dockerRun struct {
	Line int
	Text string
	Args map[string]bool
}

// dockerfileRuns returns every RUN instruction of a Dockerfile. A FROM starts
// a new stage, whose RUNs see only the ARGs declared after it.
// dockerInstruction is one instruction of a Dockerfile: its upper-cased word
// and the rest of its text, with the line continuations joined.
type dockerInstruction struct {
	Line int
	Word string
	Rest string
}

// dockerfileSteps returns every instruction of a Dockerfile in order.
func dockerfileSteps(data string) []dockerInstruction {
	var out []dockerInstruction
	lines := strings.Split(data, "\n")
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		start := i
		var text strings.Builder
		for {
			line := strings.TrimSpace(lines[i])
			cont := strings.HasSuffix(line, `\`)
			if !strings.HasPrefix(line, "#") || i == start {
				text.WriteString(strings.TrimSuffix(line, `\`))
				text.WriteString(" ")
			}
			if !cont || i+1 >= len(lines) {
				break
			}
			i++
		}
		word, rest, _ := strings.Cut(strings.TrimSpace(text.String()), " ")
		out = append(out, dockerInstruction{Line: start + 1, Word: strings.ToUpper(word), Rest: strings.TrimSpace(rest)})
	}
	return out
}

// declaresName reports whether an ARG or ENV instruction's text declares name,
// in the KEY=value form or ENV's legacy KEY value form.
func declaresName(rest, name string) bool {
	for _, decl := range strings.Fields(rest) {
		if key, _, _ := strings.Cut(decl, "="); key == name {
			return true
		}
	}
	return false
}

// mountsSecret reports whether a RUN's text mounts the BuildKit secret id.
func mountsSecret(run, id string) bool {
	for _, field := range strings.Fields(run) {
		opts, ok := strings.CutPrefix(field, "--mount=")
		if !ok {
			continue
		}
		set := map[string]bool{}
		for _, opt := range strings.Split(opts, ",") {
			set[opt] = true
		}
		if set["type=secret"] && set["id="+id] {
			return true
		}
	}
	return false
}

func dockerfileRuns(data string) []dockerRun {
	var runs []dockerRun
	args := map[string]bool{}
	for _, in := range dockerfileSteps(data) {
		switch in.Word {
		case "FROM":
			args = map[string]bool{}
		case "ARG":
			for _, decl := range strings.Fields(in.Rest) {
				name, _, _ := strings.Cut(decl, "=")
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
		if (in.Word == "ARG" || in.Word == "ENV") && declaresName(in.Rest, aptProxyName) {
			findings = append(findings, fmt.Sprintf("%s:%d: the Dockerfile declares %s as an %s, which the image history and build metadata record; it must arrive only as the secret %s", rel, in.Line, aptProxyName, in.Word, aptProxyID))
		}
	}
	for _, run := range dockerfileRuns(data) {
		if aptGetCommand.MatchString(run.Text) {
			apt = true
			read := strings.Index(run.Text, aptProxySecret)
			write := strings.Index(run.Text, "> "+aptProxyConf)
			guard := strings.Index(run.Text, aptProxyGuard)
			remove := strings.LastIndex(run.Text, "rm -f "+aptProxyConf)
			gets := aptGetCommand.FindAllStringIndex(run.Text, -1)
			first, last := gets[0][0], gets[len(gets)-1][0]
			switch {
			case !mountsSecret(run.Text, aptProxyID):
				findings = append(findings, fmt.Sprintf("%s:%d: the RUN runs apt-get but mounts no secret %s", rel, run.Line, aptProxyID))
			case read < 0:
				findings = append(findings, fmt.Sprintf("%s:%d: the RUN mounts the secret %s but does not read %s", rel, run.Line, aptProxyID, aptProxySecret))
			case guard < read || write < guard || !strings.Contains(run.Text, "Acquire::http::Proxy"):
				findings = append(findings, fmt.Sprintf("%s:%d: the RUN does not write a set %s as Acquire::http::Proxy into %s", rel, run.Line, aptProxyName, aptProxyConf))
			case write > first:
				findings = append(findings, fmt.Sprintf("%s:%d: the RUN writes %s after its first apt-get", rel, run.Line, aptProxyConf))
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
	const write = `if [ -n "$APT_PROXY" ]; then echo 'Acquire::http::Proxy "x";' > /etc/apt/apt.conf.d/00apt-proxy; fi; `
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
			want: "wired:2: the RUN mounts the secret aptproxy but does not read /run/secrets/aptproxy",
		},
		"secret read but no proxy file": {
			file: "FROM debian\nRUN " + mount + " " + read + "apt-get update && apt-get install -y curl\n",
			want: "does not write a set APT_PROXY",
		},
		"proxy file written unguarded": {
			file: "FROM debian\nRUN " + mount + " " + read + "printf 'Acquire::http::Proxy \"%s\";' \"$APT_PROXY\" > /etc/apt/apt.conf.d/00apt-proxy; apt-get update && " + remove + "\n",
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

// TestMakefilePassesTheCacheBuildArgs drives the Makefile's image builds with
// make -n: when APT_PROXY is set, docker build takes it as the BuildKit secret
// aptproxy read from the exported variable, so neither the address nor an
// APT_PROXY build argument is on the command line; nothing is passed when it
// is empty; and no build takes NPM_CONFIG_REGISTRY (no image runs npm), even
// with it in the environment.
func TestMakefilePassesTheCacheBuildArgs(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	root := repoRoot(t)
	const proxy, registry = "http://apt-cache.example:3142", "http://npm-cache.example:4873/"
	dryRun := func(t *testing.T, target string, vars ...string) string {
		t.Helper()
		args := append([]string{"-s", "-n", "-C", root, target, "APT_REFRESH=fixed", "MODULE_ENV_FILE=/nonexistent"}, vars...)
		cmd := exec.Command("make", args...)
		cmd.Env = append(os.Environ(), "APT_PROXY=", "NPM_CONFIG_REGISTRY=")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "make -n %s: %s", target, out)
		return string(out)
	}
	for _, target := range []string{"docker-build-toolchain", "docker-build-integration", "docker-build-it", "build-devcontainer", "docker-builder-load-amd64", "docker-builder-load-aarch64", "docker-builder-push"} {
		t.Run(target, func(t *testing.T) {
			set := dryRun(t, target, "APT_PROXY="+proxy, "NPM_CONFIG_REGISTRY="+registry)
			require.Contains(t, set, "--secret id=aptproxy,env=APT_PROXY")
			require.NotContains(t, set, proxy)
			require.NotContains(t, set, `--build-arg "APT_PROXY`)
			require.NotContains(t, set, "--build-arg APT_PROXY")
			require.NotContains(t, set, "NPM_CONFIG_REGISTRY")
			unset := dryRun(t, target)
			require.NotContains(t, unset, "APT_PROXY")
			require.NotContains(t, unset, "aptproxy")
			require.NotContains(t, unset, "NPM_CONFIG_REGISTRY")
		})
	}
}
