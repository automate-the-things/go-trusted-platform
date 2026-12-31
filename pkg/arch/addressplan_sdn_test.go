package arch

import (
	"fmt"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// sdnFixturePackages are the SDN data-plane packages whose test fixtures
// must use the documentation (RFC 5737), benchmark (RFC 2544) and IPv6
// documentation (RFC 3849) ranges. Every *_test.go file in each directory
// is walked, so a new test file is covered at once.
var sdnFixturePackages = []string{
	"pkg/sdn/arp",
	"pkg/sdn/openflow",
	"pkg/sdn/overlay",
	"pkg/sdn/ovs",
	"pkg/sdn/tunnel",
}

// sdnFixtureExemptions names the test files allowed to keep an RFC 1918
// address, each with the reason: only a test whose subject is private-range
// behaviour or the platform's reference address plan.
var sdnFixtureExemptions = map[string]string{}

// sdnFixtureFindings returns the private-address findings, dotted quads and
// numeric octets alike, in the test files of dir (relative to root), and the
// names of the test files it read.
func sdnFixtureFindings(t *testing.T, root, dir string) (findings, files []string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
	require.NoError(t, err, "SDN fixture package %s is missing", dir)
	var names, sources []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		name := dir + "/" + e.Name()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		require.NoError(t, err)
		names, sources = append(names, name), append(sources, string(data))
	}
	variants, err := buildVariants(names, sources)
	require.NoError(t, err)
	for i, name := range names {
		if !strings.HasSuffix(name, "_test.go") {
			continue
		}
		files = append(files, name)
		findings = append(findings, privateAddressFindings(name, sources[i])...)
		// A fixture may take an octet from a constant of any file built with
		// it, and the constant may differ from one build to the next. A file
		// that no build includes is scanned alone.
		built := slices.DeleteFunc(slices.Clone(variants), func(v []int) bool { return !slices.Contains(v, i) })
		if len(built) == 0 {
			built = [][]int{{i}}
		}
		seen := map[string]bool{}
		for _, variant := range built {
			var siblings []string
			for _, j := range variant {
				if j != i {
					siblings = append(siblings, sources[j])
				}
			}
			octets, err := octetAddressFindings(name, sources[i], siblings...)
			require.NoError(t, err)
			for _, f := range octets {
				if !seen[f] {
					seen[f] = true
					findings = append(findings, f)
				}
			}
		}
	}
	return findings, files
}

// maxVariantTags bounds the custom build tags of one directory, whose every
// combination is a build.
const maxVariantTags = 10

// buildVariants returns the distinct sets of files, as indexes into names,
// that one build of a directory compiles together. names and sources are its
// Go files. Every combination of the custom tags the files name is a build,
// on each operating system and architecture that can tell the files apart. The
// "ignore" tag is never set: by convention it keeps a file out of every build.
func buildVariants(names, sources []string) ([][]int, error) {
	content := make(map[string]string, len(names))
	tags := map[string]bool{}
	for i, name := range names {
		content[name] = sources[i]
		if err := addBuildTags(tags, name, sources[i]); err != nil {
			return nil, err
		}
	}
	systems, arches, cgo := []string{"linux"}, []string{"amd64"}, []bool{true}
	var custom []string
	for tag := range tags {
		system, arch := platformTag(tag)
		switch {
		case tag == "ignore", tag == "gc", tag == "gccgo", strings.HasPrefix(tag, "go1."):
			// The same in every build this repository has.
		case tag == "cgo":
			cgo = []bool{true, false}
		case tag == "unix", system:
			// Real systems besides the named ones, for the files that
			// exclude those.
			systems = append(systems, "darwin", "freebsd", "windows", "js")
			if tag != "unix" {
				systems = append(systems, tag)
			}
		case arch:
			arches = append(arches, "arm64", "riscv64", "s390x", tag)
		default:
			custom = append(custom, tag)
		}
	}
	if len(custom) > maxVariantTags {
		return nil, fmt.Errorf("%d custom build tags beside %s, more than %d", len(custom), names[0], maxVariantTags)
	}
	for _, list := range []*[]string{&systems, &arches, &custom} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}

	ctx := build.Default
	ctx.ToolTags = nil
	ctx.JoinPath = path.Join
	ctx.OpenFile = func(name string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(content[name])), nil
	}
	var variants [][]int
	seen := map[string]bool{}
	add := func() error {
		var variant []int
		for i, name := range names {
			ok, err := ctx.MatchFile(path.Dir(name), path.Base(name))
			if err != nil {
				return err
			}
			if ok {
				variant = append(variant, i)
			}
		}
		if key := fmt.Sprint(variant); !seen[key] {
			seen[key] = true
			variants = append(variants, variant)
		}
		return nil
	}
	for set := range 1 << len(custom) {
		ctx.BuildTags = nil
		for i, tag := range custom {
			if set&(1<<i) != 0 {
				ctx.BuildTags = append(ctx.BuildTags, tag)
			}
		}
		for _, ctx.GOOS = range systems {
			for _, ctx.GOARCH = range arches {
				for _, ctx.CgoEnabled = range cgo {
					if err := add(); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	return variants, nil
}

// addBuildTags adds to tags those that decide whether a build includes the Go
// file name: the ones of its //go:build line, and the operating system and
// architecture its name ends in.
func addBuildTags(tags map[string]bool, name, src string) error {
	file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		return err
	}
	for _, group := range file.Comments {
		for _, c := range group.List {
			if c.Pos() > file.Package || !constraint.IsGoBuild(c.Text) {
				continue
			}
			expr, err := constraint.Parse(c.Text)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			// Eval asks for every tag, whatever the answers are.
			expr.Eval(func(tag string) bool {
				tags[tag] = true
				return false
			})
		}
	}
	base := strings.TrimSuffix(strings.TrimSuffix(path.Base(name), ".go"), "_test")
	parts := strings.Split(base, "_")[1:]
	for _, part := range parts[max(0, len(parts)-2):] {
		if system, arch := platformTag(part); system || arch {
			tags[part] = true
		}
	}
	return nil
}

// platformTag reports whether tag names an operating system or an
// architecture that go/build knows. A context without either leaves out a file
// whose name ends in one; before an architecture, only a system counts.
func platformTag(tag string) (system, arch bool) {
	excluded := func(name string, ctx build.Context) bool {
		ctx.OpenFile = func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("package x\n")), nil
		}
		matches, err := ctx.MatchFile("", name)
		return err == nil && !matches
	}
	system = excluded("x_"+tag+"_amd64.go", build.Context{GOARCH: "amd64"})
	return system, !system && excluded("x_"+tag+".go", build.Context{})
}

// checkSDNFixtures scans the test files of dirs (relative to root). It returns
// the private-address findings outside the exempt files, and the exemptions
// that no longer apply.
func checkSDNFixtures(t *testing.T, root string, dirs []string, exemptions map[string]string) (findings, stale []string) {
	t.Helper()
	exemptFound := map[string]bool{}
	exemptHits := map[string]bool{}
	for _, dir := range dirs {
		got, files := sdnFixtureFindings(t, root, dir)
		require.NotEmpty(t, files, "SDN fixture package %s has no test file", dir)
		for _, f := range files {
			if _, ok := exemptions[f]; ok {
				exemptFound[f] = true
			}
		}
		for _, f := range got {
			file, _, _ := strings.Cut(f, ":")
			if _, ok := exemptions[file]; ok {
				exemptHits[file] = true
				continue
			}
			findings = append(findings, f)
		}
	}
	for f := range exemptions {
		if !exemptFound[f] {
			stale = append(stale, f+": exempt but absent")
		} else if !exemptHits[f] {
			stale = append(stale, f+": exempt but has no private address left")
		}
	}
	sort.Strings(stale)
	return findings, stale
}

func TestSDNFixturesCarryNoPrivateAddresses(t *testing.T) {
	t.Parallel()
	findings, stale := checkSDNFixtures(t, repoRoot(t), sdnFixturePackages, sdnFixtureExemptions)
	require.Empty(t, stale, "drop SDN fixture exemptions that no longer apply")
	require.Empty(t, findings, "SDN test fixtures must use RFC 5737, RFC 2544 or RFC 3849 addresses, not RFC 1918")
}

// TestSDNFixtureGuardFlagsOctetsAndStaleExemptions pins the guard itself: an
// address built from octets is a finding, it keeps its file's exemption alive,
// and an exemption without a private address or without a file is stale.
func TestSDNFixtureGuardFlagsOctetsAndStaleExemptions(t *testing.T) {
	root := t.TempDir()
	const dir = "pkg/fixture"
	require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o750))
	dotted := privateRanges[0].Addr().String()
	for name, src := range map[string]string{
		"call_test.go":   "package x\n\nvar ip = net.IPv4(10, 4, 200, 1)\n",
		"array_test.go":  "package x\n\nvar ip = netip.AddrFrom4([4]byte{172, 16, byte(n >> 8), byte(n)})\n",
		"dotted_test.go": "package x\n\nvar ip = \"" + dotted + "\"\n",
		"clean_test.go":  "package x\n\nvar ip = net.IPv4(192, 0, 2, 1)\n",
		"named_test.go":  "package x\n\nvar ip = net.IPv4(prefix, 0, 0, 1)\n",
		"prod.go":        "package x\n\nconst prefix = 10\n\nvar ip = net.IPv4(10, 4, 200, 1)\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(root, filepath.FromSlash(dir), name), []byte(src), 0o600))
	}

	findings, stale := checkSDNFixtures(t, root, []string{dir}, nil)
	require.Empty(t, stale)
	require.Equal(t, []string{
		dir + "/array_test.go:3: octets 172, 16, byte(n >> 8), byte(n)",
		dir + "/call_test.go:3: net.IPv4(10, 4, ...)",
		dir + "/call_test.go:3: octets 10, 4, 200, 1",
		dir + "/dotted_test.go:3: " + dotted,
		dir + "/named_test.go:3: octets prefix, 0, 0, 1",
	}, findings)

	findings, stale = checkSDNFixtures(t, root, []string{dir}, map[string]string{
		dir + "/array_test.go":  "octets keep the exemption",
		dir + "/call_test.go":   "octets keep the exemption",
		dir + "/dotted_test.go": "a dotted quad keeps the exemption",
		dir + "/named_test.go":  "octets keep the exemption",
		dir + "/clean_test.go":  "nothing private left",
		dir + "/gone_test.go":   "no such file",
	})
	require.Empty(t, findings)
	require.Equal(t, []string{
		dir + "/clean_test.go: exempt but has no private address left",
		dir + "/gone_test.go: exempt but absent",
	}, stale)
}

// TestSDNFixtureGuardResolvesEachBuildVariant pins that a named octet takes
// its value from the files built together with the fixture, in every build.
func TestSDNFixtureGuardResolvesEachBuildVariant(t *testing.T) {
	const (
		dir     = "pkg/fixture"
		fixture = "package x\n\nvar ip = net.IPv4(prefix, 0, 0, 1)\n"
		public  = "package x\n\nconst prefix = 198\n"
		private = "package x\n\nconst prefix = 10\n"
	)
	finding := func(file string, line int) []string {
		return []string{fmt.Sprintf("%s/%s:%d: octets prefix, 0, 0, 1", dir, file, line)}
	}
	tests := map[string]struct {
		files map[string]string
		want  []string
	}{
		"private octet in the variant read last": {
			files: map[string]string{
				"a.go":      "//go:build !fips\n\n" + public,
				"b.go":      "//go:build fips\n\n" + private,
				"x_test.go": fixture,
			},
			want: finding("x_test.go", 3),
		},
		"private octet in the variant read first": {
			files: map[string]string{
				"a.go":      "//go:build !fips\n\n" + private,
				"b.go":      "//go:build fips\n\n" + public,
				"x_test.go": fixture,
			},
			want: finding("x_test.go", 3),
		},
		"private octet in every variant is one finding": {
			files: map[string]string{
				"a.go":      "//go:build !fips\n\n" + private,
				"b.go":      "//go:build fips\n\n" + private,
				"x_test.go": fixture,
			},
			want: finding("x_test.go", 3),
		},
		"private octet only in builds without the fixture": {
			files: map[string]string{
				"a.go":      "//go:build fips\n\n" + private,
				"b.go":      "//go:build !fips\n\n" + public,
				"x_test.go": "//go:build !fips\n\n" + fixture,
			},
		},
		"private octet under a combination of tags": {
			files: map[string]string{
				"a.go":      "//go:build !(fips && integration)\n\n" + public,
				"b.go":      "//go:build fips && integration\n\n" + private,
				"x_test.go": fixture,
			},
			want: finding("x_test.go", 3),
		},
		"operating system in the file name": {
			files: map[string]string{
				"a_linux.go": public,
				"b_other.go": "//go:build !linux\n\n" + private,
				"x_test.go":  fixture,
			},
			want: finding("x_test.go", 3),
		},
		"operating systems never built together": {
			files: map[string]string{
				"a_linux.go":        public,
				"b_windows.go":      private,
				"x_linux_test.go":   fixture,
				"x_windows_test.go": fixture,
			},
			want: finding("x_windows_test.go", 3),
		},
		"architecture": {
			files: map[string]string{
				"a_amd64.go": public,
				"b.go":       "//go:build !amd64\n\n" + private,
				"x_test.go":  fixture,
			},
			want: finding("x_test.go", 3),
		},
		"cgo": {
			files: map[string]string{
				"a.go":      "//go:build cgo\n\n" + public,
				"b.go":      "//go:build !cgo\n\n" + private,
				"x_test.go": fixture,
			},
			want: finding("x_test.go", 3),
		},
		"ignored file beside the fixture": {
			files: map[string]string{
				"a.go":      "//go:build ignore\n\n" + private,
				"b.go":      public,
				"x_test.go": fixture,
			},
		},
		"fixture no build includes": {
			files: map[string]string{
				"x_test.go": "//go:build ignore\n\npackage x\n\nconst prefix = 10\n\nvar ip = net.IPv4(prefix, 0, 0, 1)\n",
			},
			want: finding("x_test.go", 7),
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o750))
			for file, src := range tc.files {
				require.NoError(t, os.WriteFile(filepath.Join(root, filepath.FromSlash(dir), file), []byte(src), 0o600))
			}
			findings, _ := checkSDNFixtures(t, root, []string{dir}, nil)
			require.Equal(t, tc.want, findings)
		})
	}
}

// TestBuildVariantsRefuses pins the sources the enumeration cannot serve.
func TestBuildVariantsRefuses(t *testing.T) {
	var tags []string
	for i := range maxVariantTags + 1 {
		tags = append(tags, fmt.Sprintf("tag%d", i))
	}
	for name, src := range map[string]string{
		"too many tags":        "//go:build " + strings.Join(tags, " || ") + "\n\npackage x\n",
		"malformed constraint": "//go:build fips &&\n\npackage x\n",
		"not Go":               "not Go",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := buildVariants([]string{"pkg/fixture/x.go"}, []string{src})
			require.Error(t, err)
		})
	}
}
