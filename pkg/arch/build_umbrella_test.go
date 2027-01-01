package arch

import (
	"fmt"
	"go/build/constraint"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The cloud umbrellas WITH_AWS, WITH_GCP and WITH_AZURE follow the handbook
// convention software/conventions/build-tags.md: unset by default, 1 turns
// every service toggle of the provider on, 0 forces every one off over the individual toggles, and left unset the individual
// toggles decide.

// cloudUmbrella names a provider umbrella, its service toggles and the build
// tag each toggle adds in the Makefile's BUILD_TAGS construction.
type cloudUmbrella struct {
	umbrella string
	toggles  []string
	tags     []string
}

var cloudUmbrellas = []cloudUmbrella{
	{
		umbrella: "WITH_AWS",
		toggles:  []string{"WITH_AWS_KMS", "WITH_OBJSTORE_S3", "WITH_AWS_COMPUTE"},
		tags:     []string{"awskms", "awss3", "awscompute"},
	},
	{
		umbrella: "WITH_GCP",
		toggles:  []string{"WITH_GCP_KMS", "WITH_OBJSTORE_GCS", "WITH_GCP_COMPUTE"},
		tags:     []string{"gcpkms", "gcpstorage", "gcpcompute"},
	},
	{
		umbrella: "WITH_AZURE",
		toggles:  []string{"WITH_AZURE_KV", "WITH_OBJSTORE_AZURE", "WITH_AZURE_COMPUTE"},
		tags:     []string{"azurekv", "azureblob", "azurecompute"},
	},
}

// printBuildTags runs `make print-build-tags` at the repository root with the
// given variables on the command line and returns the tag list. The variables
// of the calling environment that the Makefile's tag list reads (every WITH_*
// toggle and GO_BUILD_TAGS, which the Makefile appends to every result) are
// dropped, as are MAKEFLAGS, MAKEOVERRIDES and MFLAGS, which carry a parent
// make's command-line variables; GO_BUILD_TAGS= is also passed empty on the
// command line, before the case's own variables, so the list measures only the
// toggles the case sets.
func printBuildTags(t *testing.T, vars ...string) []string {
	t.Helper()
	args := append([]string{"-s", "--no-print-directory", "print-build-tags", "GO_BUILD_TAGS="}, vars...)
	cmd := exec.Command("make", args...)
	cmd.Dir = repoRoot(t)
	for _, kv := range os.Environ() {
		if !inheritedTagVar(kv) {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	out, err := cmd.Output()
	require.NoError(t, err, "make print-build-tags %v", vars)
	return strings.Fields(string(out))
}

// inheritedTagVar reports whether the environment entry kv is one that would
// change `make print-build-tags` behind the test's back.
func inheritedTagVar(kv string) bool {
	if strings.HasPrefix(kv, "WITH_") {
		return true
	}
	for _, name := range []string{"GO_BUILD_TAGS=", "MAKEFLAGS=", "MAKEOVERRIDES=", "MFLAGS="} {
		if strings.HasPrefix(kv, name) {
			return true
		}
	}
	return false
}

func TestBuildUmbrellaCloudProviders(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not on PATH")
	}

	defaults := printBuildTags(t)
	for _, base := range []string{"iam", "rest", "quic", "mcp", "gms_pure_go", "nbd"} {
		require.Contains(t, defaults, base, "default build")
	}
	for _, p := range cloudUmbrellas {
		for _, tag := range p.tags {
			require.NotContains(t, defaults, tag, "default build has no cloud provider tag")
		}
	}

	t.Run("inherited GO_BUILD_TAGS", func(t *testing.T) {
		t.Setenv("GO_BUILD_TAGS", "awscompute")
		got := printBuildTags(t)
		require.NotContains(t, got, "awscompute", "an inherited GO_BUILD_TAGS does not reach the defaults")
		require.Equal(t, defaults, got)
	})

	for _, p := range cloudUmbrellas {
		t.Run(p.umbrella+"=1", func(t *testing.T) {
			got := printBuildTags(t, p.umbrella+"=1")
			for _, tag := range p.tags {
				require.Contains(t, got, tag)
			}
			var rest []string
			for _, tag := range got {
				if !slices.Contains(p.tags, tag) {
					rest = append(rest, tag)
				}
			}
			require.Subset(t, defaults, rest, "%s=1 adds only the provider's tags", p.umbrella)
		})

		t.Run(p.umbrella+"=0 over toggles", func(t *testing.T) {
			vars := []string{p.umbrella + "=0"}
			for _, toggle := range p.toggles {
				vars = append(vars, toggle+"=1")
			}
			got := printBuildTags(t, vars...)
			for _, tag := range p.tags {
				require.NotContains(t, got, tag, "%s=0 forces the provider's services off", p.umbrella)
			}
		})

		t.Run(p.umbrella+"=1 over toggles=0", func(t *testing.T) {
			vars := []string{p.umbrella + "=1"}
			for _, toggle := range p.toggles {
				vars = append(vars, toggle+"=0")
			}
			got := printBuildTags(t, vars...)
			for _, tag := range p.tags {
				require.Contains(t, got, tag, "%s=1 forces the provider's services on", p.umbrella)
			}
		})

		t.Run(p.umbrella+"=0 "+p.toggles[0]+"=1", func(t *testing.T) {
			got := printBuildTags(t, p.umbrella+"=0", p.toggles[0]+"=1")
			for _, tag := range p.tags {
				require.NotContains(t, got, tag, "%s=0 overrides %s=1", p.umbrella, p.toggles[0])
			}
		})

		t.Run(p.toggles[0]+"=1 alone", func(t *testing.T) {
			got := printBuildTags(t, p.toggles[0]+"=1")
			require.Contains(t, got, p.tags[0])
			for _, tag := range p.tags[1:] {
				require.NotContains(t, got, tag, "unset umbrella leaves the other toggles alone")
			}
		})
	}
}

// TestBuildTagsStorageBackends drives each storage toggle alone: it adds its
// own tag and objstore, and with every backend off neither is there.
// WITH_OBJSTORE_MINIO is gone, so setting it adds no tag and does not turn
// objstore on.
func TestBuildTagsStorageBackends(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not on PATH")
	}

	backends := []struct{ toggle, tag string }{
		{"WITH_OBJSTORE_LOCAL", "local"},
		{"WITH_OBJSTORE_S3", "awss3"},
		{"WITH_OBJSTORE_GCS", "gcpstorage"},
		{"WITH_OBJSTORE_AZURE", "azureblob"},
	}
	// only returns the storage variables with on set to 1 and the rest to 0.
	only := func(on string) []string {
		vars := make([]string, 0, len(backends)+1)
		for _, b := range backends {
			value := "0"
			if b.toggle == on {
				value = "1"
			}
			vars = append(vars, b.toggle+"="+value)
		}
		return vars
	}

	allOff := printBuildTags(t, only("")...)
	require.Contains(t, allOff, "iam", "the tag list was printed")
	require.NotContains(t, allOff, "objstore", "no storage backend is on")
	for _, b := range backends {
		require.NotContains(t, allOff, b.tag)
	}
	require.Equal(t, allOff, printBuildTags(t, "WITH_OBJSTORE_LOCAL=0"), "the other backends default to off")

	for _, b := range backends {
		t.Run(b.toggle, func(t *testing.T) {
			got := printBuildTags(t, only(b.toggle)...)
			require.ElementsMatch(t, append(slices.Clone(allOff), b.tag, "objstore"), got)
		})
	}

	t.Run("WITH_OBJSTORE_MINIO selects nothing", func(t *testing.T) {
		require.Equal(t, allOff, printBuildTags(t, append(only(""), "WITH_OBJSTORE_MINIO=1")...))
	})
}

// TestBuild_EngineIsInEveryBuild: no build of the platform is without the
// policy engine. No Go file names the opa build tag, the Makefile passes none,
// and platformd links the OPA runtime with every kind of tag list the Makefile
// builds and with no tag at all.
func TestBuild_EngineIsInEveryBuild(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)

	t.Run("no file names the tag", func(t *testing.T) {
		t.Parallel()
		scanned := 0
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
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			scanned++
			named, err := namesBuildTag(string(src), "opa")
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			if named {
				t.Errorf("%s: the build constraint names the opa tag; the engine is in every build", path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
		if scanned == 0 {
			t.Fatal("no Go file was read")
		}
	})

	t.Run("no tag", func(t *testing.T) {
		t.Parallel()
		requirePlatformdLinksOPA(t, root, nil)
	})

	for name, vars := range map[string][]string{
		"default": nil,
		"fips":    {"WITH_FIPS=1"},
		"device":  {"WITH_KUBERNETES=0"},
		"cloud":   {"WITH_AWS=1", "WITH_GCP=1", "WITH_AZURE=1"},
		"lean":    {"WITH_RAFT=0", "WITH_TIMESERIES=0", "WITH_OBJSTORE_LOCAL=0", "WITH_KUBERNETES=0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tags := printBuildTags(t, vars...)
			if slices.Contains(tags, "opa") {
				t.Errorf("make print-build-tags %v names the opa tag: %v", vars, tags)
			}
			requirePlatformdLinksOPA(t, root, tags)
		})
	}
}

// TestNamesBuildTag: the scan sees the tag in every form of a constraint and
// in no other text.
func TestNamesBuildTag(t *testing.T) {
	t.Parallel()
	for src, want := range map[string]bool{
		"//go:build opa\n\npackage p\n":                              true,
		"//go:build !opa\n\npackage p\n":                             true,
		"// Text.\n\n//go:build linux && (a || !opa)\n\npackage p\n": true,
		"//go:build linux\n\npackage p\n":                            false,
		"//go:build opal\n\npackage p\n":                             false,
		"// The opa engine.\npackage p\n":                            false,
		"package p\n\n//go:build opa\n":                              false,
	} {
		got, err := namesBuildTag(src, "opa")
		if err != nil || got != want {
			t.Errorf("namesBuildTag(%q) = %v, %v; want %v", src, got, err, want)
		}
	}
}

// namesBuildTag reports whether the //go:build line above the package clause
// of src names tag, negated or not.
func namesBuildTag(src, tag string) (bool, error) {
	for line := range strings.Lines(src) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package ") {
			return false, nil
		}
		if !constraint.IsGoBuild(line) {
			continue
		}
		expr, err := constraint.Parse(line)
		if err != nil {
			return false, err
		}
		named := false
		expr.Eval(func(name string) bool {
			named = named || name == tag
			return false
		})
		return named, nil
	}
	return false, nil
}

// requirePlatformdLinksOPA fails the test unless platformd, built with tags,
// depends on the OPA runtime. GOFLAGS is cleared, so only tags apply.
func requirePlatformdLinksOPA(t *testing.T, root string, tags []string) {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-tags", strings.Join(tags, ","), "./cmd/platformd")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=", "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list with tags %v: %v", tags, err)
	}
	if !slices.Contains(strings.Fields(string(out)), "github.com/open-policy-agent/opa/v1/rego") {
		t.Errorf("platformd built with tags %v does not link the policy engine", tags)
	}
}
