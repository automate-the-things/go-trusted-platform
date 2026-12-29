//go:build !fips

// The mirror helpers these tests share (platformMirror, platformTestArch) are
// in platform_apk_test.go, which a FIPS build leaves out.

package iso

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tpconfig "github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

const joolTestKernelVersion = "6.12.13-r0"

// joolMirrorEntry is one package of a Jool test mirror: its name, version,
// raw D: and p: lines (empty for none) and the repository that carries it.
type joolMirrorEntry struct {
	name, version, deps, provides, repo string
}

// joolMirror serves the entries as a main and a community repository; with
// community false the community index is not served at all.
func joolMirror(t *testing.T, entries []joolMirrorEntry, community bool) *httptest.Server {
	t.Helper()
	indexes := map[string]*strings.Builder{"main": {}, "community": {}}
	mux := http.NewServeMux()
	for _, e := range entries {
		fmt.Fprintf(indexes[e.repo], "P:%s\nV:%s\nA:%s\nS:4\nC:Q1%s=\n", e.name, e.version, platformTestArch, e.name)
		if e.deps != "" {
			fmt.Fprintf(indexes[e.repo], "D:%s\n", e.deps)
		}
		if e.provides != "" {
			fmt.Fprintf(indexes[e.repo], "p:%s\n", e.provides)
		}
		indexes[e.repo].WriteString("\n")
		mux.HandleFunc(fmt.Sprintf("/v3.22/%s/%s/%s-%s.apk", e.repo, platformTestArch, e.name, e.version), func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(gzipTar(t, nil))
		})
	}
	for repo, index := range indexes {
		if repo == "community" && !community {
			continue
		}
		body := index.String()
		mux.HandleFunc(fmt.Sprintf("/v3.22/%s/%s/APKINDEX.tar.gz", repo, platformTestArch), func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(gzipTar(t, map[string]string{"APKINDEX": body}))
		})
	}
	mux.HandleFunc("/v3.22/releases/x86_64/alpine-minirootfs-3.22.2-x86_64.tar.gz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("rootfs"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// joolEntries is a matching pair for the kernel: the kernel in main, and its
// module and the tools in community, as Alpine carries them.
func joolEntries(kernel string) []joolMirrorEntry {
	jool := tpconfig.GatewaydPackagesFor(kernel)
	return []joolMirrorEntry{
		{name: kernel, version: joolTestKernelVersion, repo: "main"},
		{name: jool[0], version: "4.1.14-r0", deps: kernel + "=" + joolTestKernelVersion, repo: "community"},
		{name: jool[1], version: "4.1.14-r0", repo: "community"},
		{name: jool[2], version: "4.1.14-r0", deps: jool[1], repo: "community"},
	}
}

func withoutEntry(entries []joolMirrorEntry, name string) []joolMirrorEntry {
	var kept []joolMirrorEntry
	for _, e := range entries {
		if e.name != name {
			kept = append(kept, e)
		}
	}
	return kept
}

// withProvider replaces the named package with one of another name and the
// same version and dependencies that provides the name at an older version.
func withProvider(entries []joolMirrorEntry, name string) []joolMirrorEntry {
	out := append([]joolMirrorEntry(nil), entries...)
	for i := range out {
		if out[i].name == name {
			out[i].name = name + "-provider"
			out[i].provides = name + "=0.1-r0"
		}
	}
	return out
}

func withModuleDeps(entries []joolMirrorEntry, deps string) []joolMirrorEntry {
	out := append([]joolMirrorEntry(nil), entries...)
	out[1].deps = deps
	return out
}

func joolBuilder(t *testing.T, mirror, isoDir, kernel string, gateway bool) *PreFetchBuilder {
	t.Helper()
	return NewPreFetchBuilder(&PreFetchConfig{
		Mirror:        mirror,
		Version:       "3.22",
		FullVersion:   "3.22.2",
		Architecture:  platformTestArch,
		WorkDir:       t.TempDir(),
		ISODir:        isoDir,
		KernelPackage: kernel,
		GatewayRole:   gateway,
	}, logging.DefaultLogger())
}

// A gateway ISO carries Jool offline, so the build stops when the mirror
// lacks a Jool package or the kernel, or when the module is not built for
// the kernel the mirror carries; a matching pair builds.
func TestBuildLocalRepository_GatewayJoolPair(t *testing.T) {
	for _, kernel := range []string{"linux-lts", "linux-rpi"} {
		jool := tpconfig.GatewaydPackagesFor(kernel)
		require.Len(t, jool, 3, kernel)
		module := jool[0]

		t.Run(kernel+"/matching pair", func(t *testing.T) {
			isoDir := t.TempDir()
			b := joolBuilder(t, joolMirror(t, joolEntries(kernel), true).URL, isoDir, kernel, true)

			require.NoError(t, b.BuildLocalRepository(context.Background()))
			assert.FileExists(t, filepath.Join(isoDir, ".pre-fetch"))
			repo := filepath.Join(isoDir, "apks-prefetch", platformTestArch)
			for _, e := range joolEntries(kernel) {
				assert.FileExists(t, filepath.Join(repo, e.name+"-"+e.version+".apk"))
			}
		})

		missing := map[string]struct {
			entries   []joolMirrorEntry
			community bool
			want      string
		}{
			"module missing":         {withoutEntry(joolEntries(kernel), module), true, module},
			"jool-tools missing":     {withoutEntry(joolEntries(kernel), "jool-tools"), true, "jool-tools"},
			"kernel missing":         {withoutEntry(joolEntries(kernel), kernel), true, kernel},
			"community index absent": {joolEntries(kernel), false, module},
			"kernel only provided":   {withProvider(joolEntries(kernel), kernel), true, kernel},
			"module only provided":   {withProvider(joolEntries(kernel), module), true, module},
		}
		for name, tc := range missing {
			t.Run(kernel+"/"+name, func(t *testing.T) {
				isoDir := t.TempDir()
				b := joolBuilder(t, joolMirror(t, tc.entries, tc.community).URL, isoDir, kernel, true)

				err := b.BuildLocalRepository(context.Background())
				var failed *ErrPreFetchFailed
				require.ErrorAs(t, err, &failed)
				assert.Equal(t, "resolve_packages", failed.Operation)
				var notFound *ErrPackageNotFound
				require.True(t, errors.As(err, &notFound), "got %v", err)
				assert.Equal(t, tc.want, notFound.Package)
				assert.NoFileExists(t, filepath.Join(isoDir, ".pre-fetch"))
				assert.NoDirExists(t, filepath.Join(isoDir, "apks-prefetch"), "nothing is downloaded")
			})
		}

		mismatched := map[string]struct {
			deps string
			want []string
		}{
			"other kernel version": {kernel + "=6.6.70-r0", []string{module, kernel + "=6.6.70-r0", joolTestKernelVersion}},
			"no exact constraint":  {kernel + ">=6.12", []string{module, "no exact " + kernel, joolTestKernelVersion}},
			"no kernel dependency": {"", []string{module, "no exact " + kernel}},
		}
		for name, tc := range mismatched {
			t.Run(kernel+"/"+name, func(t *testing.T) {
				isoDir := t.TempDir()
				b := joolBuilder(t, joolMirror(t, withModuleDeps(joolEntries(kernel), tc.deps), true).URL, isoDir, kernel, true)

				err := b.BuildLocalRepository(context.Background())
				var failed *ErrPreFetchFailed
				require.ErrorAs(t, err, &failed)
				assert.Equal(t, "resolve_packages", failed.Operation)
				for _, want := range tc.want {
					assert.Contains(t, err.Error(), want)
				}
				assert.NoFileExists(t, filepath.Join(isoDir, ".pre-fetch"))
				assert.NoDirExists(t, filepath.Join(isoDir, "apks-prefetch"), "nothing is downloaded")
			})
		}
	}

	t.Run("no gateway role and no Jool", func(t *testing.T) {
		isoDir := t.TempDir()
		b := joolBuilder(t, platformMirror(t).URL, isoDir, "", false)
		b.config.ExtraPackages = []string{"p11-kit-server"}

		require.NoError(t, b.BuildLocalRepository(context.Background()))
		assert.FileExists(t, filepath.Join(isoDir, ".pre-fetch"))
	})
}

// A builder used again reads the indexes the mirror serves now: Jool entries
// of an earlier build do not stand in for a community index that is gone.
func TestBuildLocalRepository_GatewayRetryReadsAFreshIndex(t *testing.T) {
	const kernel = "linux-lts"
	b := joolBuilder(t, joolMirror(t, joolEntries(kernel), true).URL, t.TempDir(), kernel, true)
	require.NoError(t, b.BuildLocalRepository(context.Background()))

	isoDir := t.TempDir()
	b.config.Mirror = joolMirror(t, joolEntries(kernel), false).URL
	b.config.ISODir = isoDir

	err := b.BuildLocalRepository(context.Background())
	var notFound *ErrPackageNotFound
	require.ErrorAs(t, err, &notFound)
	assert.Equal(t, tpconfig.GatewaydPackagesFor(kernel)[0], notFound.Package)
	assert.NoFileExists(t, filepath.Join(isoDir, ".pre-fetch"))
	assert.NoDirExists(t, filepath.Join(isoDir, "apks-prefetch"), "nothing is downloaded")
}

// A gateway on a kernel with no Jool module package gets no Jool list, so
// the build is not checked for one.
func TestBuildLocalRepository_GatewayKernelWithoutJoolIsNotChecked(t *testing.T) {
	isoDir := t.TempDir()
	b := joolBuilder(t, platformMirror(t).URL, isoDir, "linux-virt", true)
	b.config.ExtraPackages = []string{"p11-kit-server"}

	require.NoError(t, b.BuildLocalRepository(context.Background()))
	assert.FileExists(t, filepath.Join(isoDir, ".pre-fetch"))
}
