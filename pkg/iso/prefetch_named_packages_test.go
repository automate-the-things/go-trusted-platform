//go:build !fips

// Every test here builds from the platform mirror, whose apks are verified
// against their APKINDEX SHA-1 checksum, which a FIPS build refuses to
// compute (apk_checksum_fips_test.go).

package iso

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A package the build names in extra_packages is installed offline from the
// media's repository, so one the mirror does not carry fails the build
// (#353). BuildLocalRepository used to warn past it and still mark the
// repository complete; the install then failed on the node with no network.

func TestBuildLocalRepository_NamedPackageMissingIsFatal(t *testing.T) {
	isoDir := t.TempDir()
	b := newPlatformBuilder(t, platformMirror(t).URL, "", isoDir)
	b.config.ExtraPackages = []string{"p11-kit-server", "not-in-this-mirror"}

	err := b.BuildLocalRepository(context.Background())
	require.Error(t, err, "extra_packages names a package the mirror does not carry")
	var notFound *ErrPackageNotFound
	require.True(t, errors.As(err, &notFound), "got %v", err)
	assert.Equal(t, "not-in-this-mirror", notFound.Package)
	assert.NoFileExists(t, filepath.Join(isoDir, ".pre-fetch"), "an incomplete repository is not marked as the offline source")
}

func TestBuildLocalRepository_NamedPackageIsCarried(t *testing.T) {
	isoDir := t.TempDir()
	b := newPlatformBuilder(t, platformMirror(t).URL, "", isoDir)
	b.config.ExtraPackages = []string{"p11-kit-server"}

	require.NoError(t, b.BuildLocalRepository(context.Background()))
	assert.FileExists(t, filepath.Join(isoDir, "apks-prefetch", platformTestArch, "p11-kit-server-0.26.2-r0.apk"))
	assert.FileExists(t, filepath.Join(isoDir, ".pre-fetch"))
}

// The marker tells the build that the offline repository is complete, so a
// marker that cannot be stored ends the pre-fetch and leaves the earlier one.
func TestBuildLocalRepository_MarkerThatCannotBeStored(t *testing.T) {
	isoDir := t.TempDir()
	marker := filepath.Join(isoDir, ".pre-fetch")
	require.NoError(t, os.WriteFile(marker, []byte("earlier marker"), 0o644))
	b := newPlatformBuilder(t, platformMirror(t).URL, "", isoDir)
	b.config.ExtraPackages = []string{"p11-kit-server"}
	orig := closeOutput
	t.Cleanup(func() { closeOutput = orig })
	closeOutput = func(f *os.File) error {
		if strings.HasPrefix(filepath.Base(f.Name()), "..pre-fetch.") {
			return errors.Join(orig(f), errOutput)
		}
		return orig(f)
	}

	err := b.BuildLocalRepository(context.Background())

	var failed *ErrPreFetchFailed
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, "write_marker", failed.Operation)
	require.ErrorIs(t, err, errOutput)
	requireFile(t, marker, "earlier marker")
	for _, name := range dirEntries(t, isoDir) {
		assert.NotContains(t, name, ".tmp-", "no temporary file stays behind")
	}
}

// providesMirror serves an index whose one package, p11-kit-server, provides
// a command and a shared library under apk's cmd: and so: names.
func providesMirror(t *testing.T) *httptest.Server {
	t.Helper()
	index := "P:p11-kit-server\nV:0.26.2-r0\nA:x86_64\nS:4\nC:Q1p11kit=\n" +
		"p:cmd:p11-kit-server=0.26.2-r0 so:libp11-kit-server.so.0=0.26.2\n\n"
	mux := http.NewServeMux()
	mux.HandleFunc("/v3.22/main/x86_64/APKINDEX.tar.gz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(gzipTar(t, map[string]string{"APKINDEX": index}))
	})
	mux.HandleFunc("/v3.22/main/x86_64/p11-kit-server-0.26.2-r0.apk", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(gzipTar(t, nil))
	})
	mux.HandleFunc("/v3.22/releases/x86_64/alpine-minirootfs-3.22.2-x86_64.tar.gz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("rootfs"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// An extra_packages name may be one a package provides (cmd:, so:), as apk
// add accepts: the providing package is carried. A provides name nothing in
// the index provides fails the build like a missing package.
func TestBuildLocalRepository_NamedPackageByProvidesName(t *testing.T) {
	for _, name := range []string{"cmd:p11-kit-server", "so:libp11-kit-server.so.0"} {
		t.Run(name, func(t *testing.T) {
			isoDir := t.TempDir()
			b := newPlatformBuilder(t, providesMirror(t).URL, "", isoDir)
			b.config.ExtraPackages = []string{name}

			require.NoError(t, b.BuildLocalRepository(context.Background()))
			assert.FileExists(t, filepath.Join(isoDir, "apks-prefetch", platformTestArch, "p11-kit-server-0.26.2-r0.apk"))
		})
	}

	t.Run("a provides name nothing provides", func(t *testing.T) {
		isoDir := t.TempDir()
		b := newPlatformBuilder(t, providesMirror(t).URL, "", isoDir)
		b.config.ExtraPackages = []string{"cmd:not-provided"}

		err := b.BuildLocalRepository(context.Background())
		var notFound *ErrPackageNotFound
		require.ErrorAs(t, err, &notFound)
		assert.Equal(t, "cmd:not-provided", notFound.Package)
		assert.Contains(t, err.Error(), "provides")
	})
}
