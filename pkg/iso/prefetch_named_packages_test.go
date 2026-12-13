package iso

import (
	"context"
	"errors"
	"path/filepath"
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
