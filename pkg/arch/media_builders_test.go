package arch

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The containers that build install-media inputs (the overlay's apks, the FIPS
// kernel and the OpenSSL FIPS provider) run in no CI job, so nothing else
// notices when one of them cannot finish. These tests run their recipes and
// script without Docker, a download or a compile.

const (
	fipsKernelDir   = "build/docker/fips-kernel-builder"
	fipsProviderDir = "build/docker/openssl-fips-provider"
)

// dryRunMake returns the recipes make prints for the arguments, run from a
// directory outside the repository.
func dryRunMake(t *testing.T, args ...string) string {
	t.Helper()
	caller := t.TempDir()
	cmd := exec.Command("make", append([]string{"-n"}, args...)...)
	cmd.Dir = caller
	cmd.Env = append(os.Environ(), "PWD="+caller, "MAKEFLAGS=", "MFLAGS=")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return string(out)
}

func TestStrongSwanBuild_CopiesInTheKeyItSignsWith(t *testing.T) {
	builder := filepath.Join(repoRoot(t), builderDir)
	out := t.TempDir()
	stable := filepath.Join(t.TempDir(), "stable.rsa")
	for _, tc := range []struct{ name, setting, key string }{
		{"no key given", "", filepath.Join(out, ".ephemeral-key", "trusted-platform-dev-ephemeral.rsa")},
		{"a stable key", stable, stable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recipes := dryRunMake(t, "-C", builder, "build-amd64", "OUTPUT_DIR="+out,
				"XKMS_VERSION=v0.0.0", "MODULE_HOST_DIR="+out, "APK_SIGNING_KEY="+tc.setting)
			name := filepath.Base(tc.key)
			assert.Contains(t, recipes, "-i "+tc.key+":/keys/"+name+" ")
			assert.Contains(t, recipes, "-i "+tc.key+".pub:/keys/"+name+".pub ")
		})
	}
}

func TestFIPSBuilders_OutputStaysInTheBuilderDirectory(t *testing.T) {
	root, err := filepath.EvalSymlinks(repoRoot(t))
	require.NoError(t, err)
	for _, dir := range []string{fipsKernelDir, fipsProviderDir} {
		t.Run(dir, func(t *testing.T) {
			builder := filepath.Join(root, dir)
			output := filepath.Join(builder, "output")
			assert.Contains(t, dryRunMake(t, "-C", builder, "build"), "-o /output:"+output+" ")
			assert.Contains(t, dryRunMake(t, "-C", builder, "clean"), "rm -rf "+output+"\n")
		})
	}
}

// fakeKernelMake stands in for make inside the unpacked kernel tree.
const fakeKernelMake = `#!/bin/sh
case "$*" in
*bzImage*)
	mkdir -p arch/x86/boot
	echo kernel > arch/x86/boot/bzImage
	echo symbols > System.map
	echo "compiled the kernel"
	;;
*kernelversion*) echo 6.12.8 ;;
esac
`

// fakeTar writes the archive it is asked to create and unpacks nothing: the
// test lays the kernel tree out itself.
const fakeTar = `#!/bin/sh
case "$1" in
-czf) echo modules > "$2" ;;
esac
`

func TestFIPSKernelScript_BuildsIntoAnOutputDirectoryItCreates(t *testing.T) {
	t.Parallel()
	script, err := readPackagingFile(repoRoot(t), fipsKernelDir+"/build-fips-kernel.sh")
	require.NoError(t, err)

	const noop = "#!/bin/sh\nexit 0\n"
	work := t.TempDir()
	tree := "linux-6.12.8/"
	for rel, content := range map[string]string{
		"bin/make":                               fakeKernelMake,
		"bin/tar":                                fakeTar,
		"linux-6.12.8.tar.xz":                    "cached source",
		"linux-6.12.8.tar.xz.verified":           "",
		tree + ".config":                         "",
		tree + "scripts/config":                  noop,
		tree + "scripts/kconfig/merge_config.sh": noop,
		"kernel-config/platform-required.config": "",
		"kernel-config/require-config.sh":        noop,
		// The container's /build and /tmp/modules-fips become directories of
		// this test; everything else in the script runs as shipped.
		"build.sh": strings.NewReplacer(
			"/build/", work+"/",
			"cd /build\n", "cd "+work+"\n",
			"/tmp/modules-fips", work+"/modules",
		).Replace(script),
	} {
		path := filepath.Join(work, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, writeExecutable(path, []byte(content), 0o755))
	}

	output := filepath.Join(work, "output")
	cmd := exec.Command("bash", filepath.Join(work, "build.sh"))
	cmd.Env = []string{
		"PATH=" + filepath.Join(work, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"),
		"KERNEL_VERSION=6.12.8",
		"OUTPUT_DIR=" + output,
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))

	log, err := os.ReadFile(filepath.Join(output, "kernel-build.log"))
	require.NoError(t, err)
	assert.Contains(t, string(log), "compiled the kernel")
	assert.FileExists(t, filepath.Join(output, "vmlinuz-fips"))
	assert.FileExists(t, filepath.Join(output, "modules-fips-6.12.8.tar.gz"))
}
