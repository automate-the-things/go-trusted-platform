package diskimage

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"debug/elf"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	pkgdiskimage "github.com/jeremyhahn/go-trusted-platform/pkg/diskimage"
	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/diskimagetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/seedtrust"
)

// seedTrustPEM is a new key pair: the public key's DER, its PEM block and the
// private key's.
func seedTrustPEM(t *testing.T) (spki, public, private []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if spki, err = x509.MarshalPKIXPublicKey(&key.PublicKey); err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return spki, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

// writeTestFile writes data to a new file called name.
func writeTestFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// createRun is one run of `diskimage create` on a stand-in container runtime.
type createRun struct {
	// build is what the command handed the image build, nil when it was
	// refused before that.
	build *pkgdiskimage.BuildConfig
	// runtime recorded every container command.
	runtime *diskimagetest.Runner
	// container is what was copied into the assemble container: the host
	// directory of each container path.
	container map[string]string
}

// file is the host path of a file the assemble container sees at path.
func (r *createRun) file(t *testing.T, path string) string {
	t.Helper()
	for mount, host := range r.container {
		if rel, ok := strings.CutPrefix(path, mount+"/"); ok {
			return filepath.Join(host, rel)
		}
	}
	t.Fatalf("nothing in the assemble container holds %s: %v", path, r.container)
	return ""
}

// runCreateCommand runs the command with a qemu-virt build's inputs and args.
func runCreateCommand(t *testing.T, platformConfig string, args ...string) (*createRun, error) {
	t.Helper()
	run := &createRun{runtime: &diskimagetest.Runner{}, container: map[string]string{}}
	hostInstaller := writeTestFile(t, "platformctl-static", nil)
	diskimagetest.WriteELF(t, hostInstaller, elf.EM_X86_64)

	restore := createImage
	t.Cleanup(func() { createImage = restore })
	createImage = func(ctx context.Context, build *pkgdiskimage.BuildConfig) (*pkgdiskimage.Result, error) {
		run.build = build
		build.HostArch = "amd64"
		build.HostInstallerBinary = hostInstaller
		build.Runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if len(args) == 3 && args[0] == "cp" {
				if _, inside, ok := strings.Cut(args[2], ":"); ok {
					run.container[inside] = strings.TrimSuffix(args[1], "/.")
				}
			}
			return run.runtime.Run(ctx, name, args...)
		}
		return pkgdiskimage.Create(ctx, build)
	}

	work := t.TempDir()
	cmd := newCreateCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs(append([]string{
		"--target", "qemu-virt", "--output", filepath.Join(work, "out", "node.img"), "--work-dir", work,
		"--platform-config", platformConfig, "--platform-version", "1.0.0-test",
		"--binaries-dir", diskimagetest.Binaries(t, elf.EM_AARCH64),
		"--uboot-dir", diskimagetest.UBootOutput(t), "--virt-kernel-dir", diskimagetest.VirtKernelOutput(t),
		"--keys-dir", t.TempDir(), "--builder-dir", t.TempDir(),
		"--secure-boot=false", "--pre-fetch=false", "--skip-preflight",
	}, args...))
	return run, cmd.Execute()
}

// assertRefusedBeforeAssembly fails when a refused run used the container
// runtime or staged media.
func assertRefusedBeforeAssembly(t *testing.T, run *createRun) {
	t.Helper()
	if len(run.runtime.Calls) != 0 {
		t.Errorf("the refused build ran containers: %v", run.runtime.Joined())
	}
	if run.build == nil {
		return
	}
	if _, err := os.Stat(filepath.Join(run.build.ISO.WorkDir, pkgdiskimage.MediaDirName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused build staged media: %v", err)
	}
}

// TestCreateSeedTrustKeyFlag: the host path of --seed-trust-key reaches the
// build, the public key alone arrives in the assemble container, and the
// platform config there names it by its path inside. A file the installer
// could not use, or one with a private key, is refused by name before the
// build starts.
func TestCreateSeedTrustKeyFlag(t *testing.T) {
	spki, public, private := seedTrustPEM(t)
	platformConfig := diskimagetest.PlatformConfig(t)

	t.Run("reaches the installer", func(t *testing.T) {
		key := writeTestFile(t, "operator-seed.pem", public)
		run, err := runCreateCommand(t, platformConfig, "--seed-trust-key", key)
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		if run.build.SeedTrustKey != key {
			t.Errorf("BuildConfig.SeedTrustKey = %q, want %q", run.build.SeedTrustKey, key)
		}

		// What `diskimage assemble` loads in the container.
		var configPath string
		for _, call := range run.runtime.Calls {
			for i, arg := range call {
				if arg == "--platform-config" {
					configPath = call[i+1]
				}
			}
		}
		inside, err := loadInstallerConfig(&assembleFlags{platformConfig: run.file(t, configPath)})
		if err != nil {
			t.Fatalf("the container's platform config: %v", err)
		}
		if inside.SeedTrustKey == key || !strings.HasPrefix(inside.SeedTrustKey, "/media/cdrom/") {
			t.Fatalf("the container's platform config names %q, want a path on its media", inside.SeedTrustKey)
		}
		got, err := seedtrust.ReadKeyFile(run.file(t, inside.SeedTrustKey))
		if err != nil {
			t.Fatalf("the key file in the container: %v", err)
		}
		if !reflect.DeepEqual(got, [][]byte{spki}) {
			t.Error("the container holds another key than --seed-trust-key gave")
		}
	})

	t.Run("without the flag", func(t *testing.T) {
		run, err := runCreateCommand(t, platformConfig)
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		inside, err := loadInstallerConfig(&assembleFlags{platformConfig: run.file(t, "/media/cdrom/configs/installer.yaml")})
		if err != nil {
			t.Fatal(err)
		}
		if run.build.SeedTrustKey != "" || inside.SeedTrustKey != "" {
			t.Errorf("a build without the flag names a key: %q, %q", run.build.SeedTrustKey, inside.SeedTrustKey)
		}
	})

	for name, path := range map[string]string{
		"missing file":           filepath.Join(t.TempDir(), "absent.pem"),
		"directory":              t.TempDir(),
		"no key":                 writeTestFile(t, "text.pem", []byte("not a key\n")),
		"private key":            writeTestFile(t, "private.pem", private),
		"public and private key": writeTestFile(t, "pair.pem", append(bytes.Clone(public), private...)),
	} {
		t.Run(name, func(t *testing.T) {
			run, err := runCreateCommand(t, platformConfig, "--seed-trust-key", path)
			if err == nil || !strings.Contains(err.Error(), path) {
				t.Fatalf("create = %v, want an error that names %s", err, path)
			}
			assertRefusedBeforeAssembly(t, run)
		})
	}

	t.Run("a config that names its own file", func(t *testing.T) {
		own := withSetting(t, platformConfig, "seed-trust-key: /etc/platform/seed.pem\n")
		run, err := runCreateCommand(t, own)
		var refused ErrSeedTrustKey
		if !errors.As(err, &refused) || refused.Config != own {
			t.Fatalf("create = %v, want ErrSeedTrustKey for %s", err, own)
		}
		assertRefusedBeforeAssembly(t, run)

		// The flag's key replaces it.
		run, err = runCreateCommand(t, own, "--seed-trust-key", writeTestFile(t, "seed.pem", public))
		if err != nil {
			t.Fatal(err)
		}
		inside, err := loadInstallerConfig(&assembleFlags{platformConfig: run.file(t, "/media/cdrom/configs/installer.yaml")})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(run.file(t, inside.SeedTrustKey)); err != nil {
			t.Errorf("the container's config names %s: %v", inside.SeedTrustKey, err)
		}
	})
}

// TestCreateStrictNeedsSeedTrustKey: a FIPS build without --seed-trust-key is
// refused before anything is staged or assembled, and builds with it.
func TestCreateStrictNeedsSeedTrustKey(t *testing.T) {
	platformConfig := diskimagetest.PlatformConfig(t)
	data, err := os.ReadFile(platformConfig)
	if err != nil {
		t.Fatal(err)
	}
	strict := bytes.Replace(data, []byte("os:\n"), []byte("os:\n  fips: true\n"), 1)
	if bytes.Equal(strict, data) {
		t.Fatalf("no os section in the test's platform config:\n%s", data)
	}
	fips := writeTestFile(t, "fips.yaml", strict)

	run, err := runCreateCommand(t, fips)
	if !errors.Is(err, installer.ErrSeedTrustKeyRequired) || !strings.Contains(err.Error(), "--seed-trust-key") {
		t.Fatalf("create = %v, want ErrSeedTrustKeyRequired and the flag's name", err)
	}
	if run.build != nil {
		t.Error("the refused build was started")
	}
	assertRefusedBeforeAssembly(t, run)

	_, public, _ := seedTrustPEM(t)
	if _, err := runCreateCommand(t, fips, "--seed-trust-key", writeTestFile(t, "seed.pem", public)); err != nil {
		t.Fatalf("a FIPS build with the key: %v", err)
	}
}

// withSetting is a copy of the YAML file with a top-level setting added.
func withSetting(t *testing.T, path, setting string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return writeTestFile(t, "platform.yaml", append(append(bytes.TrimRight(data, "\n"), '\n'), setting...))
}

// TestShippedImageTemplatesNeedNoSeedTrustKey: every template an image is
// built from passes the check without the flag.
func TestShippedImageTemplatesNeedNoSeedTrustKey(t *testing.T) {
	templates := filepath.Join(repoRoot, "configs", "platform", "templates")
	paths, err := filepath.Glob(filepath.Join(templates, "*", "raspberrypi", "*", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, path := range append(paths, filepath.Join(templates, "single-node", "default.yaml")) {
		role := installer.HostRole(strings.TrimSuffix(filepath.Base(path), ".yaml"))
		if _, ok := templateRoles[role]; !ok && role != "default" {
			continue // example overrides
		}
		checked++
		if err := (&createFlags{}).checkSeedTrustKey(path); err != nil {
			t.Errorf("%v", err)
		}
	}
	if checked < 2 {
		t.Fatalf("checked %d templates in %s", checked, templates)
	}
}
