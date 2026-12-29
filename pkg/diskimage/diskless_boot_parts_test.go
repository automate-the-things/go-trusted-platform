package diskimage

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
)

const (
	testStubPath    = "usr/lib/systemd/boot/efi/linuxx64.efi.stub"
	testModulesPath = "lib/modules/6.12.85-0-lts/modules.dep"
)

// fakeBootParts stands in for the boot parts of a tree that has no kernel.
func fakeBootParts(_ context.Context, _ installer.BootTree, dir string, _ int64) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{disklessKernelFile, disklessInitramfsFile, disklessStubFile, disklessReleaseFile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// newcFile renders one entry of a newc archive, made at stamp.
func newcFile(name string, mode, stamp int, body string) string {
	pad := func(n int) string { return strings.Repeat("\x00", -n&3) }
	out := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		stamp, mode, stamp, stamp, 1, stamp, len(body), stamp, stamp, 0, 0, len(name)+1, 0) + name + "\x00"
	return out + pad(len(out)) + body + pad(len(body))
}

// useFakeDracut puts a chroot on the PATH that stands in for dracut. The
// initramfs it leaves carries the tree's embedded command line, as the
// platform's dracut module does, and the stamp of the run in every field that
// can hold one; reversed turns the order of its files round. The archive is
// gzip-compressed with its time in the header.
func useFakeDracut(t *testing.T, stamp int, reversed bool) {
	t.Helper()
	bin := t.TempDir()
	cmdline := disklessInitramfsCmdline + "\n"
	files := []string{
		newcFile("bin", 0o120777, stamp, "usr/bin"),
		newcFile("etc/kernel/cmdline", 0o100644, stamp, cmdline),
		newcFile("init", 0o100755, stamp, "#!/bin/sh\n"),
		newcFile("usr/bin", 0o040755, stamp, ""),
	}
	if reversed {
		files[0], files[1], files[2], files[3] = files[3], files[2], files[1], files[0]
	}
	archive := strings.Join(files, "") + newcFile("TRAILER!!!", 0, 0, "")
	source := filepath.Join(bin, "initramfs.cpio")
	if err := os.WriteFile(source, []byte(archive), 0o644); err != nil {
		t.Fatal(err)
	}
	// The archive's command line is written above; a tree that embeds another
	// one is not what this fake stands for, so it fails.
	chroot := "#!/bin/sh\nset -e\nroot=$1\n[ \"$(cat \"$root/etc/kernel/cmdline\")\" = '" + disklessInitramfsCmdline + "' ]\n" +
		"for last; do :; done\ntouch -d @" + strconv.Itoa(stamp) + " '" + source + "'\ngzip -N -c '" + source + "' > \"$root$last\"\n"
	for name, script := range map[string]string{"chroot": chroot, "modprobe": "#!/bin/sh\n", "mount": "#!/bin/sh\n", "umount": "#!/bin/sh\n"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// bootableRunner is a disklessRunner whose installed root has what a boot
// image is made from, and whose mksquashfs and veritysetup write a digest of
// what they were given, so a change of the packed tree changes both files.
func bootableRunner() *disklessRunner {
	rec := newDisklessRunner()
	rec.tree["boot/vmlinuz-lts"] = "the kernel"
	rec.tree[testModulesPath] = "modules"
	rec.tree[testStubPath] = "the stub"
	rec.tree["usr/bin/platform-initrd"] = "the initrd"
	rec.tree["etc/kernel/cmdline"] = "root=UUID=scratch ro\n"
	return rec
}

func digestingRun(rec *disklessRunner) func(ctx context.Context, name string, args ...string) ([]byte, error) {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := rec.run(ctx, name, args...)
		if err != nil {
			return out, err
		}
		switch name {
		case "mksquashfs":
			return out, writeDigest(args[1], os.DirFS(args[0]), ".")
		case "veritysetup":
			rootfs := args[len(args)-2]
			return out, writeDigest(args[len(args)-1], os.DirFS(filepath.Dir(rootfs)), filepath.Base(rootfs))
		}
		return out, nil
	}
}

// writeDigest fills a block at path with the digest of the names and contents
// below root in tree.
func writeDigest(path string, tree fs.FS, root string) error {
	h := sha256.New()
	err := fs.WalkDir(tree, root, func(name string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := fs.ReadFile(tree, name)
		fmt.Fprintf(h, "%s %d %s\n", name, len(data), data)
		return err
	})
	if err != nil {
		return err
	}
	return os.WriteFile(path, bytes.Repeat(h.Sum(nil), disklessroot.BlockSize/sha256.Size), 0o644)
}

// bootableOptions builds rec's root with the real boot parts step.
func bootableOptions(t *testing.T, rec *disklessRunner) DisklessRootOptions {
	t.Helper()
	opts := disklessOptions(t, rec, &fakeAssemble{parts: 2})
	opts.Config.OS = &installer.OSConfig{OS: "alpine", Version: "3.22", Architecture: "x86_64"}
	opts.Runner = digestingRun(rec)
	opts.bootParts = nil
	return opts
}

func buildBootable(t *testing.T, opts DisklessRootOptions) *DisklessRoot {
	t.Helper()
	res, err := GenerateDisklessRoot(context.Background(), opts)
	if err != nil {
		t.Fatalf("GenerateDisklessRoot: %v", err)
	}
	return res
}

func readPart(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// gunzip is the archive inside an initramfs.
func gunzip(t *testing.T, path string) string {
	t.Helper()
	zr, err := gzip.NewReader(strings.NewReader(readPart(t, path)))
	if err != nil {
		t.Fatal(err)
	}
	archive, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(archive)
}

// The step hands out the installed root's own kernel and stub, the release
// text and an initramfs that carries platform-initrd.
func TestDisklessBootParts_KernelInitramfsStub(t *testing.T) {
	useFakeDracut(t, 7, false)
	opts := bootableOptions(t, bootableRunner())

	res := buildBootable(t, opts)

	dir := filepath.Join(opts.OutputDir, DisklessBootPartsDir)
	want := DisklessBootParts{
		Kernel:    filepath.Join(dir, "vmlinuz"),
		Initramfs: filepath.Join(dir, "initramfs"),
		Stub:      filepath.Join(dir, "stub.efi"),
		OSRelease: filepath.Join(dir, "os-release"),
	}
	if res.Boot != want {
		t.Errorf("boot parts = %+v, want %+v", res.Boot, want)
	}
	if got := readPart(t, res.Boot.Kernel); got != "the kernel" {
		t.Errorf("kernel = %q", got)
	}
	if got := readPart(t, res.Boot.Stub); got != "the stub" {
		t.Errorf("stub = %q", got)
	}
	if got := readPart(t, res.Boot.OSRelease); !strings.Contains(got, "3.22") {
		t.Errorf("release file = %q, want the installed release", got)
	}
	if got := gunzip(t, res.Boot.Initramfs); !strings.Contains(got, "usr/bin/platform-initrd\x00") || !strings.Contains(got, "the initrd") {
		t.Error("the initramfs does not carry platform-initrd")
	}
}

// A part the installed root does not give stops the build, by name.
func TestDisklessBootParts_MissingPartIsNamed(t *testing.T) {
	cases := map[string]func(opts *DisklessRootOptions, rec *disklessRunner){
		"kernel":       func(_ *DisklessRootOptions, rec *disklessRunner) { delete(rec.tree, "boot/vmlinuz-lts") },
		"EFI stub":     func(_ *DisklessRootOptions, rec *disklessRunner) { delete(rec.tree, testStubPath) },
		"initramfs":    func(_ *DisklessRootOptions, rec *disklessRunner) { delete(rec.tree, "usr/bin/platform-initrd") },
		"release file": func(opts *DisklessRootOptions, _ *disklessRunner) { opts.Config.OS = nil },
	}
	for part, mutate := range cases {
		t.Run(part, func(t *testing.T) {
			useFakeDracut(t, 7, false)
			rec := bootableRunner()
			opts := bootableOptions(t, rec)
			mutate(&opts, rec)

			_, err := GenerateDisklessRoot(context.Background(), opts)

			var missing *DisklessBootPartError
			if !errors.As(err, &missing) || missing.Part != part {
				t.Fatalf("err = %v, want a DisklessBootPartError for the %s", err, part)
			}
			if last := rec.calls[len(rec.calls)-1]; last != "losetup --detach "+testLoop {
				t.Errorf("last call = %q: the root partition was left attached", last)
			}
		})
	}
}

// A file the container did not hand over, or handed over empty, is found on
// the host too.
func TestDisklessBootParts_HandOffIsChecked(t *testing.T) {
	for part, file := range map[string]string{
		"kernel": disklessKernelFile, "initramfs": disklessInitramfsFile, "EFI stub": disklessStubFile, "release file": disklessReleaseFile,
	} {
		dir := t.TempDir()
		if err := fakeBootParts(context.Background(), installer.BootTree{}, dir, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := disklessBootPartsIn(dir); err != nil {
			t.Fatalf("complete parts: %v", err)
		}
		var missing *DisklessBootPartError
		if err := os.Truncate(filepath.Join(dir, file), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := disklessBootPartsIn(dir); !errors.As(err, &missing) || missing.Part != part {
			t.Errorf("empty %s: err = %v", part, err)
		}
		if err := os.Remove(filepath.Join(dir, file)); err != nil {
			t.Fatal(err)
		}
		if _, err := disklessBootPartsIn(dir); !errors.As(err, &missing) || missing.Part != part || !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("absent %s: err = %v", part, err)
		}
	}
}

// The root hash is known after the initramfs could state it and is not in it:
// the embedded command line selects the boot model and nothing else, and no
// part carries the hash.
func TestDisklessBootParts_InitramfsNamesNoRootHash(t *testing.T) {
	useFakeDracut(t, 7, false)

	res := buildBootable(t, bootableOptions(t, bootableRunner()))

	archive := gunzip(t, res.Boot.Initramfs)
	if !strings.Contains(archive, "platform_boot_model=diskless\n") {
		t.Error("the initramfs does not select the diskless boot model")
	}
	for _, part := range []string{archive, readPart(t, res.Boot.Kernel), readPart(t, res.Boot.Stub), readPart(t, res.Boot.OSRelease)} {
		for _, name := range []string{"platform_roothash", res.Manifest.RootHash, "root=UUID"} {
			if strings.Contains(part, name) {
				t.Errorf("a boot part names %q", name)
			}
		}
	}
}

// The step runs on the tree after it is packed: the squashfs and the hash
// tree are those of a build without the step.
func TestDisklessBootParts_SquashfsUnchanged(t *testing.T) {
	useFakeDracut(t, 7, false)
	with := buildBootable(t, bootableOptions(t, bootableRunner()))
	opts := bootableOptions(t, bootableRunner())
	opts.bootParts = fakeBootParts
	without := buildBootable(t, opts)

	if readPart(t, with.RootFS) != readPart(t, without.RootFS) {
		t.Error("the boot parts step changes the squashfs")
	}
	if readPart(t, with.Verity) != readPart(t, without.Verity) {
		t.Error("the boot parts step changes the hash tree")
	}
	if with.Manifest != without.Manifest {
		t.Errorf("manifest = %+v, want %+v", with.Manifest, without.Manifest)
	}
}

// Two builds of one tree give the same four files, although the two runs of
// dracut differ in the order, times, owners, inodes and compression header of
// what they leave.
func TestDisklessBootParts_BuiltTwiceIsTheSame(t *testing.T) {
	var builds []DisklessBootParts
	for run, reversed := range []bool{false, true} {
		useFakeDracut(t, 1000*(run+1), reversed)
		builds = append(builds, buildBootable(t, bootableOptions(t, bootableRunner())).Boot)
	}
	for part, paths := range map[string][2]string{
		"kernel":       {builds[0].Kernel, builds[1].Kernel},
		"initramfs":    {builds[0].Initramfs, builds[1].Initramfs},
		"EFI stub":     {builds[0].Stub, builds[1].Stub},
		"release file": {builds[0].OSRelease, builds[1].OSRelease},
	} {
		if readPart(t, paths[0]) != readPart(t, paths[1]) {
			t.Errorf("two builds give two versions of the %s", part)
		}
	}
}
