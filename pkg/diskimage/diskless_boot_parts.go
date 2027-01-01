package diskimage

import (
	"context"
	"io"
	"os"
	"path/filepath"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
)

const (
	// DisklessBootPartsDir is the directory of the output that holds the
	// boot parts, from the in-container step to the host.
	DisklessBootPartsDir = "boot-parts"

	disklessKernelFile    = "vmlinuz"
	disklessInitramfsFile = "initramfs"
	disklessStubFile      = "stub.efi"
	disklessReleaseFile   = "os-release"

	// disklessInitramfsCmdline is the command line inside the initramfs, which
	// platform-initrd falls back to. It selects the boot model and no more: the
	// root hash is not known to the initramfs, and only the signed image's own
	// command line states it.
	disklessInitramfsCmdline = disklessroot.ParamBootModel + "=" + disklessroot.BootModel
)

// DisklessBootParts are the paths of the files a diskless node's boot image is
// put together from. None of them is signed, and none names a root hash.
type DisklessBootParts struct {
	// Kernel is the installed root's kernel.
	Kernel string
	// Initramfs carries platform-initrd and the drivers of that kernel.
	Initramfs string
	// Stub is the EFI program the image starts as.
	Stub string
	// OSRelease is the release text the image carries.
	OSRelease string
}

// disklessBootPartsIn are the boot parts in dir. Every one must be a regular
// file with content.
func disklessBootPartsIn(dir string) (DisklessBootParts, error) {
	parts := DisklessBootParts{
		Kernel:    filepath.Join(dir, disklessKernelFile),
		Initramfs: filepath.Join(dir, disklessInitramfsFile),
		Stub:      filepath.Join(dir, disklessStubFile),
		OSRelease: filepath.Join(dir, disklessReleaseFile),
	}
	for _, p := range []struct{ part, path string }{
		{"kernel", parts.Kernel},
		{"initramfs", parts.Initramfs},
		{"EFI stub", parts.Stub},
		{"release file", parts.OSRelease},
	} {
		info, err := os.Lstat(p.path)
		if err != nil {
			return DisklessBootParts{}, &DisklessBootPartError{Part: p.part, Err: err}
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return DisklessBootParts{}, &DisklessBootPartError{Part: p.part, Err: DisklessRootInputError{Field: p.path, Reason: "is not a file with content"}}
		}
	}
	return parts, nil
}

// writeDisklessBootParts makes the boot parts from the installed tree and
// leaves them in dir. It writes to the tree, so it runs once the root is
// packed. The initramfs is built last: a tree without a kernel or a stub is
// refused before dracut runs.
func writeDisklessBootParts(ctx context.Context, tree installer.BootTree, dir string, epoch int64) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return &StageError{Step: "creating the boot parts directory", Err: err}
	}
	for _, p := range []struct {
		part, file string
		make       func(dst string) error
	}{
		{"release file", disklessReleaseFile, func(dst string) error {
			release, err := tree.OSRelease()
			if err != nil {
				return err
			}
			return os.WriteFile(dst, []byte(release), 0o644)
		}},
		{"kernel", disklessKernelFile, func(dst string) error { return copyBootPart(tree.Kernel, dst) }},
		{"EFI stub", disklessStubFile, func(dst string) error { return copyBootPart(tree.Stub, dst) }},
		{"initramfs", disklessInitramfsFile, func(dst string) error {
			return copyBootPart(func() (string, error) {
				return tree.BuildInitramfs(ctx, disklessInitramfsCmdline, epoch)
			}, dst)
		}},
	} {
		if err := p.make(filepath.Join(dir, p.file)); err != nil {
			return &DisklessBootPartError{Part: p.part, Err: err}
		}
	}
	_, err := disklessBootPartsIn(dir)
	return err
}

// copyBootPart copies the file that locate finds to dst, readable by the
// host's user whatever its mode in the tree.
func copyBootPart(locate func() (string, error), dst string) error {
	src, err := locate()
	if err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
