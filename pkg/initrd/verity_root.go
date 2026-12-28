package initrd

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
)

// verityRoot is a root image and its hash tree on two block devices, and
// where to mount them. Every boot model with a dm-verity root opens it here.
type verityRoot struct {
	run         DisklessRunner
	workDir     string
	rootMount   string
	mapper      string
	overlaySize string
	dataDev     string
	hashDev     string
	hash        string
	rootHash    string
	salt        string
	dataBlocks  int64
}

// lowerDir is where the verified squashfs is mounted read-only.
func (v verityRoot) lowerDir() string {
	return filepath.Join(v.workDir, "lower")
}

// mapperPath is the device the verity target is published as.
func (v verityRoot) mapperPath() string {
	return filepath.Join(disklessMapperDir, v.mapper)
}

// table is the dm-verity target for the root: format version 1, the pinned
// block sizes, the hash tree from its first block (there is no superblock),
// the signed root hash and salt, and a panic on any block that does not
// verify.
func (v verityRoot) table() string {
	blockSize := strconv.Itoa(disklessroot.BlockSize)
	sectors := v.dataBlocks * (disklessroot.BlockSize / 512)
	return strings.Join([]string{
		"0", strconv.FormatInt(sectors, 10), "verity", "1",
		v.dataDev, v.hashDev, blockSize, blockSize,
		strconv.FormatInt(v.dataBlocks, 10), "0",
		v.hash, v.rootHash, v.salt,
		"1", "panic_on_corruption",
	}, " ")
}

// mount opens the root through dm-verity, mounts the verified squashfs
// read-only and overlays it with a size-capped tmpfs at rootMount. Nothing is
// mounted unless dm-verity accepted the image; on any failure every step
// already taken is undone, newest first.
func (v verityRoot) mount(ctx context.Context) error {
	lower := v.lowerDir()
	overlay := filepath.Join(v.workDir, "overlay")
	upper := filepath.Join(overlay, "upper")
	overlayWork := filepath.Join(overlay, "work")

	// Cleanups run on a context that outlives a cancelled boot context.
	cleanupCtx := context.WithoutCancel(ctx)
	var undo []func()
	mounted := false
	defer func() {
		if mounted {
			return
		}
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}()

	// Every verity parameter is pinned here or signed: the hash tree has no
	// superblock, so nothing on the two devices chooses the algorithm, the
	// block sizes, the data length or the salt. The table goes straight to
	// device-mapper, whose dmsetup every node and its initramfs carry, so the
	// boot needs no cryptsetup.
	if _, err := runDiskless(ctx, v.run, "open dm-verity", "dmsetup", "create", v.mapper, "--readonly",
		"--table", v.table()); err != nil {
		return err
	}
	undo = append(undo, func() { disklessCleanup(cleanupCtx, v.run, "dmsetup", "remove", v.mapper) })

	for _, dir := range []string{lower, v.rootMount, overlay} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return &WrappedError{Msg: "create diskless mount directory", Err: err}
		}
	}
	if _, err := runDiskless(ctx, v.run, "mount the verified squashfs", "mount", "-t", "squashfs", "-o", "ro", v.mapperPath(), lower); err != nil {
		return err
	}
	undo = append(undo, func() { disklessCleanup(cleanupCtx, v.run, "umount", lower) })
	if _, err := runDiskless(ctx, v.run, "mount the overlay tmpfs", "mount", "-t", "tmpfs", "-o", "mode=755,size="+v.overlaySize, "tmpfs", overlay); err != nil {
		return err
	}
	undo = append(undo, func() { disklessCleanup(cleanupCtx, v.run, "umount", overlay) })
	for _, dir := range []string{upper, overlayWork} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return &WrappedError{Msg: "create diskless overlay directory", Err: err}
		}
	}
	overlayOptions := "lowerdir=" + lower + ",upperdir=" + upper + ",workdir=" + overlayWork
	if _, err := runDiskless(ctx, v.run, "mount the root overlay", "mount", "-t", "overlay", "-o", overlayOptions, "overlay", v.rootMount); err != nil {
		return err
	}
	mounted = true
	return nil
}
