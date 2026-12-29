package initrd

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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

const (
	defaultBlockSysDir = "/sys/block"
	defaultDevDir      = "/dev"
	// rootDiskWait bounds the wait for the kernel to probe the two disks, and
	// rootDiskPoll is the time between two looks.
	rootDiskWait = 30 * time.Second
	rootDiskPoll = 200 * time.Millisecond
	// sysfsSectorSize is the unit of /sys/block/<disk>/size on every disk.
	sysfsSectorSize = 512
)

// ConfidentialRootConfig describes the root of a confidential guest: the
// diskless image and its hash tree on two read-only disks. Params come from
// the kernel command line; the rest are local defaults.
type ConfidentialRootConfig struct {
	Params      disklessroot.ConfidentialParams
	WorkDir     string
	RootMount   string
	Mapper      string
	OverlaySize string
	Runner      DisklessRunner
	// SysDir lists the block devices, DevDir holds their nodes, and DiskWait
	// is how long the disks may take to appear.
	SysDir   string
	DevDir   string
	DiskWait time.Duration
}

// ConfidentialRootMount describes the mounted root of a confidential guest.
type ConfidentialRootMount struct {
	DataDisk   string
	HashDisk   string
	MapperPath string
	LowerDir   string
	RootMount  string
}

func (c *ConfidentialRootConfig) withDefaults() {
	if c.WorkDir == "" {
		c.WorkDir = defaultDisklessWorkDir
	}
	if c.RootMount == "" {
		c.RootMount = defaultDisklessRootMount
	}
	if c.Mapper == "" {
		c.Mapper = defaultDisklessMapper
	}
	if c.OverlaySize == "" {
		c.OverlaySize = defaultDisklessOverlaySize
	}
	if c.Runner == nil {
		c.Runner = runDisklessCommand
	}
	if c.SysDir == "" {
		c.SysDir = defaultBlockSysDir
	}
	if c.DevDir == "" {
		c.DevDir = defaultDevDir
	}
	if c.DiskWait == 0 {
		c.DiskWait = rootDiskWait
	}
}

// MountConfidentialRoot finds the two root disks by serial number, opens them
// through dm-verity under the root hash and mounts them like the diskless
// root. The serial numbers and sizes only find the disks and catch a wrong
// one early: whether the bytes are the right ones is decided by the root hash.
// It uses no network.
func MountConfidentialRoot(ctx context.Context, cfg ConfidentialRootConfig) (*ConfidentialRootMount, error) {
	cfg.withDefaults()
	params := cfg.Params
	if err := params.Validate(); err != nil {
		return nil, err
	}
	disks, err := waitRootDisks(ctx, cfg.SysDir, cfg.DiskWait)
	if err != nil {
		return nil, err
	}
	for serial, want := range map[string]int64{
		disklessroot.RootDiskSerial:   params.RootFSSize,
		disklessroot.VerityDiskSerial: params.VeritySize,
	} {
		if err := checkRootDiskSize(cfg.SysDir, disks[serial], serial, want); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(cfg.WorkDir, 0o700); err != nil {
		return nil, &WrappedError{Msg: "create confidential root work directory", Err: err}
	}
	root := verityRoot{
		run:         cfg.Runner,
		workDir:     cfg.WorkDir,
		rootMount:   cfg.RootMount,
		mapper:      cfg.Mapper,
		overlaySize: cfg.OverlaySize,
		dataDev:     filepath.Join(cfg.DevDir, disks[disklessroot.RootDiskSerial]),
		hashDev:     filepath.Join(cfg.DevDir, disks[disklessroot.VerityDiskSerial]),
		hash:        params.Hash,
		rootHash:    params.RootHash,
		salt:        params.Salt,
		dataBlocks:  params.DataBlocks(),
	}
	if err := root.mount(ctx); err != nil {
		return nil, err
	}
	return &ConfidentialRootMount{
		DataDisk:   root.dataDev,
		HashDisk:   root.hashDev,
		MapperPath: root.mapperPath(),
		LowerDir:   root.lowerDir(),
		RootMount:  cfg.RootMount,
	}, nil
}

// waitRootDisks looks for the two root disks until both are there or wait is
// over. It returns the kernel name of each by serial number.
func waitRootDisks(ctx context.Context, sysDir string, wait time.Duration) (map[string]string, error) {
	deadline := time.Now().Add(wait)
	for {
		disks, err := findRootDisks(sysDir)
		if err != nil {
			return nil, err
		}
		missing := ""
		for _, serial := range []string{disklessroot.RootDiskSerial, disklessroot.VerityDiskSerial} {
			if disks[serial] == "" {
				missing = serial
				break
			}
		}
		if missing == "" {
			return disks, nil
		}
		if !time.Now().Before(deadline) {
			return nil, &RootDiskMissingError{Serial: missing}
		}
		select {
		case <-ctx.Done():
			return nil, &WrappedError{Msg: "wait for the disk with serial number " + missing, Err: ctx.Err()}
		case <-time.After(rootDiskPoll):
		}
	}
}

// findRootDisks reads the serial number of every block device once. Two disks
// with the serial number of one part are refused: nothing says which is meant.
func findRootDisks(sysDir string) (map[string]string, error) {
	entries, err := os.ReadDir(sysDir)
	if err != nil {
		return nil, &WrappedError{Msg: "list the block devices", Err: err}
	}
	disks := make(map[string]string, 2)
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(sysDir, entry.Name(), "serial"))
		if err != nil {
			// Loop, device-mapper and many other devices have no serial
			// number, so they are not a root disk.
			continue
		}
		serial := strings.TrimSpace(string(raw))
		if serial != disklessroot.RootDiskSerial && serial != disklessroot.VerityDiskSerial {
			continue
		}
		if other, ok := disks[serial]; ok {
			return nil, &RootDiskAmbiguousError{Serial: serial, Disks: [2]string{other, entry.Name()}}
		}
		disks[serial] = entry.Name()
	}
	return disks, nil
}

// checkRootDiskSize refuses a disk whose size is not the stated one.
func checkRootDiskSize(sysDir, disk, serial string, want int64) error {
	raw, err := os.ReadFile(filepath.Join(sysDir, disk, "size"))
	if err != nil {
		return &WrappedError{Msg: "read the size of disk " + disk, Err: err}
	}
	sectors, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return &WrappedError{Msg: "parse the size of disk " + disk, Err: err}
	}
	if want%sysfsSectorSize != 0 || sectors != want/sysfsSectorSize {
		return &RootDiskSizeError{Serial: serial, Disk: disk, Want: want, Got: sectors * sysfsSectorSize}
	}
	return nil
}
