package installer

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// initramfsBinary is where the initramfs carries platform-initrd.
const initramfsBinary = "usr/bin/platform-initrd"

// BootTree is an installed system's tree and the configuration it was
// installed with: what a boot image is made from.
type BootTree struct {
	// Dir is where the tree is mounted, writable.
	Dir string
	// Config is the configuration the tree was installed with. Its OS section
	// names the architecture, the kernel package and the release.
	Config *Config
	// Logger receives the build's log; nil means the default logger.
	Logger *logging.Logger
}

// installer is the installer whose steps this tree's boot files come from.
func (t BootTree) installer() (*installer, error) {
	if t.Dir == "" {
		return nil, ErrInvalidConfig("the installed tree has no directory")
	}
	if t.Config == nil || t.Config.OS == nil {
		return nil, ErrInvalidConfig("the installed tree has no OS configuration")
	}
	boot, err := resolveBootTarget(t.Config.OS.Architecture)
	if err != nil {
		return nil, err
	}
	logger := t.Logger
	if logger == nil {
		logger = logging.DefaultLogger()
	}
	return &installer{config: t.Config, boot: boot, logger: logger}, nil
}

// Kernel is the path of the kernel the tree boots, the FIPS one when the
// configuration asks for it.
func (t BootTree) Kernel() (string, error) {
	i, err := t.installer()
	if err != nil {
		return "", err
	}
	_, kernel, err := i.installedKernel(t.Dir)
	return kernel, err
}

// Stub is the path of the tree's EFI stub for its architecture.
func (t BootTree) Stub() (string, error) {
	i, err := t.installer()
	if err != nil {
		return "", err
	}
	return filepath.Join(t.Dir, i.bootTarget().stubPath), nil
}

// OSRelease is the release text a unified kernel image of the tree carries.
func (t BootTree) OSRelease() (string, error) {
	if t.Config == nil || t.Config.OS == nil {
		return "", ErrInvalidConfig("the installed tree has no OS configuration")
	}
	return generateOSRelease(t.Config.OS), nil
}

// BuildInitramfs builds the tree's initramfs with cmdline as the command line
// embedded in it, and returns its path in the tree. Every time in it is
// sourceDateEpoch, and it holds nothing of the run that made it, so one tree
// gives one initramfs. The command line files of the tree are overwritten.
func (t BootTree) BuildInitramfs(ctx context.Context, cmdline string, sourceDateEpoch int64) (string, error) {
	i, err := t.installer()
	if err != nil {
		return "", err
	}
	if sourceDateEpoch < 0 || sourceDateEpoch > math.MaxUint32 {
		return "", ErrInvalidConfig("source date epoch " + strconv.FormatInt(sourceDateEpoch, 10) + " does not fit an initramfs")
	}
	kernelVersion, _, err := i.installedKernel(t.Dir)
	if err != nil {
		return "", err
	}
	return i.buildInitramfs(ctx, t.Dir, kernelVersion, cmdline, &sourceDateEpoch)
}

// installedKernel is the version of the kernel modules in the tree at
// mountPoint and the path of the kernel it boots.
func (i *installer) installedKernel(mountPoint string) (kernelVersion, kernelPath string, err error) {
	// Detect kernel version from <mountPoint>/lib/modules/
	modulesPath := filepath.Join(mountPoint, "lib", "modules")
	entries, err := os.ReadDir(modulesPath)
	if err != nil {
		return "", "", ErrUKIBuild("failed to read kernel modules directory", err)
	}

	if len(entries) == 0 {
		return "", "", ErrUKIBuild("no kernel modules found", nil)
	}

	kernelVersion = entries[0].Name()
	i.logger.Debug("[UKI] Detected kernel version", "version", kernelVersion)

	// Determine kernel path - prioritize FIPS kernel if FIPS mode is enabled
	if i.config.OS != nil && i.config.OS.FIPS {
		// FIPS mode: use the FIPS-capable kernel
		kernelPath = filepath.Join(mountPoint, "boot", "vmlinuz-fips")
		if _, err := os.Stat(kernelPath); err != nil {
			return "", "", ErrUKIBuild("FIPS kernel not found (expected at /boot/vmlinuz-fips). FIPS mode is enabled but FIPS kernel was not installed.", err)
		}
		i.logger.Info("[UKI] Using FIPS-capable kernel", "path", kernelPath)
		return kernelVersion, kernelPath, nil
	}
	// Non-FIPS mode: the kernel the configured package installed. Alpine
	// names it after the package flavour (linux-lts -> vmlinuz-lts,
	// linux-rpi -> vmlinuz-rpi), not after the modules directory, which
	// carries the full version (6.12.85-0-rpi); the version-named path is
	// tried first for kernels that install one.
	kernelPath = filepath.Join(mountPoint, "boot", fmt.Sprintf("vmlinuz-%s", kernelVersion))
	if _, err := os.Stat(kernelPath); err != nil {
		kernelPath = filepath.Join(mountPoint, "boot", "vmlinuz-"+i.kernelFlavor())
		if _, err := os.Stat(kernelPath); err != nil {
			return "", "", ErrUKIBuild(fmt.Sprintf("kernel not found: %s", kernelPath), err)
		}
	}
	i.logger.Debug("[UKI] Using kernel", "path", kernelPath)
	return kernelVersion, kernelPath, nil
}

// buildInitramfs runs dracut in the tree at mountPoint, with cmdline as the
// command line it embeds, puts platform-initrd into the result and returns
// its path. With an epoch the initramfs is a function of the tree alone
// (writeReproducibleInitramfs).
func (i *installer) buildInitramfs(ctx context.Context, mountPoint, kernelVersion, cmdline string, epoch *int64) (string, error) {
	// Write kernel cmdline to /etc/kernel/cmdline in chroot
	// This is embedded in the initramfs by the platformd dracut module and parsed
	// by our cmdline hook as a fallback when getarg fails.
	kernelCmdlineDir := filepath.Join(mountPoint, "etc", "kernel")
	if err := os.MkdirAll(kernelCmdlineDir, 0755); err != nil {
		return "", ErrUKIBuild("failed to create /etc/kernel directory", err)
	}
	kernelCmdlinePath := filepath.Join(kernelCmdlineDir, "cmdline")
	if err := os.WriteFile(kernelCmdlinePath, []byte(cmdline+"\n"), 0644); err != nil {
		return "", ErrUKIBuild("failed to write /etc/kernel/cmdline", err)
	}
	i.logger.Info("[UKI] Wrote kernel cmdline to chroot", "path", kernelCmdlinePath, "cmdline", cmdline)

	// Write dracut.conf.d config to force kernel_cmdline in the UKI .cmdline section.
	// Alpine's dracut ignores the --kernel-cmdline CLI flag and falls back to
	// /proc/cmdline from the bind-mounted host, embedding the wrong root= UUID.
	// The kernel_cmdline conf variable cannot be ignored — dracut always reads it.
	dracutConfDir := filepath.Join(mountPoint, "etc", "dracut.conf.d")
	if err := os.MkdirAll(dracutConfDir, 0755); err != nil {
		return "", ErrUKIBuild("failed to create /etc/dracut.conf.d directory", err)
	}
	dracutConfPath := filepath.Join(dracutConfDir, "99-platformd-cmdline.conf")
	dracutConfContent := fmt.Sprintf("kernel_cmdline=%q\n", cmdline)
	if err := os.WriteFile(dracutConfPath, []byte(dracutConfContent), 0644); err != nil {
		return "", ErrUKIBuild("failed to write dracut.conf.d/99-platformd-cmdline.conf", err)
	}
	i.logger.Info("[UKI] Wrote dracut kernel_cmdline config", "path", dracutConfPath)

	// dracut must be run in chroot to use the target system's configuration
	i.logger.Info("[UKI] Running dracut in chroot to build initramfs")

	// Mount required filesystems for dracut to work in chroot
	i.logger.Debug("[UKI] Mounting /proc, /sys, /dev in chroot")

	// Create mount points
	mountDirs := []string{
		filepath.Join(mountPoint, "proc"),
		filepath.Join(mountPoint, "sys"),
		filepath.Join(mountPoint, "dev"),
	}

	for _, dir := range mountDirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return "", ErrUKIBuild(fmt.Sprintf("failed to create mount point %s", dir), err)
		}
	}

	// Load required kernel modules for dracut
	i.logger.Debug("[UKI] Loading kernel modules for dracut")
	modules := []string{"dm_mod", "dm_crypt"}
	for _, mod := range modules {
		modprobeCmd := exec.CommandContext(ctx, "modprobe", mod)
		if err := modprobeCmd.Run(); err != nil {
			i.logger.Warnf("[UKI] Failed to load module %s: %v (may already be loaded)", mod, err)
		}
	}

	// Mount filesystems (proc and sys need proper mounts, not bind mounts)
	mounts := []struct{ fstype, source, target, options string }{
		{"proc", "proc", filepath.Join(mountPoint, "proc"), ""},
		{"sysfs", "sysfs", filepath.Join(mountPoint, "sys"), ""},
		{"", "/dev", filepath.Join(mountPoint, "dev"), "bind"},
	}

	for _, m := range mounts {
		var mountCmd *exec.Cmd
		if m.options == "bind" {
			mountCmd = exec.CommandContext(ctx, "mount", "--bind", m.source, m.target)
		} else {
			mountCmd = exec.CommandContext(ctx, "mount", "-t", m.fstype, m.source, m.target)
		}
		if err := mountCmd.Run(); err != nil {
			i.logger.Warnf("[UKI] Failed to mount %s: %v", m.target, err)
		}
	}

	// Ensure umount happens even if dracut fails
	defer func() {
		// Unmount in reverse order
		for i := len(mounts) - 1; i >= 0; i-- {
			umountCmd := exec.Command("umount", mounts[i].target)
			_ = umountCmd.Run() // Ignore errors during cleanup
		}
	}()

	// Create symlinks for Alpine-specific binary paths
	// On Alpine, some binaries are in /bin instead of /usr/bin, but dracut
	// modules (like 95ima) expect them in /usr/bin.
	alpineSymlinks := []struct {
		src, dst string
	}{
		{"/bin/keyctl", filepath.Join(mountPoint, "usr", "bin", "keyctl")},
	}
	for _, link := range alpineSymlinks {
		srcInChroot := filepath.Join(mountPoint, link.src)
		if _, err := os.Stat(srcInChroot); err == nil {
			// Source exists in chroot, check if symlink destination exists
			if _, err := os.Lstat(link.dst); err != nil {
				// Destination doesn't exist, create symlink
				if err := os.Symlink(link.src, link.dst); err != nil {
					i.logger.Warnf("[UKI] Failed to create symlink %s -> %s: %v", link.dst, link.src, err)
				} else {
					i.logger.Debug("[UKI] Created symlink for Alpine compatibility", "symlink", link.dst, "target", link.src)
				}
			}
		}
	}

	// Build initramfs with dracut (WITHOUT --uefi)
	// Alpine's dracut ignores --kernel-cmdline and kernel_cmdline conf when building
	// UKI, always reading /proc/cmdline from the bind-mounted host instead.
	// Solution: build initramfs separately, then assemble UKI manually with objcopy.
	initramfsPath := filepath.Join(mountPoint, "boot", fmt.Sprintf("initramfs-%s", kernelVersion))
	initramfsRelPath := strings.TrimPrefix(initramfsPath, mountPoint)

	dracutArgs := []string{
		"chroot", mountPoint,
		"dracut",
		"--force",
		"--no-hostonly",
		"--kver", kernelVersion,
		"--add", "platformd lvm dm",
		"--install", "modprobe insmod",
		"--add-drivers", i.dracutDrivers(),
		// dracut's own network and nbd modules stay out for every boot
		// model: the platformd module brings up the network itself
		// (platformd_install_network), and a diskless-nbd node's
		// platform-initrd attaches its export without nbd-client.
		"--omit", "crypt network network-legacy nbd nfs",
		// CRITICAL: dracut by default prepends an early-microcode cpio
		// archive (uncompressed AuthenticAMD.bin / GenuineIntel.bin) to
		// the main initramfs. The kernel decoder concatenates them at
		// boot time, but our injectPlatformInitrdIntoInitramfs step has
		// to extract / modify / repack the initramfs and the standard
		// `cat | cpio -idm` only consumes the FIRST archive (microcode),
		// missing the actual rootfs initramfs entirely. With
		// --no-early-microcode dracut produces a SINGLE-archive initramfs
		// our shell-based extract+repack pipeline can handle. The
		// downside is the CPU loads its microcode from disk later in
		// boot rather than during the EFI handover, which is fine for
		// our deployment because we're running production-built systems
		// where late microcode updates are acceptable.
		"--no-early-microcode",
	}
	if epoch != nil {
		dracutArgs = append(dracutArgs, "--reproducible")
	}
	dracutArgs = append(dracutArgs, initramfsRelPath)

	i.logger.Debug("[UKI] Dracut command (initramfs only)", "args", strings.Join(dracutArgs, " "))

	cmd := exec.CommandContext(ctx, dracutArgs[0], dracutArgs[1:]...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if epoch != nil {
		cmd.Env = append(os.Environ(), "SOURCE_DATE_EPOCH="+strconv.FormatInt(*epoch, 10))
	}

	if err := cmd.Run(); err != nil {
		return "", ErrUKIBuild(fmt.Sprintf("dracut failed: %v", err), err)
	}

	// Verify initramfs was created
	initramfsInfo, err := os.Stat(initramfsPath)
	if err != nil {
		return "", ErrUKIBuild("initramfs not found after dracut", err)
	}
	if initramfsInfo.Size() == 0 {
		return "", ErrUKIBuild("dracut produced empty initramfs", nil)
	}
	i.logger.Info("[UKI] Initramfs built", "path", initramfsPath, "size", initramfsInfo.Size())

	// CRITICAL: Inject platform-initrd binary directly into the initramfs.
	// Dracut's inst_binary/inst_simple silently fails for statically linked Go
	// binaries, so the archive dracut left is unpacked and written again with
	// the binary in it.
	if epoch != nil {
		err = writeReproducibleInitramfs(ctx, mountPoint, initramfsPath, uint32(*epoch))
	} else {
		err = i.injectPlatformInitrdIntoInitramfs(ctx, mountPoint, initramfsPath)
	}
	if err != nil {
		return "", ErrUKIBuild("failed to inject platform-initrd into initramfs", err)
	}
	i.logger.Info("[UKI] platform-initrd injected into initramfs")
	return initramfsPath, nil
}

// The numeric fields of a newc header, in their order after the magic.
const (
	cpioIno = iota
	cpioMode
	cpioUID
	cpioGID
	cpioNlink
	cpioMtime
	cpioFileSize
	cpioDevMajor
	cpioDevMinor
	cpioRdevMajor
	cpioRdevMinor
	cpioNameSize
	cpioCheck
	cpioFields
)

const (
	cpioMagic      = "070701"
	cpioHeaderSize = len(cpioMagic) + 8*cpioFields
	cpioTrailer    = "TRAILER!!!"
	cpioTypeMask   = 0o170000
	cpioDirectory  = 0o040000
	cpioRegular    = 0o100000
)

// cpioEntry is one file of a newc archive.
type cpioEntry struct {
	name   string
	fields [cpioFields]uint32
	data   []byte
}

func (e *cpioEntry) isDir() bool { return e.fields[cpioMode]&cpioTypeMask == cpioDirectory }

// write appends the entry to an archive.
func (e *cpioEntry) write(out *bytes.Buffer) {
	fields := e.fields
	fields[cpioFileSize] = uint32(len(e.data))
	fields[cpioNameSize] = uint32(len(e.name) + 1)
	fields[cpioCheck] = 0
	out.WriteString(cpioMagic)
	for _, f := range fields {
		fmt.Fprintf(out, "%08X", f)
	}
	out.WriteString(e.name)
	out.WriteByte(0)
	out.Write(make([]byte, cpioPadding(cpioHeaderSize+len(e.name)+1)))
	out.Write(e.data)
	out.Write(make([]byte, cpioPadding(len(e.data))))
}

// cpioPadding is the number of zero bytes that align n to four.
func cpioPadding(n int) int { return -n & 3 }

// parseCPIO reads a single newc archive. Names lose their leading "./" and
// "/", as an extraction below a directory drops them.
func parseCPIO(archive []byte) ([]*cpioEntry, error) {
	var entries []*cpioEntry
	rest := archive
	// take cuts n bytes and their padding; lead is what precedes them in the
	// padded unit.
	take := func(lead, n int) ([]byte, bool) {
		if n > len(rest) {
			return nil, false
		}
		field := rest[:n]
		rest = rest[min(n+cpioPadding(lead+n), len(rest)):]
		return field, true
	}
	for {
		if len(rest) < cpioHeaderSize {
			return nil, &InitramfsFormatError{Reason: "the archive ends without a trailer"}
		}
		if string(rest[:len(cpioMagic)]) != cpioMagic {
			return nil, &InitramfsFormatError{Reason: "an entry is not in the newc format"}
		}
		e := &cpioEntry{}
		for n := range e.fields {
			at := len(cpioMagic) + 8*n
			value, err := strconv.ParseUint(string(rest[at:at+8]), 16, 32)
			if err != nil {
				return nil, &InitramfsFormatError{Reason: "an entry's header is not hexadecimal"}
			}
			e.fields[n] = uint32(value)
		}
		rest = rest[cpioHeaderSize:]
		name, ok := take(cpioHeaderSize, int(e.fields[cpioNameSize]))
		if !ok || len(name) < 2 {
			return nil, &InitramfsFormatError{Reason: "an entry has no name"}
		}
		e.name = string(name[:len(name)-1])
		if e.name == cpioTrailer {
			break
		}
		if e.data, ok = take(0, int(e.fields[cpioFileSize])); !ok {
			return nil, &InitramfsFormatError{Reason: e.name + " is cut short"}
		}
		e.name = strings.TrimPrefix(path.Clean("/"+e.name), "/")
		if e.name == "" {
			e.name = "."
		}
		entries = append(entries, e)
	}
	// A second archive would be lost: the kernel reads it, this does not.
	if len(bytes.TrimLeft(rest, "\x00")) != 0 {
		return nil, &InitramfsFormatError{Reason: "more than one archive"}
	}
	return entries, nil
}

// reproducibleCPIO is the archive of entries with binary as platform-initrd.
// Entries are in name order, owned by root, dated epoch and numbered in that
// order on no device, so nothing of the filesystem or the run that made them
// is left.
func reproducibleCPIO(entries []*cpioEntry, binary []byte, epoch uint32) []byte {
	names := map[string]bool{}
	entries = slices.DeleteFunc(slices.Clone(entries), func(e *cpioEntry) bool {
		names[e.name] = true
		return e.name == initramfsBinary
	})
	for _, dir := range []string{"usr", "usr/bin"} {
		if !names[dir] {
			e := &cpioEntry{name: dir}
			e.fields[cpioMode] = cpioDirectory | 0o755
			entries = append(entries, e)
		}
	}
	added := &cpioEntry{name: initramfsBinary, data: binary}
	added.fields[cpioMode] = cpioRegular | 0o755
	entries = append(entries, added)
	slices.SortStableFunc(entries, func(a, b *cpioEntry) int { return cmp.Compare(a.name, b.name) })

	// The names of one file share its inode, and the last one carries the
	// data.
	links := map[[3]uint32][]*cpioEntry{}
	for _, e := range entries {
		if !e.isDir() && e.fields[cpioNlink] > 1 {
			id := [3]uint32{e.fields[cpioDevMajor], e.fields[cpioDevMinor], e.fields[cpioIno]}
			links[id] = append(links[id], e)
		}
	}
	first := map[*cpioEntry]*cpioEntry{}
	for _, group := range links {
		last := group[len(group)-1]
		for _, e := range group {
			first[e] = group[0]
			e.fields[cpioNlink] = uint32(len(group))
			if e != last && len(e.data) > 0 {
				last.data, e.data = e.data, nil
			}
		}
	}

	var out bytes.Buffer
	for n, e := range entries {
		e.fields[cpioIno] = uint32(n + 1)
		if f := first[e]; f != nil {
			e.fields[cpioIno] = f.fields[cpioIno]
		} else if e.isDir() {
			e.fields[cpioNlink] = 2
		} else {
			e.fields[cpioNlink] = 1
		}
		e.fields[cpioUID], e.fields[cpioGID] = 0, 0
		e.fields[cpioDevMajor], e.fields[cpioDevMinor] = 0, 0
		e.fields[cpioMtime] = epoch
		e.write(&out)
	}
	trailer := &cpioEntry{name: cpioTrailer}
	trailer.fields[cpioNlink] = 1
	trailer.write(&out)
	return out.Bytes()
}

// reproducibleCompressor is decompressorToCompressor with what depends on the
// machine or the clock taken out: xz and zstd split their input by the number
// of processors, and lzop has no form that is known to leave its time out.
func reproducibleCompressor(decompressor string) (string, error) {
	switch decompressor {
	case "xzcat":
		return "xz --check=crc32 -T1 -z", nil
	case "zstdcat":
		return "zstd -T1", nil
	case "lzop -d":
		return "", &InitramfsFormatError{Reason: "an lzop header carries the time of the build"}
	}
	return decompressorToCompressor(decompressor), nil
}

// writeReproducibleInitramfs replaces the initramfs with one that holds the
// tree's platform-initrd and nothing of the run that made it, compressed as it
// was. On an error the initramfs stays as it was.
func writeReproducibleInitramfs(ctx context.Context, mountPoint, initramfsPath string, epoch uint32) error {
	binary, err := os.ReadFile(filepath.Join(mountPoint, filepath.FromSlash(initramfsBinary)))
	if err != nil {
		return &WrappedError{Msg: "failed to read platform-initrd", Err: err}
	}
	decompressor, err := detectInitramfsDecompressor(initramfsPath)
	if err != nil {
		return &WrappedError{Msg: "failed to detect initramfs compression", Err: err}
	}
	compressor, err := reproducibleCompressor(decompressor)
	if err != nil {
		return err
	}
	in, err := os.Open(initramfsPath)
	if err != nil {
		return &WrappedError{Msg: "failed to open the initramfs", Err: err}
	}
	defer in.Close()
	var archive bytes.Buffer
	if err := filter(ctx, decompressor, in, &archive); err != nil {
		return err
	}
	entries, err := parseCPIO(archive.Bytes())
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(entries, func(e *cpioEntry) bool { return e.name == "bin" }) {
		return &InitramfsFormatError{Reason: "it has no /bin"}
	}

	newPath := initramfsPath + ".new"
	out, err := os.OpenFile(newPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return &WrappedError{Msg: "failed to create the new initramfs", Err: err}
	}
	err = filter(ctx, compressor, bytes.NewReader(reproducibleCPIO(entries, binary, epoch)), out)
	if closeErr := out.Close(); err == nil && closeErr != nil {
		err = &WrappedError{Msg: "failed to write the new initramfs", Err: closeErr}
	}
	if err == nil {
		if renameErr := os.Rename(newPath, initramfsPath); renameErr != nil {
			err = &WrappedError{Msg: "failed to replace initramfs", Err: renameErr}
		}
	}
	if err != nil {
		_ = os.Remove(newPath)
	}
	return err
}

// filter runs in through command, a program and its arguments, into out.
func filter(ctx context.Context, command string, in io.Reader, out io.Writer) error {
	args := strings.Fields(command)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	var stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, &stderr
	if err := cmd.Run(); err != nil {
		return &CommandOutputError{Msg: "failed to run " + command, Err: err, Detail: fmt.Sprintf(" (stderr: %s)", stderr.String())}
	}
	return nil
}
