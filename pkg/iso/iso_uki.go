// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package iso

import (
	"context"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/artifacts"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uki"
)

// The installer ISO's UEFI boot under media signing (#356).
//
// A media-signing build boots UEFI firmware straight into one DB-signed
// unified kernel image: the systemd stub, the kernel, the installer initramfs
// and the command line in one PE that firmware verifies before it runs any of
// it. There is no GRUB on that path, so nothing runs between the firmware's
// check and the kernel, and the command line cannot be edited at boot. This
// is the chain the installed node boots too (docs/installer/iso-building.md),
// and it closes the gap where firmware verified a signed GRUB that then loaded
// an unsigned kernel and initrd. A build that does not sign keeps the GRUB
// loader; the BIOS path is untouched.

// isoUKIStubPackage is the Alpine package that carries the systemd stub, the
// PE base of the unified kernel image.
const isoUKIStubPackage = "systemd-efistub"

// isoBootEntry is what the ISO's GRUB configuration boots: the kernel and
// initrds of its first `linux`/`initrd` pair, the entry a zero-timeout,
// default-0 menu runs, with the command line ConfigureBootloader wrote.
type isoBootEntry struct {
	// Kernel and Initrds are paths relative to the media root.
	Kernel  string
	Initrds []string
	Cmdline string
}

// ISOBootEntryError reports a GRUB configuration the signed UKI cannot be
// built from.
type ISOBootEntryError struct {
	Reason string
}

// Error implements error.
func (e *ISOBootEntryError) Error() string {
	return "iso: the GRUB configuration's boot entry cannot be built into a signed UKI: " + e.Reason
}

// UKIStubMissingError reports a media-signing build with no systemd stub:
// neither the media's prefetched systemd-efistub package nor the build host
// carries it.
type UKIStubMissingError struct {
	Package  string
	HostPath string
}

// Error implements error.
func (e *UKIStubMissingError) Error() string {
	return "iso: the signed installer UKI needs the systemd stub: no " + e.Package +
		" package on the media and no " + e.HostPath + " on the build host (install " + e.Package + ")"
}

// parseISOBootEntry returns the first `linux` line of grubCfg and the first
// `initrd` line after it. A path that leaves the media root, or a command
// line with a GRUB variable in it (nothing expands it once the line is a UKI
// section), is refused.
func parseISOBootEntry(grubCfg string) (isoBootEntry, error) {
	var entry isoBootEntry
	for _, line := range strings.Split(grubCfg, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch {
		case entry.Kernel == "" && (fields[0] == "linux" || fields[0] == "linuxefi"):
			if len(fields) < 2 {
				return isoBootEntry{}, &ISOBootEntryError{Reason: "a linux line names no kernel"}
			}
			kernel, err := mediaRelativePath(fields[1])
			if err != nil {
				return isoBootEntry{}, err
			}
			entry.Kernel = kernel
			entry.Cmdline = strings.Join(fields[2:], " ")
		case entry.Kernel != "" && (fields[0] == "initrd" || fields[0] == "initrdefi"):
			for _, f := range fields[1:] {
				initrd, err := mediaRelativePath(f)
				if err != nil {
					return isoBootEntry{}, err
				}
				entry.Initrds = append(entry.Initrds, initrd)
			}
		}
		if len(entry.Initrds) > 0 {
			break
		}
	}
	switch {
	case entry.Kernel == "":
		return isoBootEntry{}, &ISOBootEntryError{Reason: "no linux line"}
	case len(entry.Initrds) == 0:
		return isoBootEntry{}, &ISOBootEntryError{Reason: "no initrd line after the linux line"}
	case entry.Cmdline == "":
		return isoBootEntry{}, &ISOBootEntryError{Reason: "the linux line carries no command line"}
	case strings.Contains(entry.Cmdline, "$"):
		return isoBootEntry{}, &ISOBootEntryError{Reason: "the command line uses a GRUB variable: " + entry.Cmdline}
	}
	return entry, nil
}

// mediaRelativePath turns a GRUB path such as /boot/vmlinuz-lts into a path
// relative to the media root, refusing a device prefix or a path that leaves
// the root.
func mediaRelativePath(p string) (string, error) {
	if strings.ContainsAny(p, "()$") {
		return "", &ISOBootEntryError{Reason: "path " + p + " is not a plain path on the media"}
	}
	rel := strings.TrimPrefix(path.Clean("/"+p), "/")
	if rel == "" || !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", &ISOBootEntryError{Reason: "path " + p + " is not a file on the media"}
	}
	return filepath.FromSlash(rel), nil
}

// isoUKIStub returns the systemd stub the media's UKI is built on: the one in
// the media's own prefetched systemd-efistub package (the target's, whatever
// the build host is), extracted into workDir, else the build host's. Neither
// fails the build: a media-signing ISO is never emitted with an unsigned
// kernel.
func (c *Customizer) isoUKIStub(workDir string) (string, error) {
	arch := c.config.architecture()
	hostPath, err := uki.StubPath(arch)
	if err != nil {
		return "", err
	}
	prefetchDir := filepath.Join(c.config.Directories.ISO, "apks-prefetch", string(arch))
	apk, err := findPackageFile(prefetchDir, isoUKIStubPackage)
	if err != nil {
		return "", err
	}
	if apk != "" {
		inArchive := strings.TrimPrefix(filepath.ToSlash(hostPath), "/")
		prefix, base := path.Split(inArchive)
		written, err := artifacts.ExtractTarGz(apk, prefix, workDir, func(rel string) bool { return rel == base })
		if err != nil {
			return "", &WrappedError{Msg: "failed to extract the systemd stub from " + apk, Err: err}
		}
		if len(written) == 0 {
			return "", &MissingInputError{Input: "systemd stub", Path: apk + ":" + inArchive, Err: os.ErrNotExist}
		}
		c.logger.Info("Using the media's systemd stub for the installer UKI", "package", filepath.Base(apk))
		return filepath.Join(workDir, base), nil
	}
	if _, err := os.Stat(hostPath); err == nil {
		c.logger.Info("Using the build host's systemd stub for the installer UKI", "path", hostPath)
		return hostPath, nil
	}
	return "", &UKIStubMissingError{Package: isoUKIStubPackage, HostPath: hostPath}
}

// findPackageFile returns <name>-<version>.apk in dir, or "" when there is
// none. The version must start with a digit, so a sibling package such as
// <name>-doc never matches.
func findPackageFile(dir, name string) (string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, name+"-*.apk"))
	if err != nil {
		return "", &WrappedError{Msg: "failed to search " + dir + " for " + name, Err: err}
	}
	for _, m := range matches {
		rest := strings.TrimPrefix(filepath.Base(m), name+"-")
		if rest != "" && rest[0] >= '0' && rest[0] <= '9' {
			return m, nil
		}
	}
	return "", nil
}

// buildISOUKI writes the unsigned unified kernel image of the ISO's boot
// entry to outPath, using workDir for intermediate files.
func (c *Customizer) buildISOUKI(outPath, workDir string) error {
	grubCfg, err := os.ReadFile(filepath.Join(c.config.Directories.ISO, "boot", "grub", "grub.cfg"))
	if err != nil {
		return &WrappedError{Msg: "failed to read ISO grub.cfg", Err: err}
	}
	entry, err := parseISOBootEntry(string(grubCfg))
	if err != nil {
		return err
	}
	initrd, err := c.isoUKIInitrd(entry.Initrds, workDir)
	if err != nil {
		return err
	}
	stubPath, err := c.isoUKIStub(workDir)
	if err != nil {
		return err
	}

	image, err := uki.FromFiles(filepath.Join(c.config.Directories.ISO, entry.Kernel), initrd, entry.Cmdline)
	if err != nil {
		return &WrappedError{Msg: "failed to open the ISO kernel and initrd", Err: err}
	}
	defer image.Close()
	stub, err := os.Open(stubPath)
	if err != nil {
		return &WrappedError{Msg: "failed to open the systemd stub", Err: err}
	}
	defer stub.Close()
	image.Stub = stub

	builder := uki.NewBuilder(c.logger)
	if err := builder.SetArchitecture(string(c.config.architecture())); err != nil {
		return &WrappedError{Msg: "unsupported installer UKI architecture", Err: err}
	}
	if err := builder.BuildFile(image, outPath); err != nil {
		return &WrappedError{Msg: "failed to build the installer UKI", Err: err}
	}
	c.logger.Info("Built the installer UKI", "kernel", entry.Kernel, "initrds", strings.Join(entry.Initrds, " "))
	return nil
}

// isoUKIInitrd returns the one initramfs the UKI carries: the entry's only
// initrd, or its initrds concatenated in order, as the kernel reads several.
func (c *Customizer) isoUKIInitrd(initrds []string, workDir string) (string, error) {
	if len(initrds) == 1 {
		return filepath.Join(c.config.Directories.ISO, initrds[0]), nil
	}
	joined := filepath.Join(workDir, "initrd.img")
	out, err := os.Create(joined)
	if err != nil {
		return "", &WrappedError{Msg: "failed to create the joined initrd", Err: err}
	}
	for _, rel := range initrds {
		in, err := os.Open(filepath.Join(c.config.Directories.ISO, rel))
		if err != nil {
			out.Close()
			return "", &WrappedError{Msg: "failed to open initrd " + rel, Err: err}
		}
		_, err = io.Copy(out, in)
		in.Close()
		if err != nil {
			out.Close()
			return "", &WrappedError{Msg: "failed to join initrd " + rel, Err: err}
		}
	}
	if err := out.Close(); err != nil {
		return "", &WrappedError{Msg: "failed to write the joined initrd", Err: err}
	}
	return joined, nil
}

// installSignedISOUKI makes the DB-signed UKI the media's UEFI boot file:
// built from the GRUB entry, signed and verified by signISOBootloader, then
// placed at bootx64Path and in the El Torito efi.img firmware loads.
func (c *Customizer) installSignedISOUKI(ctx context.Context, bootx64Path string) error {
	workDir, err := os.MkdirTemp("", "iso-uki-*")
	if err != nil {
		return &WrappedError{Msg: "failed to create temp directory", Err: err}
	}
	defer os.RemoveAll(workDir)

	ukiPath := filepath.Join(workDir, filepath.Base(bootx64Path))
	if err := c.buildISOUKI(ukiPath, workDir); err != nil {
		return err
	}
	if err := c.signISOBootloader(ctx, ukiPath); err != nil {
		return err
	}
	if err := copyFile(ukiPath, bootx64Path); err != nil {
		return &WrappedError{Msg: "failed to install the signed installer UKI", Err: err}
	}
	efiImgPath := filepath.Join(c.config.Directories.ISO, "boot", "grub", "efi.img")
	if err := c.regenerateEFIImage(ukiPath, efiImgPath); err != nil {
		return &WrappedError{Msg: "failed to regenerate efi.img", Err: err}
	}
	c.logger.Info("UEFI boots the signed installer UKI", "path", bootx64Path)
	return nil
}

// efiImageFATType is the FAT width mkfs.vfat formats an efi.img of sizeMB
// with: FAT12 for the small GRUB image, FAT16 once the image carries a
// kernel and initramfs, past what FAT12's cluster count addresses.
func efiImageFATType(sizeMB int64) string {
	if sizeMB < 32 {
		return "12"
	}
	return "16"
}
