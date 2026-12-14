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
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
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
		case fields[0] == "set" && len(fields) > 1 && strings.HasPrefix(fields[1], "default="):
			// The UKI is built from the first entry; a menu that boots
			// another one by default would change what the media boots.
			if v := strings.Trim(strings.TrimPrefix(fields[1], "default="), `"'`); v != "0" {
				return isoBootEntry{}, &ISOBootEntryError{Reason: "the menu's default entry is " + v + ", not the first entry the UKI is built from"}
			}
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
// the build host is), extracted into workDir once the package has been
// checked against the media's APKINDEX (verifyStubPackage), else the build
// host's, installed by its own package manager. A package that fails the
// check, more than one package, or neither source fails the build: a
// media-signing ISO is never emitted with an unsigned kernel or a stub
// nothing vouches for.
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
		if err := c.verifyStubPackage(prefetchDir, apk); err != nil {
			return "", err
		}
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
// findPackageFile returns the one <name>-<version>.apk in dir, or "" when there
// is none. The version must start with a digit, so a sibling package such as
// <name>-doc never matches. More than one version of the package is refused:
// which of them the build took would depend on directory order.
func findPackageFile(dir, name string) (string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, name+"-*.apk"))
	if err != nil {
		return "", &WrappedError{Msg: "failed to search " + dir + " for " + name, Err: err}
	}
	var found []string
	for _, m := range matches {
		rest := strings.TrimPrefix(filepath.Base(m), name+"-")
		if rest != "" && rest[0] >= '0' && rest[0] <= '9' {
			found = append(found, filepath.Base(m))
		}
	}
	switch len(found) {
	case 0:
		return "", nil
	case 1:
		return filepath.Join(dir, found[0]), nil
	}
	return "", &stubPackageError{Path: dir, Reason: "holds more than one " + name + " package (" + strings.Join(found, ", ") + ")"}
}

// stubPackageError reports a systemd stub package the signed UKI cannot be
// built from: ambiguous, not in the media's APKINDEX, or not matching it.
type stubPackageError struct {
	Path   string
	Reason string
	Err    error
}

func (e *stubPackageError) Error() string {
	msg := "iso: the systemd stub package " + e.Path + " " + e.Reason
	if e.Err != nil {
		return msg + ": " + e.Err.Error()
	}
	return msg
}

func (e *stubPackageError) Unwrap() error { return e.Err }

// verifyStubPackage checks the stub's package before anything is taken from
// it, the chain apk itself checks at install. The media's APKINDEX
// (GenerateAPKINDEX re-emits the mirror's entry verbatim) must list
// systemd-efistub at the file's exact version; the file must have that
// entry's size (S:) and control-segment checksum (C:); and its data segment,
// which holds the stub, must hash to the datahash its control segment
// records. Any mismatch fails the build. The APKINDEX's own signature is not
// checked here: the index is the one fetched from the configured mirror.
func (c *Customizer) verifyStubPackage(dir, apk string) error {
	fail := func(reason string, err error) error {
		return &stubPackageError{Path: apk, Reason: reason, Err: err}
	}
	idx, err := os.Open(filepath.Join(dir, "APKINDEX.tar.gz"))
	if err != nil {
		return fail("has no APKINDEX.tar.gz beside it to be checked against", err)
	}
	defer idx.Close()
	index := &PreFetchBuilder{logger: c.logger, packageIndex: make(map[string]*apkPackageEntry)}
	if err := index.parseIndexArchive(idx); err != nil {
		return fail("cannot be checked: the APKINDEX beside it does not parse", err)
	}
	entry, ok := index.packageIndex[isoUKIStubPackage]
	if !ok || entry.Name != isoUKIStubPackage {
		return fail("is not in the media's APKINDEX", nil)
	}
	if want := fmt.Sprintf("%s-%s.apk", entry.Name, entry.Version); filepath.Base(apk) != want {
		return fail("is not the version the media's APKINDEX lists ("+want+")", nil)
	}

	hasher, err := newAPKChecksumHasher()
	if err != nil {
		return fail("cannot be checked", err)
	}
	f, err := os.Open(apk)
	if err != nil {
		return fail("cannot be read", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fail("cannot be read", err)
	}
	if info.Size() != entry.Size {
		return fail(fmt.Sprintf("is %d bytes, its APKINDEX entry %d", info.Size(), entry.Size), nil)
	}
	control, err := apkControlSegment(f)
	if err != nil {
		return fail("is not a well-formed apk", err)
	}
	if _, err := io.Copy(hasher, control); err != nil {
		return fail("cannot be read", err)
	}
	if sum := "Q1" + base64.StdEncoding.EncodeToString(hasher.Sum(nil)); sum != entry.Checksum {
		return fail(fmt.Sprintf("has control checksum %s, its APKINDEX entry %s", sum, entry.Checksum), nil)
	}
	want, err := pkginfoDataHash(io.NewSectionReader(control, 0, control.Size()))
	if err != nil {
		return fail("records no data hash", err)
	}
	_, off, n := control.Outer()
	data := sha256.New()
	if _, err := io.Copy(data, io.NewSectionReader(f, off+n, info.Size()-off-n)); err != nil {
		return fail("cannot be read", err)
	}
	if got := hex.EncodeToString(data.Sum(nil)); got != want {
		return fail("has data hash "+got+", its control segment "+want, nil)
	}
	return nil
}

// pkginfoDataHash returns the datahash (the hex SHA-256 of the data segment)
// the .PKGINFO in an apk's control segment records.
func pkginfoDataHash(control io.Reader) (string, error) {
	zr, err := gzip.NewReader(control)
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return "", err
		}
		if hdr.Name != ".PKGINFO" {
			continue
		}
		scanner := bufio.NewScanner(tr)
		for scanner.Scan() {
			key, value, ok := strings.Cut(scanner.Text(), "=")
			if ok && strings.TrimSpace(key) == "datahash" && strings.TrimSpace(value) != "" {
				return strings.TrimSpace(value), nil
			}
		}
		if err := scanner.Err(); err != nil {
			return "", err
		}
		return "", os.ErrNotExist
	}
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
// efiImageLayout is the FAT geometry of an efi.img sized from its contents:
// the width of its FAT, its cluster size and its total 512-byte sectors.
type efiImageLayout struct {
	FATBits           int64
	SectorsPerCluster int64
	Sectors           int64
}

// The efi.img structures regenerateEFIImage asks mkfs.vfat for, so the
// layout computed here is the one it writes.
const (
	efiSectorSize      = 512
	efiReservedSectors = 1
	efiRootEntries     = 512
	// efiDirClusters covers ::efi and ::efi/boot (a cluster each) and a
	// spare cluster or two for mkfs.vfat's rounding.
	efiDirClusters = 4
)

// efiImageLayoutFor sizes the efi.img that holds one boot file of fileSize
// bytes at /efi/boot: the smallest cluster size of FAT12, else of FAT16, whose
// cluster count holds the file and its directories, plus the reserved
// sector, two FATs and the root directory. The total is a whole number of
// 2048-byte ISO blocks, so the El Torito entry, which xorriso takes from the
// file's size, loads exactly the FAT volume. A file too large for FAT16 is
// refused.
func efiImageLayoutFor(fileSize int64) (efiImageLayout, error) {
	rootSectors := int64(efiRootEntries * 32 / efiSectorSize)
	for _, bits := range []int64{12, 16} {
		// The margins keep mkfs.vfat's own count, which the block
		// rounding can move by a few clusters, inside the FAT's range.
		minClusters, maxClusters := int64(1), int64(4084-8)
		if bits == 16 {
			minClusters, maxClusters = 4085+64, 65524-8
		}
		for spc := int64(1); spc <= 64; spc *= 2 {
			clusterBytes := spc * efiSectorSize
			clusters := (fileSize+clusterBytes-1)/clusterBytes + efiDirClusters
			if clusters > maxClusters {
				continue
			}
			clusters = max(clusters, minClusters)
			fatSectors := ((clusters+2)*bits/8 + 1 + efiSectorSize - 1) / efiSectorSize
			sectors := efiReservedSectors + 2*fatSectors + rootSectors + clusters*spc
			sectors = (sectors + 3) / 4 * 4
			return efiImageLayout{FATBits: bits, SectorsPerCluster: spc, Sectors: sectors}, nil
		}
	}
	return efiImageLayout{}, &MessageError{Msg: fmt.Sprintf("efi.img: a %d-byte boot file does not fit a FAT16 image", fileSize)}
}
