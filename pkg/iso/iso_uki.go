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
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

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
// PE base of the unified kernel image, named in the error a build host
// without it gets.
const isoUKIStubPackage = "systemd-efistub"

// isoBootEntry is what the ISO's GRUB configuration boots: the kernel and
// initrds of the menu's default entry, with the command line
// ConfigureBootloader wrote.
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

// UKIStubMissingError reports a media-signing build whose build host has no
// systemd stub at HostPath. The stub is taken from the build host only.
type UKIStubMissingError struct {
	Package  string
	HostPath string
}

// Error implements error.
func (e *UKIStubMissingError) Error() string {
	return "iso: the signed installer UKI needs the build host's systemd stub: " + e.HostPath +
		" is missing (install the host package that provides it, " + e.Package + " on Alpine)"
}

// parseISOBootEntry returns the entry grubCfg's menu boots: the one the last
// top-level `set default=N` or bare `default=N` names, anywhere in the file,
// else the first. An entry's kernel and command line are its first `linux`
// line, its initrds the first `initrd` line after that; a file with no
// menuentry is one entry. Lines are read the way GRUB reads them
// (grubWords). A default that is not an entry number of this menu, a
// submenu, a path that leaves the media root, a GRUB variable (nothing
// expands it once the line is a UKI section) and a command-line argument
// GRUB would re-quote are refused.
func parseISOBootEntry(grubCfg string) (isoBootEntry, error) {
	refuse := func(reason string) (isoBootEntry, error) {
		return isoBootEntry{}, &ISOBootEntryError{Reason: reason}
	}
	var (
		top        isoBootEntry // linux and initrd lines outside any menuentry
		entries    []*isoBootEntry
		inEntry    bool
		defaultArg string
	)
	for _, line := range strings.Split(grubCfg, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch {
		case fields[0] == "submenu":
			return refuse("a submenu, which the UKI cannot be built from")
		case fields[0] == "menuentry":
			if inEntry {
				return refuse("a menuentry inside another")
			}
			entries = append(entries, &isoBootEntry{})
			inEntry = true
			continue
		case fields[0] == "}":
			inEntry = false
			continue
		}
		isDefault := strings.HasPrefix(fields[0], "default=") ||
			(fields[0] == "set" && len(fields) > 1 && strings.HasPrefix(fields[1], "default="))
		isLinux := fields[0] == "linux" || fields[0] == "linuxefi"
		isInitrd := fields[0] == "initrd" || fields[0] == "initrdefi"
		if !isDefault && !isLinux && !isInitrd {
			continue
		}
		words, err := grubWords(line)
		if err != nil {
			return isoBootEntry{}, err
		}
		if isDefault {
			// A default set inside an entry runs only when that entry
			// boots; the menu takes the last one set at the top level.
			if !inEntry {
				defaultArg = strings.TrimPrefix(words[len(words)-1], "default=")
			}
			continue
		}
		current := &top
		if inEntry {
			current = entries[len(entries)-1]
		}
		switch {
		case isLinux && current.Kernel == "":
			if len(words) < 2 {
				return refuse("a linux line names no kernel")
			}
			kernel, err := mediaRelativePath(words[1])
			if err != nil {
				return isoBootEntry{}, err
			}
			for _, arg := range words[2:] {
				if strings.ContainsAny(arg, " \t\"'\\") {
					return refuse(fmt.Sprintf("the linux line's argument %q holds whitespace, a quote or a backslash, which GRUB re-quotes and the UKI's command line cannot carry as GRUB passes it", arg))
				}
			}
			current.Kernel = kernel
			current.Cmdline = strings.Join(words[2:], " ")
		case isInitrd && current.Kernel != "" && len(current.Initrds) == 0:
			for _, w := range words[1:] {
				initrd, err := mediaRelativePath(w)
				if err != nil {
					return isoBootEntry{}, err
				}
				current.Initrds = append(current.Initrds, initrd)
			}
		}
	}
	if inEntry {
		return refuse("a menuentry is not closed")
	}

	entry := top
	if len(entries) > 0 || defaultArg != "" {
		index := 0
		if defaultArg != "" {
			n, err := strconv.Atoi(defaultArg)
			if err != nil || n < 0 {
				return refuse(fmt.Sprintf("the menu's default entry %q is not an entry number", defaultArg))
			}
			if n >= max(len(entries), 1) {
				return refuse(fmt.Sprintf("the menu's default entry is %d, and the menu has %d entries", n, len(entries)))
			}
			index = n
		}
		if len(entries) > 0 {
			entry = *entries[index]
		}
	}
	switch {
	case entry.Kernel == "":
		return refuse("no linux line")
	case len(entry.Initrds) == 0:
		return refuse("no initrd line after the linux line")
	case entry.Cmdline == "":
		return refuse("the linux line carries no command line")
	}
	return entry, nil
}

// grubWords splits one line of a GRUB script into the words GRUB's parser
// makes of it: unquoted blanks separate words; single quotes keep every
// character literally; double quotes keep every character but a backslash
// before $, " or another backslash, which escapes it; and an unquoted
// backslash escapes the next character. An unquoted # that starts a word
// starts a comment. A $ outside single quotes is a GRUB variable, which
// nothing expands in a UKI, and a quote or backslash left open ends the
// line wrongly; both are refused.
func grubWords(line string) ([]string, error) {
	var (
		words   []string
		word    strings.Builder
		inWord  bool
		quote   rune
		escaped bool
	)
	variable := &ISOBootEntryError{Reason: "the line uses a GRUB variable: " + strings.TrimSpace(line)}
scan:
	for _, r := range line {
		switch {
		case escaped && quote == '"':
			if !strings.ContainsRune("$\"\\", r) {
				word.WriteRune('\\')
			}
			word.WriteRune(r)
			escaped = false
		case escaped:
			word.WriteRune(r)
			escaped = false
		case quote == '\'':
			if r == '\'' {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == '\\':
			escaped, inWord = true, true
		case r == '$':
			return nil, variable
		case quote == '"':
			if r == '"' {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t' || r == '\r':
			if inWord {
				words = append(words, word.String())
				word.Reset()
				inWord = false
			}
		case r == '#' && !inWord:
			break scan
		default:
			word.WriteRune(r)
			inWord = true
		}
	}
	switch {
	case quote != 0:
		return nil, &ISOBootEntryError{Reason: "a quote is not closed: " + strings.TrimSpace(line)}
	case escaped:
		return nil, &ISOBootEntryError{Reason: "the line ends in a backslash: " + strings.TrimSpace(line)}
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, nil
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

// isoUKIStub returns the systemd stub the media's UKI is built on: the build
// host's, at the path uki.StubPath gives for the media's architecture, which
// the host's own package manager installed and checked. The stub is signed
// with the organization's DB key, so it is never taken from the media's
// prefetched packages, whose only check is an APKINDEX from the same mirror.
// A host without it fails the build, naming the missing file: a
// media-signing ISO is never emitted with an unsigned kernel.
func (c *Customizer) isoUKIStub() (string, error) {
	stubPath := c.hostStub
	if stubPath == nil {
		stubPath = uki.StubPath
	}
	hostPath, err := stubPath(c.config.architecture())
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(hostPath); err != nil || !info.Mode().IsRegular() {
		return "", &UKIStubMissingError{Package: isoUKIStubPackage, HostPath: hostPath}
	}
	c.logger.Info("Using the build host's systemd stub for the installer UKI", "path", hostPath)
	return hostPath, nil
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
	stubPath, err := c.isoUKIStub()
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
