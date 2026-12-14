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
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode/authenticodetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uki"
)

const ukiTestGrubCfg = `serial --unit=0 --speed=115200
terminal_output serial
menuentry "Trusted Alpine LTS" {
linux	/boot/vmlinuz-lts modules=loop,squashfs,sd-mod,usb-storage console=ttyS0,115200 alpine_start=autoinstall
initrd	/boot/initramfs-lts
}
menuentry "Second" {
linux	/boot/other other=1
initrd	/boot/other.img
}
`

func TestParseISOBootEntry(t *testing.T) {
	t.Run("the first entry's kernel, initrd and command line", func(t *testing.T) {
		entry, err := parseISOBootEntry(ukiTestGrubCfg)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join("boot", "vmlinuz-lts"), entry.Kernel)
		assert.Equal(t, []string{filepath.Join("boot", "initramfs-lts")}, entry.Initrds)
		assert.Equal(t, "modules=loop,squashfs,sd-mod,usb-storage console=ttyS0,115200 alpine_start=autoinstall", entry.Cmdline)
	})

	t.Run("several initrds keep their order", func(t *testing.T) {
		entry, err := parseISOBootEntry("linux /boot/vmlinuz root=x\ninitrd /boot/ucode.img /boot/initramfs\n")
		require.NoError(t, err)
		assert.Equal(t, []string{filepath.Join("boot", "ucode.img"), filepath.Join("boot", "initramfs")}, entry.Initrds)
	})

	for _, tc := range []struct {
		name, cfg, want string
	}{
		{"no linux line", "initrd /boot/initramfs\n", "no linux line"},
		{"no initrd line", "linux /boot/vmlinuz root=x\n", "no initrd line"},
		{"initrd before linux only", "initrd /boot/initramfs\nlinux /boot/vmlinuz root=x\n", "no initrd line"},
		{"empty command line", "linux /boot/vmlinuz\ninitrd /boot/initramfs\n", "no command line"},
		{"linux names no kernel", "linux\ninitrd /boot/initramfs\n", "names no kernel"},
		{"GRUB variable in the command line", "linux /boot/vmlinuz root=$root\ninitrd /boot/initramfs\n", "GRUB variable"},
		{"device-prefixed kernel", "linux (hd0)/boot/vmlinuz root=x\ninitrd /boot/initramfs\n", "not a plain path"},
		{"media root as kernel", "linux / root=x\ninitrd /boot/initramfs\n", "not a file on the media"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseISOBootEntry(tc.cfg)
			var entryErr *ISOBootEntryError
			require.ErrorAs(t, err, &entryErr)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("a path cannot leave the media root", func(t *testing.T) {
		entry, err := parseISOBootEntry("linux /../../etc/vmlinuz root=x\ninitrd ../initramfs\n")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join("etc", "vmlinuz"), entry.Kernel)
		assert.Equal(t, []string{"initramfs"}, entry.Initrds)
	})
}

// ukiTestStub is an EFI stub laid out as systemd's is: a PE32+ with the
// sixteen data directories (the certificate table the signer fills is the
// fifth) and header room for the sections the UKI builder adds.
func ukiTestStub() []byte {
	pe := authenticodetest.MinimalPE(authenticodetest.MachineAMD64)
	binary.LittleEndian.PutUint32(pe[0xD4:0xD8], 0x400)   // SizeOfHeaders
	binary.LittleEndian.PutUint32(pe[0x19C:0x1A0], 0x400) // .text PointerToRawData
	copy(pe[0x400:0x600], pe[0x200:0x400])
	clear(pe[0x200:0x400])
	return pe
}

// writeStubAPK writes an Alpine-style systemd-efistub package into the
// media's prefetch directory, carrying stub at the x86_64 stub path unless
// stub is nil.
func writeStubAPK(t *testing.T, isoDir string, stub []byte) string {
	t.Helper()
	data := stubDataSegment(t, stub)
	return writeStubMedia(t, isoDir, stubControlSegment(t, data), data, nil)
}

// stubDataSegment is an apk data segment holding stub (or, for nil, a file
// that is not the stub).
func stubDataSegment(t *testing.T, stub []byte) []byte {
	t.Helper()
	if stub == nil {
		return apkSegment(t, "usr/share/doc/systemd-efistub/README", "no stub")
	}
	return apkSegment(t, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", string(stub))
}

// stubControlSegment is the control segment abuild writes for data: its
// .PKGINFO records the data segment's SHA-256.
func stubControlSegment(t *testing.T, data []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(data)
	return apkSegment(t, ".PKGINFO", "pkgname = systemd-efistub\npkgver = 257.6-r0\ndatahash = "+hex.EncodeToString(sum[:])+"\n")
}

// writeStubMedia writes the apk control+data to the media's prefetch
// directory with the APKINDEX entry edit makes of the true one (nil keeps
// it), and a sibling package whose name extends the stub's.
func writeStubMedia(t *testing.T, isoDir string, control, data []byte, edit func(string) string) string {
	t.Helper()
	dir := filepath.Join(isoDir, "apks-prefetch", "x86_64")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	apk := filepath.Join(dir, "systemd-efistub-257.6-r0.apk")
	require.NoError(t, os.WriteFile(apk, append(append([]byte{}, control...), data...), 0o644))
	sum := sha1.Sum(control)
	entry := fmt.Sprintf("P:systemd-efistub\nV:257.6-r0\nA:x86_64\nS:%d\nC:Q1%s\n", len(control)+len(data), base64.StdEncoding.EncodeToString(sum[:]))
	if edit != nil {
		entry = edit(entry)
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "APKINDEX.tar.gz"), gzipTar(t, map[string]string{"APKINDEX": entry + "\n"}), 0o644))
	// A sibling package whose name extends the stub's must never be taken.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "systemd-efistub-doc-257.6-r0.apk"), []byte("not a tar"), 0o644))
	return apk
}

func TestISOUKIStub(t *testing.T) {
	t.Run("the media's prefetched package wins", func(t *testing.T) {
		isoDir := t.TempDir()
		stub := ukiTestStub()
		writeStubAPK(t, isoDir, stub)
		c := newSigningCustomizer(t, isoDir, true)

		work := t.TempDir()
		got, err := c.isoUKIStub(work)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(work, "linuxx64.efi.stub"), got)
		data, err := os.ReadFile(got)
		require.NoError(t, err)
		assert.Equal(t, stub, data)
	})

	t.Run("a package without the stub fails the build", func(t *testing.T) {
		isoDir := t.TempDir()
		writeStubAPK(t, isoDir, nil)
		c := newSigningCustomizer(t, isoDir, true)

		_, err := c.isoUKIStub(t.TempDir())
		var missing *MissingInputError
		require.ErrorAs(t, err, &missing)
		assert.Equal(t, "systemd stub", missing.Input)
	})

	t.Run("no package: the host's stub, else a typed refusal", func(t *testing.T) {
		c := newSigningCustomizer(t, t.TempDir(), true)
		hostPath, err := uki.StubPath(uki.ArchX86_64)
		require.NoError(t, err)

		got, err := c.isoUKIStub(t.TempDir())
		if _, statErr := os.Stat(hostPath); statErr == nil {
			require.NoError(t, err)
			assert.Equal(t, hostPath, got)
			return
		}
		var missing *UKIStubMissingError
		require.ErrorAs(t, err, &missing)
		assert.Equal(t, "systemd-efistub", missing.Package)
		assert.Contains(t, err.Error(), hostPath)
	})
}


func TestISOUKIStubRefusesAnUnverifiedPackage(t *testing.T) {
	stub := ukiTestStub()
	data := stubDataSegment(t, stub)
	control := stubControlSegment(t, data)

	cases := []struct {
		name    string
		control []byte
		data    []byte
		edit    func(string) string
		reason  string
	}{
		{
			name: "a data segment its control segment does not vouch for", control: control,
			data:   stubDataSegment(t, append([]byte("MZ tampered"), stub[11:]...)),
			reason: "has data hash",
		},
		{
			name: "a control checksum the APKINDEX does not list", control: control, data: data,
			edit:   func(e string) string { return strings.Replace(e, "C:Q1", "C:Q1AAAA", 1) },
			reason: "has control checksum",
		},
		{
			name: "a size the APKINDEX does not list", control: control, data: data,
			edit:   func(e string) string { return strings.Replace(e, "S:", "S:1", 1) },
			reason: "bytes, its APKINDEX entry",
		},
		{
			name: "a version the APKINDEX does not list", control: control, data: data,
			edit:   func(e string) string { return strings.Replace(e, "V:257.6-r0", "V:257.7-r0", 1) },
			reason: "is not the version the media's APKINDEX lists",
		},
		{
			name: "a package the APKINDEX does not list", control: control, data: data,
			edit:   func(e string) string { return strings.Replace(e, "P:systemd-efistub", "P:other", 1) },
			reason: "is not in the media's APKINDEX",
		},
		{
			name: "no recorded data hash", data: data,
			control: apkSegment(t, ".PKGINFO", "pkgname = systemd-efistub\n"),
			reason:  "records no data hash",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isoDir := t.TempDir()
			writeStubMedia(t, isoDir, tc.control, tc.data, tc.edit)
			c := newSigningCustomizer(t, isoDir, true)

			_, err := c.isoUKIStub(t.TempDir())
			var refused *stubPackageError
			require.ErrorAs(t, err, &refused)
			assert.Contains(t, err.Error(), tc.reason)
		})
	}

	t.Run("no APKINDEX beside the package", func(t *testing.T) {
		isoDir := t.TempDir()
		apk := writeStubAPK(t, isoDir, stub)
		require.NoError(t, os.Remove(filepath.Join(filepath.Dir(apk), "APKINDEX.tar.gz")))
		c := newSigningCustomizer(t, isoDir, true)

		_, err := c.isoUKIStub(t.TempDir())
		var refused *stubPackageError
		require.ErrorAs(t, err, &refused)
	})
}

func TestFindPackageFile(t *testing.T) {
	dir := t.TempDir()
	got, err := findPackageFile(dir, "systemd-efistub")
	require.NoError(t, err)
	assert.Empty(t, got, "no package")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "systemd-efistub-doc-1.0-r0.apk"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "systemd-efistub-257.6-r0.apk"), nil, 0o644))
	got, err = findPackageFile(dir, "systemd-efistub")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, "systemd-efistub-257.6-r0.apk"), got, "the one versioned package, not the sibling")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "systemd-efistub-257.7-r0.apk"), nil, 0o644))
	_, err = findPackageFile(dir, "systemd-efistub")
	var refused *stubPackageError
	require.ErrorAs(t, err, &refused, "two versions: the build cannot tell which the media carries")
	assert.Contains(t, err.Error(), "systemd-efistub-257.6-r0.apk, systemd-efistub-257.7-r0.apk")
}

// fakeEFIImageTools puts stand-ins for the efi.img tools first on PATH: the
// mcopy stand-in records the file it was asked to place, and a
// grub-mkstandalone that fails proves the signed path never builds GRUB.
func fakeEFIImageTools(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	scripts := map[string]string{
		"truncate":          `: > "$3"`,
		"mkfs.vfat":         `for a; do last=$a; done; echo "$@" > "$last.fat"`,
		"mmd":               `exit 0`,
		"mcopy":             `cp "$3" "$2.content"`,
		"grub-mkstandalone": `echo "grub-mkstandalone must not run" >&2; exit 1`,
	}
	for name, body := range scripts {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// stageUKIMedia lays down the media a media-signing build boots from: the
// GRUB configuration, a kernel, an initramfs, the stub package, the DB pair
// and the Alpine EFI loader the build replaces.
func stageUKIMedia(t *testing.T) (isoDir string, kernel, initrd []byte) {
	t.Helper()
	isoDir = t.TempDir()
	kernel = []byte("MZ installer kernel")
	initrd = []byte("070701 installer initramfs")
	require.NoError(t, os.MkdirAll(filepath.Join(isoDir, "boot", "grub"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(isoDir, "efi", "boot"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(isoDir, "boot", "grub", "grub.cfg"), []byte(ukiTestGrubCfg), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(isoDir, "boot", "vmlinuz-lts"), kernel, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(isoDir, "boot", "initramfs-lts"), initrd, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(isoDir, "efi", "boot", "bootx64.efi"), []byte("alpine grub"), 0o644))
	writeStubAPK(t, isoDir, ukiTestStub())
	keysDir := filepath.Join(isoDir, SecureBootKeysISODirName)
	require.NoError(t, os.MkdirAll(keysDir, 0o755))
	authenticodetest.WriteKeyPair(t, keysDir)
	return isoDir, kernel, initrd
}

func ukiSection(t *testing.T, image []byte, name string) []byte {
	t.Helper()
	data, err := uki.NewParser(logging.DefaultLogger()).ExtractSection(bytes.NewReader(image), name)
	require.NoError(t, err)
	return bytes.TrimRight(data, "\x00")
}

// TestUpdateEFIBootloader_MediaSigningBootsSignedUKI is #356: under media
// signing the file UEFI firmware boots from the ISO is one DB-signed UKI
// holding the kernel, the initrd and the command line, so the firmware's
// signature check covers all three. GRUB is not built on this path.
func TestUpdateEFIBootloader_MediaSigningBootsSignedUKI(t *testing.T) {
	fakeEFIImageTools(t)
	isoDir, kernel, initrd := stageUKIMedia(t)
	c := newSigningCustomizer(t, isoDir, true)

	require.NoError(t, c.UpdateEFIBootloader(context.Background()))

	bootx64 := filepath.Join(isoDir, "efi", "boot", "bootx64.efi")
	image, err := os.ReadFile(bootx64)
	require.NoError(t, err)
	assert.Equal(t, kernel, ukiSection(t, image, ".linux"), "the UKI carries the ISO kernel")
	assert.Equal(t, initrd, ukiSection(t, image, ".initrd"), "the UKI carries the installer initramfs")
	assert.Equal(t, "modules=loop,squashfs,sd-mod,usb-storage console=ttyS0,115200 alpine_start=autoinstall",
		string(ukiSection(t, image, ".cmdline")), "the UKI carries the GRUB entry's command line")

	keysDir := filepath.Join(isoDir, SecureBootKeysISODirName)
	signer, err := authenticode.NewFileSigner(context.Background(),
		filepath.Join(keysDir, "DB.key"), filepath.Join(keysDir, "DB.crt"), logging.DefaultLogger())
	require.NoError(t, err)
	require.NoError(t, signer.VerifyFile(bootx64), "the boot file verifies against the staged DB key")

	efiImg := filepath.Join(isoDir, "boot", "grub", "efi.img")
	placed, err := os.ReadFile(efiImg + ".content")
	require.NoError(t, err)
	assert.Equal(t, image, placed, "efi.img, the copy firmware boots, holds the same signed UKI")
}

// TestUpdateEFIBootloader_MediaSigningFailsClosed: a media-signing build that
// cannot make the signed UKI fails rather than fall back to an unsigned
// kernel behind GRUB.
func TestUpdateEFIBootloader_MediaSigningFailsClosed(t *testing.T) {
	fakeEFIImageTools(t)

	t.Run("no initrd line", func(t *testing.T) {
		isoDir, _, _ := stageUKIMedia(t)
		require.NoError(t, os.WriteFile(filepath.Join(isoDir, "boot", "grub", "grub.cfg"),
			[]byte("linux /boot/vmlinuz-lts root=x\n"), 0o644))
		c := newSigningCustomizer(t, isoDir, true)

		var entryErr *ISOBootEntryError
		require.ErrorAs(t, c.UpdateEFIBootloader(context.Background()), &entryErr)
	})

	t.Run("kernel missing from the media", func(t *testing.T) {
		isoDir, _, _ := stageUKIMedia(t)
		require.NoError(t, os.Remove(filepath.Join(isoDir, "boot", "vmlinuz-lts")))
		c := newSigningCustomizer(t, isoDir, true)

		err := c.UpdateEFIBootloader(context.Background())
		require.Error(t, err)
		assert.True(t, errors.Is(err, os.ErrNotExist), "got %v", err)
	})

	t.Run("no DB pair staged", func(t *testing.T) {
		isoDir, _, _ := stageUKIMedia(t)
		require.NoError(t, os.RemoveAll(filepath.Join(isoDir, SecureBootKeysISODirName)))
		c := newSigningCustomizer(t, isoDir, true)

		err := c.UpdateEFIBootloader(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "signer could not be built")
		data, readErr := os.ReadFile(filepath.Join(isoDir, "efi", "boot", "bootx64.efi"))
		require.NoError(t, readErr)
		assert.Equal(t, "alpine grub", string(data), "nothing unsigned is installed")
	})
}

func TestUKIMediaJoinsSeveralInitrds(t *testing.T) {
	fakeEFIImageTools(t)
	isoDir, _, _ := stageUKIMedia(t)
	require.NoError(t, os.WriteFile(filepath.Join(isoDir, "boot", "ucode.img"), []byte("UCODE"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(isoDir, "boot", "grub", "grub.cfg"),
		[]byte("linux /boot/vmlinuz-lts root=x\ninitrd /boot/ucode.img /boot/initramfs-lts\n"), 0o644))
	c := newSigningCustomizer(t, isoDir, true)

	require.NoError(t, c.UpdateEFIBootloader(context.Background()))
	image, err := os.ReadFile(filepath.Join(isoDir, "efi", "boot", "bootx64.efi"))
	require.NoError(t, err)
	assert.Equal(t, "UCODE070701 installer initramfs", string(ukiSection(t, image, ".initrd")))
}

func TestEFIImageLayoutFor(t *testing.T) {
	for _, size := range []int64{0, 1, 3 << 20, 31 << 20, 32 << 20, 60 << 20, 200 << 20} {
		layout, err := efiImageLayoutFor(size)
		require.NoError(t, err, size)
		assert.Zero(t, layout.Sectors%4, "efi.img is whole 2048-byte ISO blocks, the size xorriso's El Torito entry records")

		clusterBytes := layout.SectorsPerCluster * efiSectorSize
		fatSectors := ((layout.Sectors/layout.SectorsPerCluster+2)*layout.FATBits/8 + efiSectorSize) / efiSectorSize
		dataSectors := layout.Sectors - efiReservedSectors - 2*fatSectors - efiRootEntries*32/efiSectorSize
		clusters := dataSectors / layout.SectorsPerCluster
		assert.GreaterOrEqual(t, clusters*clusterBytes, size+2*clusterBytes, "the file and its two directories fit, %d bytes", size)
		switch layout.FATBits {
		case 12:
			assert.Less(t, clusters, int64(4085), "FAT12 addresses fewer than 4085 clusters")
		case 16:
			assert.GreaterOrEqual(t, clusters, int64(4085), "FAT16 needs at least 4085 clusters")
			assert.Less(t, clusters, int64(65525))
		default:
			t.Fatalf("FAT%d", layout.FATBits)
		}
		// No more than the file, its directories, the FAT structures and
		// FAT16's minimum: the image is sized from what it holds.
		assert.LessOrEqual(t, layout.Sectors*efiSectorSize, max(size*2, int64(3<<20)), "%d bytes", size)
	}

	small, err := efiImageLayoutFor(3 << 20)
	require.NoError(t, err)
	assert.Equal(t, int64(12), small.FATBits, "the GRUB image keeps FAT12")
	big, err := efiImageLayoutFor(200 << 20)
	require.NoError(t, err)
	assert.Equal(t, int64(16), big.FATBits, "past FAT12's 4084 clusters of 32 KiB the image is FAT16")

	_, err = efiImageLayoutFor(5 << 30)
	require.Error(t, err, "past FAT16's reach")
}

func TestParseISOBootEntryRefusesAnotherDefault(t *testing.T) {
	_, err := parseISOBootEntry("set default=1\n" + ukiTestGrubCfg)
	var refused *ISOBootEntryError
	require.ErrorAs(t, err, &refused)
	assert.Contains(t, err.Error(), "default entry is 1")

	entry, err := parseISOBootEntry("set default=\"0\"\n" + ukiTestGrubCfg)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join("boot", "vmlinuz-lts"), entry.Kernel)
}
