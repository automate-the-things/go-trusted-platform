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

// The markers tell which stub a UKI was built on: ukiTestStub carries them in
// its .text section, which the UKI keeps as it is.
const (
	hostStubMarker = "BUILD-HOST-STUB"
	apkStubMarker  = "PREFETCHED-APK-STUB"
)

// markedStub is ukiTestStub with marker written into its .text section.
func markedStub(marker string) []byte {
	pe := ukiTestStub()
	copy(pe[0x500:], marker)
	return pe
}

// useHostStub points c's build-host stub at a fixture holding stub and
// returns its path.
func useHostStub(t *testing.T, c *Customizer, stub []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "linuxx64.efi.stub")
	require.NoError(t, os.WriteFile(p, stub, 0o644))
	c.hostStub = func(uki.Architecture) (string, error) { return p, nil }
	return p
}

// newUKICustomizer is a media-signing Customizer whose build host has a
// systemd stub.
func newUKICustomizer(t *testing.T, isoDir string) *Customizer {
	t.Helper()
	c := newSigningCustomizer(t, isoDir, true)
	useHostStub(t, c, markedStub(hostStubMarker))
	return c
}

// writeStubAPK writes the systemd-efistub package a mirror supplies into the
// media's prefetch directory, carrying stub at the x86_64 stub path: well
// formed, and listed in the APKINDEX beside it at its true version, size and
// (outside a FIPS build) control checksum.
func writeStubAPK(t *testing.T, isoDir string, stub []byte) string {
	t.Helper()
	data := apkSegment(t, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", string(stub))
	dataSum := sha256.Sum256(data)
	control := apkSegment(t, ".PKGINFO", "pkgname = systemd-efistub\npkgver = 257.6-r0\ndatahash = "+hex.EncodeToString(dataSum[:])+"\n")
	dir := filepath.Join(isoDir, "apks-prefetch", "x86_64")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	apk := filepath.Join(dir, "systemd-efistub-257.6-r0.apk")
	require.NoError(t, os.WriteFile(apk, append(append([]byte{}, control...), data...), 0o644))
	entry := fmt.Sprintf("P:systemd-efistub\nV:257.6-r0\nA:x86_64\nS:%d\n", len(control)+len(data))
	// The control checksum is the APKINDEX Q1 field, base64(SHA-1). A FIPS
	// build refuses to compute it (apk_checksum_fips.go), so there the entry
	// carries no C: field; the package is still on the media for the build
	// to refuse.
	h, err := newAPKChecksumHasher()
	if err == nil {
		_, _ = h.Write(control)
		entry += "C:Q1" + base64.StdEncoding.EncodeToString(h.Sum(nil)) + "\n"
	} else {
		require.True(t, isFIPSChecksumRefusal(err), "%v", err)
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "APKINDEX.tar.gz"), gzipTar(t, map[string]string{"APKINDEX": entry + "\n"}), 0o644))
	return apk
}

func TestISOUKIStub(t *testing.T) {
	t.Run("the build host's stub", func(t *testing.T) {
		c := newSigningCustomizer(t, t.TempDir(), true)
		want := useHostStub(t, c, ukiTestStub())

		got, err := c.isoUKIStub()
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("no host stub: a refusal that names the missing file", func(t *testing.T) {
		c := newSigningCustomizer(t, t.TempDir(), true)
		missing := filepath.Join(t.TempDir(), "linuxx64.efi.stub")
		c.hostStub = func(uki.Architecture) (string, error) { return missing, nil }

		_, err := c.isoUKIStub()
		var refused *UKIStubMissingError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, missing, refused.HostPath)
		assert.Contains(t, err.Error(), missing)
	})

	t.Run("a directory at the host path is no stub", func(t *testing.T) {
		c := newSigningCustomizer(t, t.TempDir(), true)
		dir := t.TempDir()
		c.hostStub = func(uki.Architecture) (string, error) { return dir, nil }

		_, err := c.isoUKIStub()
		var refused *UKIStubMissingError
		require.ErrorAs(t, err, &refused)
	})

	t.Run("by default the stub path uki.StubPath gives", func(t *testing.T) {
		c := newSigningCustomizer(t, t.TempDir(), true)
		hostPath, err := uki.StubPath(uki.ArchX86_64)
		require.NoError(t, err)

		got, err := c.isoUKIStub()
		if info, statErr := os.Stat(hostPath); statErr == nil && info.Mode().IsRegular() {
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

// TestISOUKIStubNeverTakesThePrefetchedPackage: the stub is signed with the
// organization's DB key, so a mirror's systemd-efistub package, even one the
// APKINDEX beside it lists exactly, is never the stub.
func TestISOUKIStubNeverTakesThePrefetchedPackage(t *testing.T) {
	t.Run("the host's stub, not the package's", func(t *testing.T) {
		isoDir := t.TempDir()
		writeStubAPK(t, isoDir, markedStub(apkStubMarker))
		c := newSigningCustomizer(t, isoDir, true)
		want := useHostStub(t, c, markedStub(hostStubMarker))

		got, err := c.isoUKIStub()
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("no host stub fails the build though the media carries the package", func(t *testing.T) {
		isoDir := t.TempDir()
		writeStubAPK(t, isoDir, markedStub(apkStubMarker))
		c := newSigningCustomizer(t, isoDir, true)
		missing := filepath.Join(t.TempDir(), "linuxx64.efi.stub")
		c.hostStub = func(uki.Architecture) (string, error) { return missing, nil }

		_, err := c.isoUKIStub()
		var refused *UKIStubMissingError
		require.ErrorAs(t, err, &refused)
		assert.Contains(t, err.Error(), missing)
	})

	t.Run("the signed UKI is built on the host's stub", func(t *testing.T) {
		fakeEFIImageTools(t)
		isoDir, _, _ := stageUKIMedia(t)
		c := newUKICustomizer(t, isoDir)

		require.NoError(t, c.UpdateEFIBootloader(context.Background()))
		image, err := os.ReadFile(filepath.Join(isoDir, "efi", "boot", "bootx64.efi"))
		require.NoError(t, err)
		assert.True(t, bytes.Contains(image, []byte(hostStubMarker)), "the UKI's PE base is the build host's stub")
		assert.False(t, bytes.Contains(image, []byte(apkStubMarker)), "nothing of the prefetched package's stub is in the UKI")
	})

	t.Run("no host stub: the build fails and installs nothing", func(t *testing.T) {
		fakeEFIImageTools(t)
		isoDir, _, _ := stageUKIMedia(t)
		c := newSigningCustomizer(t, isoDir, true)
		c.hostStub = func(uki.Architecture) (string, error) { return filepath.Join(t.TempDir(), "none"), nil }

		var refused *UKIStubMissingError
		require.ErrorAs(t, c.UpdateEFIBootloader(context.Background()), &refused)
		data, err := os.ReadFile(filepath.Join(isoDir, "efi", "boot", "bootx64.efi"))
		require.NoError(t, err)
		assert.Equal(t, "alpine grub", string(data))
	})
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
// GRUB configuration, a kernel, an initramfs, the two signing pairs of the
// build host, the Alpine EFI
// loader the build replaces, and a prefetched systemd-efistub package the
// build must never take its stub from.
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
	writeStubAPK(t, isoDir, markedStub(apkStubMarker))
	writeInstallerPair(t, signingKeysDir(isoDir))
	authenticodetest.WriteKeyPair(t, signingKeysDir(isoDir))
	return isoDir, kernel, initrd
}

func ukiSection(t *testing.T, image []byte, name string) []byte {
	t.Helper()
	data, err := uki.NewParser(logging.DefaultLogger()).ExtractSection(bytes.NewReader(image), name)
	require.NoError(t, err)
	return bytes.TrimRight(data, "\x00")
}

// TestUpdateEFIBootloader_MediaSigningBootsSignedUKI is #356: under media
// signing the file UEFI firmware boots from the ISO is one signed UKI
// holding the kernel, the initrd and the command line, so the firmware's
// signature check covers all three. GRUB is not built on this path.
func TestUpdateEFIBootloader_MediaSigningBootsSignedUKI(t *testing.T) {
	fakeEFIImageTools(t)
	isoDir, kernel, initrd := stageUKIMedia(t)
	c := newUKICustomizer(t, isoDir)

	require.NoError(t, c.UpdateEFIBootloader(context.Background()))

	bootx64 := filepath.Join(isoDir, "efi", "boot", "bootx64.efi")
	image, err := os.ReadFile(bootx64)
	require.NoError(t, err)
	assert.Equal(t, kernel, ukiSection(t, image, ".linux"), "the UKI carries the ISO kernel")
	assert.Equal(t, initrd, ukiSection(t, image, ".initrd"), "the UKI carries the installer initramfs")
	assert.Equal(t, "modules=loop,squashfs,sd-mod,usb-storage console=ttyS0,115200 alpine_start=autoinstall",
		string(ukiSection(t, image, ".cmdline")), "the UKI carries the GRUB entry's command line")

	keysDir := signingKeysDir(isoDir)
	signer, err := authenticode.NewFileSigner(context.Background(),
		filepath.Join(keysDir, "INSTALL-DB.key"), filepath.Join(keysDir, "INSTALL-DB.crt"), logging.DefaultLogger())
	require.NoError(t, err)
	require.NoError(t, signer.VerifyFile(bootx64), "the boot file verifies against the installer's key")
	signedBy, err := signer.ExtractCertificateFile(bootx64)
	require.NoError(t, err)
	assert.True(t, signedBy.Equal(readCert(t, filepath.Join(keysDir, "INSTALL-DB.crt"))))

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
		c := newUKICustomizer(t, isoDir)

		var entryErr *ISOBootEntryError
		require.ErrorAs(t, c.UpdateEFIBootloader(context.Background()), &entryErr)
	})

	t.Run("kernel missing from the media", func(t *testing.T) {
		isoDir, _, _ := stageUKIMedia(t)
		require.NoError(t, os.Remove(filepath.Join(isoDir, "boot", "vmlinuz-lts")))
		c := newUKICustomizer(t, isoDir)

		err := c.UpdateEFIBootloader(context.Background())
		require.Error(t, err)
		assert.True(t, errors.Is(err, os.ErrNotExist), "got %v", err)
	})

	t.Run("no signing keys on the build host", func(t *testing.T) {
		isoDir, _, _ := stageUKIMedia(t)
		require.NoError(t, os.RemoveAll(signingKeysDir(isoDir)))
		c := newUKICustomizer(t, isoDir)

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
	c := newUKICustomizer(t, isoDir)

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

// TestParseISOBootEntryDefault: the UKI is built from the entry the menu
// boots, the one the last top-level `set default=N` or `default=N` names,
// wherever in grub.cfg it is set.
func TestParseISOBootEntryDefault(t *testing.T) {
	first, rest, found := strings.Cut(ukiTestGrubCfg, "menuentry \"Second\"")
	require.True(t, found, "the fixture has a second menuentry")
	second := "menuentry \"Second\"" + rest
	for _, tc := range []struct {
		name, cfg, kernel, cmdline string
	}{
		{"no default: the first entry", ukiTestGrubCfg, "vmlinuz-lts", "alpine_start=autoinstall"},
		{"set default=1 after the first menuentry", first + "set default=1\n" + second, "other", "other=1"},
		{"bare default=1 at the end", ukiTestGrubCfg + "default=1\n", "other", "other=1"},
		{"quoted set default", "set default=\"1\"\n" + ukiTestGrubCfg, "other", "other=1"},
		{"the last default wins", "set default=1\n" + ukiTestGrubCfg + "set default=0\n", "vmlinuz-lts", "alpine_start=autoinstall"},
		{"a default inside an entry is not the menu's", strings.Replace(ukiTestGrubCfg, "initrd\t/boot/initramfs-lts\n", "initrd\t/boot/initramfs-lts\nset default=1\n", 1), "vmlinuz-lts", "alpine_start=autoinstall"},
		{"a commented default is not set", "# set default=1\n" + ukiTestGrubCfg, "vmlinuz-lts", "alpine_start=autoinstall"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry, err := parseISOBootEntry(tc.cfg)
			require.NoError(t, err)
			assert.Equal(t, filepath.Join("boot", tc.kernel), entry.Kernel)
			assert.True(t, strings.HasSuffix(entry.Cmdline, tc.cmdline), entry.Cmdline)
		})
	}

	for _, tc := range []struct {
		name, cfg, want string
	}{
		{"a default past the last entry", ukiTestGrubCfg + "default=2\n", "the menu has 2 entries"},
		{"a default by title", "set default=\"Second\"\n" + ukiTestGrubCfg, "not an entry number"},
		{"a saved default", "set default=saved\n" + ukiTestGrubCfg, "not an entry number"},
		{"a default from a variable", "set default=\"${saved_entry}\"\n" + ukiTestGrubCfg, "GRUB variable"},
		{"a submenu", ukiTestGrubCfg + "submenu \"More\" {\n}\n", "submenu"},
		{"an entry left open", "menuentry \"x\" {\nlinux /boot/vmlinuz root=x\ninitrd /boot/initramfs\n", "not closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseISOBootEntry(tc.cfg)
			var refused *ISOBootEntryError
			require.ErrorAs(t, err, &refused)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

// TestParseISOBootEntryQuoting: a linux or initrd line is read the way GRUB
// reads it, so quotes and escapes never reach the UKI's command line, and an
// argument GRUB would pass re-quoted is refused rather than changed.
func TestParseISOBootEntryQuoting(t *testing.T) {
	t.Run("quotes and escapes are removed", func(t *testing.T) {
		entry, err := parseISOBootEntry("linux \"/boot/vmlinuz-lts\" 'console=ttyS0,115200' \"quiet\" root\\=x lit='$x' \"esc=\\$y\" # a comment\ninitrd '/boot/init ramfs'\n")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join("boot", "vmlinuz-lts"), entry.Kernel)
		assert.Equal(t, "console=ttyS0,115200 quiet root=x lit=$x esc=$y", entry.Cmdline)
		assert.Equal(t, []string{filepath.Join("boot", "init ramfs")}, entry.Initrds)
	})

	t.Run("a # inside a word is not a comment", func(t *testing.T) {
		entry, err := parseISOBootEntry("linux /boot/vmlinuz a#b\ninitrd /boot/initramfs\n")
		require.NoError(t, err)
		assert.Equal(t, "a#b", entry.Cmdline)
	})

	for _, tc := range []struct {
		name, linux, want string
	}{
		{"quoted whitespace", `linux /boot/vmlinuz "opt=a b"`, "holds whitespace"},
		{"a quote inside an argument", `linux /boot/vmlinuz 'opt="x"'`, "holds whitespace, a quote"},
		{"an escaped backslash", `linux /boot/vmlinuz opt=a\\b`, "a backslash"},
		{"a quote left open", `linux /boot/vmlinuz "opt=x`, "not closed"},
		{"a trailing backslash", `linux /boot/vmlinuz opt=x\`, "ends in a backslash"},
		{"a variable in double quotes", `linux /boot/vmlinuz "root=$root"`, "GRUB variable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseISOBootEntry(tc.linux + "\ninitrd /boot/initramfs\n")
			var refused *ISOBootEntryError
			require.ErrorAs(t, err, &refused)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}
