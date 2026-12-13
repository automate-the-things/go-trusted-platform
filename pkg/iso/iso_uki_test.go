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
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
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
	dir := filepath.Join(isoDir, "apks-prefetch", "x86_64")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}))
		_, err := tw.Write(data)
		require.NoError(t, err)
	}
	add(".PKGINFO", []byte("pkgname = systemd-efistub\n"))
	if stub != nil {
		add("usr/lib/systemd/boot/efi/linuxx64.efi.stub", stub)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	apk := filepath.Join(dir, "systemd-efistub-257.6-r0.apk")
	require.NoError(t, os.WriteFile(apk, buf.Bytes(), 0o644))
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

// fakeEFIImageTools puts stand-ins for the efi.img tools first on PATH: the
// mcopy stand-in records the file it was asked to place, and a
// grub-mkstandalone that fails proves the signed path never builds GRUB.
func fakeEFIImageTools(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	scripts := map[string]string{
		"truncate":          `: > "$3"`,
		"mkfs.vfat":         `printf '%s' "$2" > "$3.fat"`,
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

func TestEFIImageFATType(t *testing.T) {
	assert.Equal(t, "12", efiImageFATType(4), "the GRUB image keeps FAT12")
	assert.Equal(t, "12", efiImageFATType(31))
	assert.Equal(t, "16", efiImageFATType(32), "an image with a kernel and initramfs needs FAT16")
	assert.Equal(t, "16", efiImageFATType(200))
}
