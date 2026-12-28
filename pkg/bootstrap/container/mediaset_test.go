// Copyright (c) 2025 Jeremy Hahn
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

package container

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode/authenticodetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/artifacts"
	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uki"
)

const testBootImage = "diskless.efi"

// testRootManifest is the root of the diskless set of these tests.
func testRootManifest() disklessroot.Manifest {
	return disklessroot.Manifest{
		Version:    disklessroot.ManifestVersion,
		RootHash:   strings.Repeat("0a", 32),
		Salt:       strings.Repeat("0b", 32),
		RootFSSize: 2 * disklessroot.BlockSize,
		VeritySize: disklessroot.BlockSize,
	}
}

// bootParams are the parameters of an image that boots m from the set at
// setPath.
func bootParams(t *testing.T, m disklessroot.Manifest, setPath string) disklessroot.BootParams {
	t.Helper()
	params, err := disklessroot.NewBootParams(m, "http://198.51.100.1:8080"+setPath)
	require.NoError(t, err)
	params.BootImage = disklessroot.BootImageNetwork
	return params
}

// imageSet lays out a diskless set that names a boot image with cmdline, and
// returns the media directory. set is the descriptor.
func imageSet(t *testing.T, set MediaSet, cmdline string) string {
	t.Helper()
	media := filepath.Join(testDataDir(t, disklessVirtSet()), "media")
	dir := filepath.Join(media, set.Name)

	manifest, err := json.Marshal(testRootManifest())
	require.NoError(t, err)
	manifestFile := filepath.Join(dir, "cdrom", disklessroot.Dir, disklessroot.ManifestFile)
	require.NoError(t, os.WriteFile(manifestFile, manifest, 0o644))
	relistPayload(t, dir)

	work := t.TempDir()
	parts := map[string][]byte{
		"vmlinuz":   authenticodetest.MinimalPE(authenticodetest.MachineARM64),
		"initramfs": []byte("initramfs"),
	}
	for name, content := range parts {
		require.NoError(t, os.WriteFile(filepath.Join(work, name), content, 0o644))
	}
	image, err := uki.FromFiles(filepath.Join(work, "vmlinuz"), filepath.Join(work, "initramfs"), cmdline)
	require.NoError(t, err)
	defer image.Close()
	image.Stub = bytes.NewReader(authenticodetest.StubPE(authenticodetest.MachineARM64))
	image.OSRelease = "ID=test\n"
	builder := uki.NewBuilder(nil)
	require.NoError(t, builder.SetArchitecture(string(uki.ArchAArch64)))
	require.NoError(t, builder.BuildFile(image, filepath.Join(dir, testBootImage)))

	data, err := yaml.Marshal(set)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, MediaSetDescriptor), data, 0o644))
	return media
}

// relistPayload writes the set's payload list again for its files as they are.
func relistPayload(t *testing.T, dir string) {
	t.Helper()
	listPath := filepath.Join(dir, PayloadListName)
	data, err := os.ReadFile(listPath)
	require.NoError(t, err)
	entries, err := ParsePayloadList(bytes.NewReader(data))
	require.NoError(t, err)
	for i := range entries {
		entries[i].SHA256, err = artifacts.FileSHA256(filepath.Join(dir, entries[i].Src))
		require.NoError(t, err)
	}
	var list bytes.Buffer
	require.NoError(t, WritePayloadList(&list, entries))
	require.NoError(t, os.WriteFile(listPath, list.Bytes(), 0o644))
}

func virtImageSet() MediaSet {
	set := disklessVirtSet()
	set.UKI = testBootImage
	return set
}

// assertImageRefused fails unless loading the sets under media is refused with
// reason, whether or not the caller knows where the sets are served.
func assertImageRefused(t *testing.T, media, reason string, urlRoots ...string) {
	t.Helper()
	for _, urlRoot := range urlRoots {
		_, err := LoadMediaSets(media, urlRoot)
		var refused ErrMediaSet
		require.ErrorAs(t, err, &refused, "URL root %q", urlRoot)
		assert.Contains(t, refused.Error(), reason)
	}
}

func TestMediaSet_ImageOfAnotherSetRefused(t *testing.T) {
	own := "/data/media/" + MediaSetARM64Virt
	cmdline := func(p disklessroot.BootParams) string { return strings.Join(p.Args(), " ") }

	// The set's own image loads, for the container and for the control plane,
	// which reads the sets without a URL root.
	media := imageSet(t, virtImageSet(), cmdline(bootParams(t, testRootManifest(), own)))
	for _, urlRoot := range []string{"/data/media", ""} {
		sets, err := LoadMediaSets(media, urlRoot)
		require.NoError(t, err)
		require.Len(t, sets, 1)
		assert.Equal(t, testBootImage, sets[0].UKI)
	}

	media = imageSet(t, virtImageSet(), cmdline(bootParams(t, testRootManifest(), "/data/media/"+MediaSetRaspberryPi)))
	assertImageRefused(t, media, "is not this set's", "/data/media", "")

	// The name alone is not enough where the whole path is known.
	media = imageSet(t, virtImageSet(), cmdline(bootParams(t, testRootManifest(), "/elsewhere/"+MediaSetARM64Virt)))
	assertImageRefused(t, media, "is not this set's", "/data/media")

	mixed := bootParams(t, testRootManifest(), own)
	mixed.VerityURL = bootParams(t, testRootManifest(), "/data/media/"+MediaSetRaspberryPi).VerityURL
	media = imageSet(t, virtImageSet(), cmdline(mixed))
	assertImageRefused(t, media, "is not this set's", "/data/media", "")

	for name, change := range map[string]func(*disklessroot.Manifest){
		"root hash":   func(m *disklessroot.Manifest) { m.RootHash = strings.Repeat("0c", 32) },
		"salt":        func(m *disklessroot.Manifest) { m.Salt = strings.Repeat("0c", 32) },
		"root size":   func(m *disklessroot.Manifest) { m.RootFSSize += disklessroot.BlockSize },
		"verity size": func(m *disklessroot.Manifest) { m.VeritySize += disklessroot.BlockSize },
	} {
		t.Run("another build's "+name, func(t *testing.T) {
			other := testRootManifest()
			change(&other)
			media := imageSet(t, virtImageSet(), cmdline(bootParams(t, other, own)))
			assertImageRefused(t, media, "boots another root", "/data/media", "")
		})
	}
}

func TestMediaSet_ImageWithoutTheServedWordRefused(t *testing.T) {
	params := bootParams(t, testRootManifest(), "/data/media/"+MediaSetARM64Virt)
	params.BootImage = ""
	for name, cmdline := range map[string]string{
		"a diskless root without the word": strings.Join(params.Args(), " "),
		"no diskless root":                 "console=ttyAMA0,115200",
	} {
		t.Run(name, func(t *testing.T) {
			media := imageSet(t, virtImageSet(), cmdline)
			assertImageRefused(t, media, "lacks "+disklessroot.ParamBootImage+"="+disklessroot.BootImageNetwork, "/data/media", "")
		})
	}
}

func TestMediaSet_ImageFileIsChecked(t *testing.T) {
	cmdline := strings.Join(bootParams(t, testRootManifest(), "/data/media/"+MediaSetARM64Virt).Args(), " ")

	missing := virtImageSet()
	missing.UKI = "other.efi"
	assertImageRefused(t, imageSet(t, missing, cmdline), "cannot read the boot image", "/data/media")

	outside := virtImageSet()
	outside.UKI = "../" + MediaSetARM64Virt + "/" + testBootImage
	assertImageRefused(t, imageSet(t, outside, cmdline), "file name in the set's directory", "/data/media")

	installs := virtImageSet()
	installs.Diskless = false
	assertImageRefused(t, imageSet(t, installs, cmdline), "not diskless", "/data/media")
}
