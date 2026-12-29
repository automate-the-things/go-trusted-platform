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

package installer

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// installConfigFixtures is the stored fixture directory of the
// installer-config surface: one directory per released version.
const installConfigFixtures = "../arch/testdata/formats/installer-config"

// installConfigFixtureFile is the configuration inside each version directory.
const installConfigFixtureFile = "install.yaml"

// TestFormat_ReadsEveryReleasedVersion opens every stored configuration
// version through LoadInstallConfig and checks the loaded fields.
func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {
	entries, err := os.ReadDir(installConfigFixtures)
	if err != nil {
		t.Fatalf("read the fixture directory: %v", err)
	}
	seen := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		seen++
		version := e.Name()
		t.Run(version, func(t *testing.T) {
			if version != "1.0" {
				t.Fatalf("fixture version %s has no expected decoding in this test", version)
			}
			cfg, err := LoadInstallConfig(filepath.Join(installConfigFixtures, version, installConfigFixtureFile))
			if err != nil {
				t.Fatalf("load the version %s fixture: %v", version, err)
			}
			d := cfg.Disk
			if d.Device != "/dev/vda" || d.PartitionTable != PartitionTableGPT || d.EFIPartitionSize != 600 || d.RootFilesystem != FilesystemLVM {
				t.Errorf("disk = %q %q %d %q", d.Device, d.PartitionTable, d.EFIPartitionSize, d.RootFilesystem)
			}
			if d.LVMVolumeGroup != "vgfixture" || d.LVMLogicalVolume != "lvroot" || d.Encryption != nil {
				t.Errorf("lvm = %q %q, encryption %v", d.LVMVolumeGroup, d.LVMLogicalVolume, d.Encryption)
			}
			o := cfg.OS
			if o.OS != OperatingSystem("alpine") || o.Version != "3.22.2" || o.Architecture != "x86_64" || o.Hostname != "fixture-node" {
				t.Errorf("os = %q %q %q %q", o.OS, o.Version, o.Architecture, o.Hostname)
			}
			if o.Mirror != "https://mirror.example.com/alpine" || o.FilesystemType != FilesystemLVM || !reflect.DeepEqual(o.Packages, []string{"openssh"}) {
				t.Errorf("mirror, filesystem, packages = %q %q %v", o.Mirror, o.FilesystemType, o.Packages)
			}
			if !cfg.EnableTPMSealing || len(cfg.PCRs) != 2 || cfg.PCRs[0] != 7 || cfg.PCRs[1] != 11 {
				t.Errorf("tpm sealing = %v, PCRs %v, want true [7 11]", cfg.EnableTPMSealing, cfg.PCRs)
			}
			if cfg.SecureBoot != nil {
				t.Errorf("secure boot = %+v, want none", cfg.SecureBoot)
			}
		})
	}
	if seen == 0 {
		t.Fatal("no version directory in the fixture directory")
	}
}

// TestFormat_UnknownVersionIsTypedError changes the current fixture's version
// to 99 and checks that LoadInstallConfig refuses it with a typed error
// naming it.
func TestFormat_UnknownVersionIsTypedError(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(installConfigFixtures, "1.0", installConfigFixtureFile))
	if err != nil {
		t.Fatal(err)
	}
	const current = `version: "1.0"`
	if !strings.HasPrefix(string(data), current) {
		t.Fatalf("the fixture does not start with %s", current)
	}
	changed := `version: "99"` + strings.TrimPrefix(string(data), current)
	// A future config whose fields have another shape.
	future := "version: \"2.0\"\ndisk:\n  - device: /dev/sda\nos: debian\nsecurity: [tpm]\n"

	for _, tc := range []struct {
		name    string
		data    string
		version string
	}{
		{name: "version 99", data: changed, version: "99"},
		{name: "future shape", data: future, version: "2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), installConfigFixtureFile)
			if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := LoadInstallConfig(path)
			var verr *ErrUnsupportedConfigVersion
			if !errors.As(err, &verr) {
				t.Fatalf("want *ErrUnsupportedConfigVersion, got %T: %v", err, err)
			}
			if verr.Found != tc.version || verr.Want != ConfigVersion {
				t.Errorf("Found, Want = %q, %q, want %q, %q", verr.Found, verr.Want, tc.version, ConfigVersion)
			}
		})
	}
}
