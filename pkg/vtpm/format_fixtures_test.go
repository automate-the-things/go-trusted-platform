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

package vtpm

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// vtpmManifestFixtures is the stored fixture directory of the vtpm-manifest
// surface: one directory per released version.
const vtpmManifestFixtures = "../arch/testdata/formats/vtpm-manifest"

// vtpmManifestFixtureID is the bundle ID every fixture manifest carries.
const vtpmManifestFixtureID = "fixture-bundle"

// wantVTPMManifest is what each released version's fixture decodes to.
var wantVTPMManifest = map[string]Manifest{
	"1.0": {
		Version:     "1.0",
		ID:          vtpmManifestFixtureID,
		Description: "a stored vTPM manifest fixture",
		Mode:        BundleModePreAssigned,
		Hostname:    "vm.example.com",
		CreatedAt:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		EKCertificate: &EKCertInfo{
			Subject:      "CN=fixture-ek",
			Issuer:       "CN=fixture-ca",
			SerialNumber: "0a1b",
			NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:     time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
			Fingerprint:  "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		},
		EKAlgorithm:       EKAlgorithmECC,
		EKHandle:          29360138,
		SecureBootEnabled: true,
		SecureBootKeys: &SecureBootKeyInfo{
			PKFingerprint:  "11",
			KEKFingerprint: "22",
			DBFingerprint:  "33",
			OwnerGUID:      "00000000-0000-0000-0000-000000000001",
		},
		Checksums:       map[string]string{"tpm/tpm2-00.permall": "44"},
		Labels:          map[string]string{"env": "fixture"},
		ClonedFrom:      "fixture-template",
		DeviceProfileID: 7,
	},
}

// storeFixtureBundle writes data as the manifest of a bundle in a fresh
// service's bundle directory and returns the service.
func storeFixtureBundle(t *testing.T, data []byte) *Service {
	t.Helper()
	cfg := createTestConfig(t)
	svc, err := NewService(cfg, logging.DefaultLogger(), nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := cfg.BundlePath(vtpmManifestFixtureID)
	if err := os.MkdirAll(filepath.Join(dir, "tpm"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return svc
}

// fixtureArchive wraps data as the manifest of a bundle archive.
func fixtureArchive(t *testing.T, data []byte) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	if err := tw.WriteHeader(&tar.Header{Name: vtpmManifestFixtureID + "/manifest.json", Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(buf.Bytes())
}

// TestFormat_ReadsEveryReleasedVersion opens every stored manifest version
// through the bundle loader (GetBundle) and the archive validator, and
// checks each field.
func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {
	entries, err := os.ReadDir(vtpmManifestFixtures)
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
			want, ok := wantVTPMManifest[version]
			if !ok {
				t.Fatalf("fixture version %s has no expected decoding in this test", version)
			}
			data, err := os.ReadFile(filepath.Join(vtpmManifestFixtures, version, "manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			check := func(t *testing.T, got *Manifest) {
				t.Helper()
				if !got.CreatedAt.Equal(want.CreatedAt) {
					t.Errorf("CreatedAt = %v, want %v", got.CreatedAt, want.CreatedAt)
				}
				g, w := *got, want
				g.CreatedAt, w.CreatedAt = time.Time{}, time.Time{}
				if g.EKCertificate != nil && w.EKCertificate != nil {
					gc, wc := *g.EKCertificate, *w.EKCertificate
					if !gc.NotBefore.Equal(wc.NotBefore) || !gc.NotAfter.Equal(wc.NotAfter) {
						t.Errorf("EK certificate validity = %v..%v, want %v..%v", gc.NotBefore, gc.NotAfter, wc.NotBefore, wc.NotAfter)
					}
					gc.NotBefore, gc.NotAfter, wc.NotBefore, wc.NotAfter = time.Time{}, time.Time{}, time.Time{}, time.Time{}
					g.EKCertificate, w.EKCertificate = &gc, &wc
				}
				if !reflect.DeepEqual(g, w) {
					t.Errorf("manifest = %+v, want %+v", g, w)
				}
			}

			t.Run("bundle", func(t *testing.T) {
				bundle, err := storeFixtureBundle(t, data).GetBundle(context.Background(), vtpmManifestFixtureID)
				if err != nil {
					t.Fatalf("GetBundle of the version %s fixture: %v", version, err)
				}
				check(t, bundle.Manifest)
			})
			t.Run("archive", func(t *testing.T) {
				got, err := NewArchiver(createTestConfig(t), nil).ValidateArchive(context.Background(), fixtureArchive(t, data))
				if err != nil {
					t.Fatalf("ValidateArchive of the version %s fixture: %v", version, err)
				}
				check(t, got)
			})
		})
	}
	if seen == 0 {
		t.Fatal("no version directory in the fixture directory")
	}
}

// TestFormat_UnknownVersionIsTypedError changes the current fixture's version
// to 99 and checks that the bundle loader and the archive validator refuse it
// with ErrUnsupportedManifestVersion naming it.
func TestFormat_UnknownVersionIsTypedError(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(vtpmManifestFixtures, ManifestVersion, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw["version"] = "99"
	changed, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, err error) {
		t.Helper()
		var verr ErrUnsupportedManifestVersion
		if !errors.As(err, &verr) {
			t.Fatalf("want ErrUnsupportedManifestVersion, got %T: %v", err, err)
		}
		if verr.Found != "99" || verr.Want != ManifestVersion {
			t.Errorf("Found, Want = %q, %q, want \"99\", %q", verr.Found, verr.Want, ManifestVersion)
		}
	}

	t.Run("bundle", func(t *testing.T) {
		_, err := storeFixtureBundle(t, changed).GetBundle(context.Background(), vtpmManifestFixtureID)
		check(t, err)
	})
	t.Run("archive", func(t *testing.T) {
		_, err := NewArchiver(createTestConfig(t), nil).ValidateArchive(context.Background(), fixtureArchive(t, changed))
		check(t, err)
	})
	t.Run("export keeps the stored bytes", func(t *testing.T) {
		if got := exportManifest(t.TempDir(), changed); !bytes.Equal(got, changed) {
			t.Errorf("exportManifest re-encoded a manifest of an unknown version: %s", got)
		}
	})
}
