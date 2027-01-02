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
	"encoding/json"
	"errors"
	"io"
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
	writeFixtureBundle(t, cfg, data)
	return svc
}

// writeFixtureBundle stores data as the manifest of the fixture bundle under
// cfg's bundle directory.
func writeFixtureBundle(t *testing.T, cfg *Config, data []byte) {
	t.Helper()
	dir := cfg.BundlePath(vtpmManifestFixtureID)
	if err := os.MkdirAll(filepath.Join(dir, "tpm"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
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

// withTenant returns the stored manifest data with tenantID as the tenant it
// records.
func withTenant(t *testing.T, data []byte, tenantID string) []byte {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw["tenant_id"] = tenantID
	owned, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	return owned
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
				bundle, err := storeFixtureBundle(t, withTenant(t, data, testTenant)).GetBundle(tenantCtx(), vtpmManifestFixtureID)
				if err != nil {
					t.Fatalf("GetBundle of the version %s fixture: %v", version, err)
				}
				if bundle.Manifest.TenantID != testTenant {
					t.Errorf("TenantID = %q, want %q", bundle.Manifest.TenantID, testTenant)
				}
				got := *bundle.Manifest
				got.TenantID = want.TenantID
				check(t, &got)
			})
			t.Run("archive", func(t *testing.T) {
				got, err := NewArchiver(createTestConfig(t), nil).ValidateArchive(tenantCtx(), fixtureArchive(t, data))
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
// to 99, and writes a future manifest whose fields have another shape, and
// checks that the bundle loader, the archive validator and Export refuse each
// with ErrUnsupportedManifestVersion naming its version.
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
	raw["tenant_id"] = testTenant
	changed, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	future := []byte(`{"version":"2.0","tenant_id":"tenant-a","id":["` + vtpmManifestFixtureID + `"],"checksums":["tpm/state"],"created_at":7}`)

	for _, tc := range []struct {
		name    string
		data    []byte
		version string
	}{
		{name: "version 99", data: changed, version: "99"},
		{name: "future shape", data: future, version: "2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(t *testing.T, err error) {
				t.Helper()
				var verr ErrUnsupportedManifestVersion
				if !errors.As(err, &verr) {
					t.Fatalf("want ErrUnsupportedManifestVersion, got %T: %v", err, err)
				}
				if verr.Found != tc.version || verr.Want != ManifestVersion {
					t.Errorf("Found, Want = %q, %q, want %q, %q", verr.Found, verr.Want, tc.version, ManifestVersion)
				}
			}

			t.Run("bundle", func(t *testing.T) {
				_, err := storeFixtureBundle(t, tc.data).GetBundle(tenantCtx(), vtpmManifestFixtureID)
				check(t, err)
			})
			t.Run("archive", func(t *testing.T) {
				_, err := NewArchiver(createTestConfig(t), nil).ValidateArchive(tenantCtx(), fixtureArchive(t, tc.data))
				check(t, err)
			})
			t.Run("export writes nothing", func(t *testing.T) {
				cfg := createTestConfig(t)
				writeFixtureBundle(t, cfg, tc.data)
				var out bytes.Buffer
				err := NewArchiver(cfg, nil).Export(tenantCtx(), vtpmManifestFixtureID, &out)
				check(t, err)
				if out.Len() != 0 {
					t.Errorf("Export wrote %d bytes for a manifest of version %s", out.Len(), tc.version)
				}
			})
		})
	}
}

// TestFormat_ExportKeepsAnUnparseableManifest checks that Export still
// archives a stored manifest it cannot parse, as stored.
func TestFormat_ExportKeepsAnUnparseableManifest(t *testing.T) {
	stored := []byte(`["not", "a", "manifest"]`)
	cfg := createTestConfig(t)
	writeFixtureBundle(t, cfg, stored)
	var out bytes.Buffer
	if err := NewArchiver(cfg, nil).Export(tenantCtx(), vtpmManifestFixtureID, &out); err != nil {
		t.Fatalf("Export of an unparseable manifest: %v", err)
	}
	gzr, err := gzip.NewReader(&out)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gzr)
	for {
		header, err := tr.Next()
		if err != nil {
			t.Fatalf("no manifest.json in the exported archive: %v", err)
		}
		if filepath.Base(header.Name) != "manifest.json" {
			continue
		}
		got, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, stored) {
			t.Errorf("exported manifest = %s, want %s", got, stored)
		}
		return
	}
}
