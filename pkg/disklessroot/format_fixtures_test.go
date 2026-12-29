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

package disklessroot

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// disklessManifestFixtures is the stored fixture directory of the
// diskless-root-manifest surface: one directory per released version, each
// holding the manifest, its detached signature and the public certificate
// (fixtureCertFile) that verifies it. No private key is stored.
const disklessManifestFixtures = "../arch/testdata/formats/diskless-root-manifest"

// fixtureCertFile is the PEM certificate inside each version directory.
const fixtureCertFile = "db.pem"

// wantDisklessManifest is what each released version's fixture decodes to.
var wantDisklessManifest = map[string]Manifest{
	"1": {
		Version:    1,
		RootHash:   "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		Salt:       "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
		RootFSSize: 128 * BlockSize,
		VeritySize: 4 * BlockSize,
	},
}

func readFixtureCert(t *testing.T, dir string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, fixtureCertFile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("%s holds no PEM certificate", fixtureCertFile)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestFormat_ReadsEveryReleasedVersion opens every stored manifest version
// through ReadSigned, which verifies the signature against the stored
// certificate before it decodes, and checks each field.
func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {
	entries, err := os.ReadDir(disklessManifestFixtures)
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
			want, ok := wantDisklessManifest[version]
			if !ok {
				t.Fatalf("fixture version %s has no expected decoding in this test", version)
			}
			dir := filepath.Join(disklessManifestFixtures, version)
			got, err := ReadSigned(dir, readFixtureCert(t, dir))
			if err != nil {
				t.Fatalf("read the version %s fixture: %v", version, err)
			}
			if *got != want {
				t.Errorf("manifest = %+v, want %+v", *got, want)
			}
		})
	}
	if seen == 0 {
		t.Fatal("no version directory in the fixture directory")
	}
}

// TestFormat_UnknownVersionIsTypedError changes the current fixture's version
// to 99, signs the changed manifest with a key made here (WriteSigned would
// refuse it, so the files are written directly), and checks that ReadSigned
// refuses it with a FieldError on version that names the found version.
func TestFormat_UnknownVersionIsTypedError(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(disklessManifestFixtures, "1", ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw["version"] = 99
	changed, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fixture-db"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(4102444800, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	// A future manifest whose fields have another shape, and one more field.
	future := []byte(`{"version":2,"root_hash":["sha256"],"rootfs_size":"large","signer":"db"}`)

	for _, tc := range []struct {
		name    string
		data    []byte
		version string
	}{
		{name: "version 99", data: changed, version: "99"},
		{name: "future shape", data: future, version: "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSignedPayload(t, dir, tc.data, key)

			_, err := ReadSigned(dir, cert)
			var ferr *FieldError
			if !errors.As(err, &ferr) {
				t.Fatalf("want *FieldError, got %T: %v", err, err)
			}
			if ferr.Field != "version" {
				t.Errorf("Field = %q, want version", ferr.Field)
			}
			if !strings.Contains(ferr.Reason, tc.version) || !strings.Contains(ferr.Reason, "must be 1") {
				t.Errorf("Reason = %q, want the found version %s and the wanted version 1", ferr.Reason, tc.version)
			}
		})
	}
}
