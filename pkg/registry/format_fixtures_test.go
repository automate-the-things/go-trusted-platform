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

package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// encryptedLayerFixtures is the stored fixture directory of the
// encrypted-image-layer surface: one directory per released version.
const encryptedLayerFixtures = "../arch/testdata/formats/encrypted-image-layer"

// encryptedLayerFixtureFile is the envelope inside each version directory.
const encryptedLayerFixtureFile = "layer.json"

// wantEncryptedLayer is what each released version's fixture decodes to.
var wantEncryptedLayer = map[string]EncryptedLayer{
	"2": {
		Digest:       "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		MediaType:    "application/vnd.oci.image.layer.v1.tar+gzip+encrypted",
		Size:         int64(len("fixture-nonce||ciphertext||tag")),
		Encrypted:    []byte("fixture-nonce||ciphertext||tag"),
		WrappedDEK:   []byte("fixture-wrapped-dek"),
		KeyID:        "fixture-layer-key",
		OriginalSize: 4096,
	},
}

// TestFormat_ReadsEveryReleasedVersion opens every stored envelope version
// through decodeEncryptedLayer, the reader Pull uses, and checks each field.
func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {
	entries, err := os.ReadDir(encryptedLayerFixtures)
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
			want, ok := wantEncryptedLayer[version]
			if !ok {
				t.Fatalf("fixture version %s has no expected decoding in this test", version)
			}
			data, err := os.ReadFile(filepath.Join(encryptedLayerFixtures, version, encryptedLayerFixtureFile))
			if err != nil {
				t.Fatal(err)
			}
			got, err := decodeEncryptedLayer(data)
			if err != nil {
				t.Fatalf("decode the version %s fixture: %v", version, err)
			}
			if got.Digest != want.Digest || got.MediaType != want.MediaType || got.KeyID != want.KeyID {
				t.Errorf("identity fields = %q %q %q, want %q %q %q", got.Digest, got.MediaType, got.KeyID, want.Digest, want.MediaType, want.KeyID)
			}
			if !bytes.Equal(got.Encrypted, want.Encrypted) || !bytes.Equal(got.WrappedDEK, want.WrappedDEK) {
				t.Error("binary fields differ from the fixture")
			}
			if got.Size != want.Size || got.OriginalSize != want.OriginalSize {
				t.Errorf("Size, OriginalSize = %d, %d, want %d, %d", got.Size, got.OriginalSize, want.Size, want.OriginalSize)
			}
		})
	}
	if seen == 0 {
		t.Fatal("no version directory in the fixture directory")
	}
}

// TestFormat_UnknownVersionIsTypedError changes the current fixture's version
// to 99 and checks that the reader refuses it with a typed error naming it.
func TestFormat_UnknownVersionIsTypedError(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(encryptedLayerFixtures, "2", encryptedLayerFixtureFile))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw["v"] = 99
	changed, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	// A future envelope whose fields have another shape.
	future := []byte(`{"v":3,"key_id":7,"ciphertext":{"parts":[]},"original_size":"large"}`)

	for _, tc := range []struct {
		name    string
		data    []byte
		version int
	}{
		{name: "version 99", data: changed, version: 99},
		{name: "future shape", data: future, version: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeEncryptedLayer(tc.data)
			var verr *ErrUnsupportedEnvelopeVersion
			if !errors.As(err, &verr) {
				t.Fatalf("want *ErrUnsupportedEnvelopeVersion, got %T: %v", err, err)
			}
			if verr.Found != tc.version || verr.Want != encryptedLayerEnvelopeVersion {
				t.Errorf("Found, Want = %d, %d, want %d, %d", verr.Found, verr.Want, tc.version, encryptedLayerEnvelopeVersion)
			}
		})
	}
}
