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

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/manifest"
)

// hostManifestFixtures is the directory of stored host-attestation-manifest
// fixtures, one subdirectory per released format version.
const hostManifestFixtures = "../../arch/testdata/formats/host-attestation-manifest"

const hostManifestFixtureID = "fixture-manifest"

// releasedHostManifestVersions lists the version directories under
// hostManifestFixtures and fails the test when there are none.
func releasedHostManifestVersions(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(hostManifestFixtures)
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	var versions []string
	for _, e := range entries {
		if e.IsDir() {
			versions = append(versions, e.Name())
		}
	}
	if len(versions) == 0 {
		t.Fatalf("no host-attestation-manifest fixtures under %s", hostManifestFixtures)
	}
	return versions
}

// expectedHostManifests is, per released version, the manifest its fixture
// holds, written out by hand.
func expectedHostManifests() map[string]*manifest.HostManifest {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	fill := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	return map[string]*manifest.HostManifest{
		"1.0": {
			ID:        hostManifestFixtureID,
			HostID:    "fixture-host",
			Timestamp: at,
			Nonce:     []byte("fixture-nonce"),
			Host: &manifest.HostAttestation{
				QuoteData:          []byte("fixture-quote"),
				Signature:          []byte("fixture-quote-sig"),
				SignatureAlgorithm: "ECDSA-SHA256",
				PCRs: []manifest.PCRValue{
					{Index: 0, Value: fill(0), Algorithm: manifest.HashAlgorithmSHA256},
					{Index: 7, Value: fill(7), Algorithm: manifest.HashAlgorithmSHA256},
				},
				PCRDigest:         fill(1),
				Nonce:             []byte("fixture-nonce"),
				Timestamp:         at,
				AKPublicKey:       []byte("fixture-ak-public"),
				IDevIDCertificate: []byte("fixture-idevid-cert"),
				HashAlgorithm:     manifest.HashAlgorithmSHA256,
				FirmwareVersion:   "1.38",
			},
			VMs: []manifest.VMAttestation{{
				VMID:               "fixture-vm",
				HostID:             "fixture-host",
				QuoteData:          []byte("fixture-vm-quote"),
				Signature:          []byte("fixture-vm-sig"),
				SignatureAlgorithm: "ECDSA-SHA256",
				PCRs:               []manifest.PCRValue{{Index: 14, Value: fill(14), Algorithm: manifest.HashAlgorithmSHA256}},
				PCRDigest:          fill(2),
				Nonce:              []byte("fixture-nonce"),
				Timestamp:          at,
				AIKPublicKey:       []byte("fixture-aik-public"),
				EKCertificate:      []byte("fixture-ek-cert"),
				WorkloadPCR:        fill(14),
				HashAlgorithm:      manifest.HashAlgorithmSHA256,
				Metadata:           map[string]string{"role": "fixture"},
			}},
			Containers: []manifest.ContainerAttestation{{
				ContainerID: "fixture-container",
				ImageID:     "fixture-image",
				ImageDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
				Digest:      fill(3),
				PCRValue:    fill(4),
				Timestamp:   at,
				Metadata:    map[string]string{"role": "fixture"},
			}},
			MerkleRoot:         fill(5),
			Signature:          []byte("fixture-manifest-sig"),
			SignatureAlgorithm: "ECDSA-SHA256",
			Version:            "1.0",
			Metadata:           map[string]string{"env": "fixture"},
		},
	}
}

func readHostManifestFixture(t *testing.T, version string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(hostManifestFixtures, version, "manifest.json"))
	if err != nil {
		t.Fatalf("read fixture %s: %v", version, err)
	}
	return data
}

// withHostManifestFields returns the fixture with the given top-level
// fields replaced, every other field as stored.
func withHostManifestFields(t *testing.T, data []byte, set map[string]any) []byte {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	for k, v := range set {
		fields[k] = v
	}
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
	return out
}

// withHostManifestVersion returns the fixture with its Version field set to
// version, every other field as stored.
func withHostManifestVersion(t *testing.T, data []byte, version string) []byte {
	t.Helper()
	return withHostManifestFields(t, data, map[string]any{"Version": version})
}

// futureHostManifest is a document of a later format version whose
// attestations have a different shape: it does not decode as this build's
// HostManifest.
func futureHostManifest(t *testing.T) []byte {
	t.Helper()
	return withHostManifestFields(t, readHostManifestFixture(t, manifest.HostManifestVersion), map[string]any{
		"Version": "2.0",
		"Host":    []any{"future-host-attestation"},
		"VMs":     "future-vm-attestations",
	})
}

// seedDAOManifest stores data as the manifest record of id in ds without
// PutManifest's checks. The record's envelope is written out here and holds
// data byte for byte: today's serializer never touches it, so the reader
// sees what the release that wrote the manifest stored.
func seedDAOManifest(t *testing.T, ds *DAOStore, id string, data []byte) {
	t.Helper()
	// The envelope copies the manifest's host and time; data that is not an
	// object has neither.
	var copied struct {
		HostID    json.RawMessage
		Timestamp json.RawMessage
	}
	envelope := fmt.Appendf(nil, `{"id":%d,"manifest_id":%q`, attestationEntityID(id), id)
	if err := json.Unmarshal(data, &copied); err == nil {
		envelope = fmt.Appendf(envelope, `,"host_id":%s,"at":%s`, copied.HostID, copied.Timestamp)
	}
	envelope = fmt.Appendf(envelope, `,"manifest":%s}`, data)
	err := ds.storage.Put(context.Background(), ds.manifests.EntityType(), attestationEntityID(id), envelope, ds.manifests.ShardID())
	if err != nil {
		t.Fatalf("DAOStore seed: %v", err)
	}
}

// fixtureStores returns a FileStore holding data as a stored manifest file
// and a DAOStore holding it as a stored manifest record, both under
// hostManifestFixtureID.
func fixtureStores(t *testing.T, data []byte) map[string]Store {
	t.Helper()
	fs := newTestStore(t)
	if err := os.WriteFile(fs.manifestPath(hostManifestFixtureID), data, 0o600); err != nil {
		t.Fatalf("store fixture: %v", err)
	}
	ds := newDAOTestStore(t, newDAOTestMock(t))
	seedDAOManifest(t, ds, hostManifestFixtureID, data)
	return map[string]Store{"file": fs, "dao": ds}
}

// TestSeedDAOManifest_KeepsTheStoredBytes: the record the DAO reader is
// tested on holds the released fixture as stored, and a field today's
// HostManifest does not have survives in it.
func TestSeedDAOManifest_KeepsTheStoredBytes(t *testing.T) {
	docs := map[string][]byte{
		"unknown field": withHostManifestFields(t, readHostManifestFixture(t, manifest.HostManifestVersion), map[string]any{"RetiredField": "kept"}),
	}
	for _, version := range releasedHostManifestVersions(t) {
		docs[version] = readHostManifestFixture(t, version)
	}
	for name, data := range docs {
		t.Run(name, func(t *testing.T) {
			ds := newDAOTestStore(t, newDAOTestMock(t))
			seedDAOManifest(t, ds, hostManifestFixtureID, data)
			_, head, err := ds.lookupManifest(hostManifestFixtureID)
			if err != nil {
				t.Fatalf("lookupManifest: %v", err)
			}
			if !bytes.Equal(head.Manifest, bytes.TrimSpace(data)) {
				t.Fatalf("the seeded record holds %s\nwant the fixture %s", head.Manifest, data)
			}
		})
	}
}

func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {
	expected := expectedHostManifests()
	for _, version := range releasedHostManifestVersions(t) {
		want, ok := expected[version]
		if !ok {
			t.Fatalf("no expected manifest written for released version %s", version)
		}
		data := readHostManifestFixture(t, version)
		for name, s := range fixtureStores(t, data) {
			t.Run(version+"/"+name, func(t *testing.T) {
				got, err := s.GetManifest(hostManifestFixtureID)
				if err != nil {
					t.Fatalf("GetManifest: %v", err)
				}
				if got.Version != version || got.HostID != "fixture-host" {
					t.Fatalf("GetManifest = version %q host %q, want %q fixture-host", got.Version, got.HostID, version)
				}
				if got.Host == nil || len(got.Host.PCRs) != 2 || len(got.VMs) != 1 || len(got.Containers) != 1 {
					t.Fatalf("GetManifest lost attestations: %+v", got)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("GetManifest = %+v\nwant %+v", got, want)
				}
				list, err := s.ListManifests(ListFilter{})
				if err != nil {
					t.Fatalf("ListManifests: %v", err)
				}
				if len(list) != 1 || list[0].ID != hostManifestFixtureID {
					t.Fatalf("ListManifests = %d manifests, want the fixture", len(list))
				}
				if !reflect.DeepEqual(list[0], want) {
					t.Fatalf("ListManifests[0] = %+v\nwant %+v", list[0], want)
				}
			})
		}
	}
}

func requireUnsupportedVersion(t *testing.T, op string, err error, found string) {
	t.Helper()
	var verr manifest.ErrUnsupportedManifestVersion
	if !errors.As(err, &verr) {
		t.Fatalf("%s error = %v (%T), want manifest.ErrUnsupportedManifestVersion", op, err, err)
	}
	if verr.Found != found || verr.Want != manifest.HostManifestVersion {
		t.Fatalf("%s ErrUnsupportedManifestVersion = %+v, want Found %s Want %s", op, verr, found, manifest.HostManifestVersion)
	}
}

func TestFormat_UnknownVersionIsTypedError(t *testing.T) {
	docs := map[string]struct {
		data  []byte
		found string
	}{
		"99":     {withHostManifestVersion(t, readHostManifestFixture(t, manifest.HostManifestVersion), "99"), "99"},
		"future": {futureHostManifest(t), "2.0"},
	}
	for docName, doc := range docs {
		for name, s := range fixtureStores(t, doc.data) {
			t.Run(docName+"/"+name, func(t *testing.T) {
				got, err := s.GetManifest(hostManifestFixtureID)
				requireUnsupportedVersion(t, "GetManifest", err, doc.found)
				if got != nil {
					t.Fatalf("GetManifest returned a manifest with the error: %+v", got)
				}
				list, err := s.ListManifests(ListFilter{})
				requireUnsupportedVersion(t, "ListManifests", err, doc.found)
				if list != nil {
					t.Fatalf("ListManifests returned %d manifests with the error", len(list))
				}
			})
		}
	}
}

// TestFormat_UnparseableManifestKeepsItsError: data that is not a manifest
// object at all is not reported as a version error.
func TestFormat_UnparseableManifestKeepsItsError(t *testing.T) {
	for name, s := range fixtureStores(t, []byte(`["not", "a", "manifest"]`)) {
		t.Run(name, func(t *testing.T) {
			_, err := s.GetManifest(hostManifestFixtureID)
			var verr manifest.ErrUnsupportedManifestVersion
			if err == nil || errors.As(err, &verr) {
				t.Fatalf("GetManifest error = %v, want a decode error", err)
			}
			list, err := s.ListManifests(ListFilter{})
			if err != nil || len(list) != 0 {
				t.Fatalf("ListManifests = %d, %v; want the undecodable record skipped", len(list), err)
			}
		})
	}
}

func TestStores_ListManifestsWithAnUnsupportedVersionIsTypedError(t *testing.T) {
	data := withHostManifestVersion(t, readHostManifestFixture(t, manifest.HostManifestVersion), "99")
	for name, s := range fixtureStores(t, data) {
		t.Run(name, func(t *testing.T) {
			good := testManifest("good", "host-a", time.Now().UTC())
			if err := s.PutManifest(good); err != nil {
				t.Fatalf("PutManifest: %v", err)
			}
			list, err := s.ListManifests(ListFilter{})
			requireUnsupportedVersion(t, "ListManifests", err, "99")
			if !strings.Contains(err.Error(), hostManifestFixtureID) {
				t.Fatalf("ListManifests error %q does not name manifest %s", err, hostManifestFixtureID)
			}
			if list != nil {
				t.Fatalf("ListManifests returned %d manifests with the error", len(list))
			}
		})
	}
}

func TestStores_PutManifestOfAnUnsupportedVersionWritesNothing(t *testing.T) {
	stores := map[string]Store{"file": newTestStore(t), "dao": newDAOTestStore(t, newDAOTestMock(t))}
	for name, s := range stores {
		t.Run(name, func(t *testing.T) {
			first := testManifest("m1", "host-a", time.Now().UTC())
			if err := s.PutManifest(first); err != nil {
				t.Fatalf("PutManifest: %v", err)
			}
			upsert := testManifest("m1", "host-b", time.Now().UTC())
			upsert.Version = "99"
			requireUnsupportedVersion(t, "PutManifest", s.PutManifest(upsert), "99")
			got, err := s.GetManifest("m1")
			if err != nil {
				t.Fatalf("GetManifest after the rejected upsert: %v", err)
			}
			if got.HostID != "host-a" || got.Version != manifest.HostManifestVersion {
				t.Fatalf("GetManifest = host %q version %q, want the first record", got.HostID, got.Version)
			}
		})
	}
}

func TestStores_DeleteManifestOfAnUnsupportedVersion(t *testing.T) {
	docs := map[string][]byte{
		"99":     withHostManifestVersion(t, readHostManifestFixture(t, manifest.HostManifestVersion), "99"),
		"future": futureHostManifest(t),
		"number": withHostManifestFields(t, readHostManifestFixture(t, manifest.HostManifestVersion), map[string]any{"Version": 2}),
	}
	for docName, data := range docs {
		for name, s := range fixtureStores(t, data) {
			t.Run(docName+"/"+name, func(t *testing.T) {
				if err := s.DeleteManifest(hostManifestFixtureID); err != nil {
					t.Fatalf("DeleteManifest: %v", err)
				}
				var nf ErrManifestNotFound
				if _, err := s.GetManifest(hostManifestFixtureID); !errors.As(err, &nf) {
					t.Fatalf("GetManifest after delete = %v, want ErrManifestNotFound", err)
				}
				if err := s.DeleteManifest(hostManifestFixtureID); !errors.As(err, &nf) {
					t.Fatalf("second DeleteManifest = %v, want ErrManifestNotFound", err)
				}
			})
		}
	}
}

// TestDAOStore_RecordWithoutAManifestIsNotFound: a record whose manifest is
// absent or null holds none, for a read and for a delete.
func TestDAOStore_RecordWithoutAManifestIsNotFound(t *testing.T) {
	for name, field := range map[string]string{"absent": "", "null": `,"manifest": null`} {
		t.Run(name, func(t *testing.T) {
			ds := newDAOTestStore(t, newDAOTestMock(t))
			raw := []byte(`{"manifest_id":"` + hostManifestFixtureID + `"` + field + `}`)
			err := ds.storage.Put(context.Background(), ds.manifests.EntityType(), attestationEntityID(hostManifestFixtureID), raw, ds.manifests.ShardID())
			if err != nil {
				t.Fatalf("seed: %v", err)
			}
			var nf ErrManifestNotFound
			if _, err := ds.GetManifest(hostManifestFixtureID); !errors.As(err, &nf) {
				t.Fatalf("GetManifest = %v, want ErrManifestNotFound", err)
			}
			if err := ds.DeleteManifest(hostManifestFixtureID); !errors.As(err, &nf) {
				t.Fatalf("DeleteManifest = %v, want ErrManifestNotFound", err)
			}
			if list, err := ds.ListManifests(ListFilter{}); err != nil || len(list) != 0 {
				t.Fatalf("ListManifests = %d, %v; want none", len(list), err)
			}
		})
	}
}

// A file that holds JSON null has no version to refuse: it is not a manifest,
// so a listing skips it like any other undecodable file.
func TestFileStore_NullManifestFileIsNotAManifest(t *testing.T) {
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	if err := fs.PutManifest(testManifest("good", "host-a", time.Now().UTC())); err != nil {
		t.Fatalf("PutManifest: %v", err)
	}
	if err := os.WriteFile(fs.manifestPath("null-id"), []byte("null\n"), 0o600); err != nil {
		t.Fatalf("write the null file: %v", err)
	}

	got, err := fs.ListManifests(ListFilter{})
	if err != nil || len(got) != 1 || got[0].ID != "good" {
		t.Fatalf("ListManifests = %d manifests, %v; want only the good one", len(got), err)
	}

	_, err = fs.GetManifest("null-id")
	var null errNullManifest
	if !errors.As(err, &null) {
		t.Fatalf("GetManifest = %v, want errNullManifest", err)
	}
}
