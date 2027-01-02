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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/manifest"
)

// hostManifestFixtures is the directory of stored host-attestation-manifest
// fixtures, one subdirectory per released format version.
const hostManifestFixtures = "../../arch/testdata/formats/host-attestation-manifest"

// releasedHostManifestVersions lists every released HostManifest format
// version; each has a fixture under hostManifestFixtures.
var releasedHostManifestVersions = []string{manifest.HostManifestVersion}

const hostManifestFixtureID = "fixture-manifest"

func readHostManifestFixture(t *testing.T, version string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(hostManifestFixtures, version, "manifest.json"))
	if err != nil {
		t.Fatalf("read fixture %s: %v", version, err)
	}
	return data
}

// withHostManifestVersion returns the fixture with its Version field set to
// version, every other field as stored.
func withHostManifestVersion(t *testing.T, data []byte, version string) []byte {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	fields["Version"] = version
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
	return out
}

// fixtureStores returns a FileStore holding data as a stored manifest file
// and a DAOStore holding the manifest data decodes to.
func fixtureStores(t *testing.T, data []byte) map[string]Store {
	t.Helper()
	fs := newTestStore(t)
	if err := os.WriteFile(fs.manifestPath(hostManifestFixtureID), data, 0o600); err != nil {
		t.Fatalf("store fixture: %v", err)
	}
	var m manifest.HostManifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	ds := newDAOTestStore(t, newDAOTestMock(t))
	if err := ds.PutManifest(&m); err != nil {
		t.Fatalf("DAOStore PutManifest: %v", err)
	}
	return map[string]Store{"file": fs, "dao": ds}
}

func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {
	for _, version := range releasedHostManifestVersions {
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
				list, err := s.ListManifests(ListFilter{})
				if err != nil {
					t.Fatalf("ListManifests: %v", err)
				}
				if len(list) != 1 || list[0].ID != hostManifestFixtureID {
					t.Fatalf("ListManifests = %d manifests, want the fixture", len(list))
				}
			})
		}
	}
}

func TestFormat_UnknownVersionIsTypedError(t *testing.T) {
	data := withHostManifestVersion(t, readHostManifestFixture(t, manifest.HostManifestVersion), "99")
	for name, s := range fixtureStores(t, data) {
		t.Run(name, func(t *testing.T) {
			_, err := s.GetManifest(hostManifestFixtureID)
			var verr manifest.ErrUnsupportedManifestVersion
			if !errors.As(err, &verr) {
				t.Fatalf("GetManifest error = %v (%T), want manifest.ErrUnsupportedManifestVersion", err, err)
			}
			if verr.Found != "99" || verr.Want != manifest.HostManifestVersion {
				t.Fatalf("ErrUnsupportedManifestVersion = %+v, want Found 99 Want %s", verr, manifest.HostManifestVersion)
			}
			list, err := s.ListManifests(ListFilter{})
			if err != nil {
				t.Fatalf("ListManifests: %v", err)
			}
			if len(list) != 0 {
				t.Fatalf("ListManifests = %d manifests, want the unknown version skipped", len(list))
			}
		})
	}
}
