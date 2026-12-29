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

package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// policyStoreFixtures is the stored fixture directory of the
// sdn-policy-store surface: one directory per released version.
const policyStoreFixtures = "../../arch/testdata/formats/sdn-policy-store"

// policyStoreFixtureFile is the store file inside each version directory.
const policyStoreFixtureFile = "policies.json"

// copyPolicyStoreFixture copies data into a fresh owner-only directory as
// mode 0600: checkPolicyStoreFile refuses a store others can write, and a
// checkout's file modes are not that strict.
func copyPolicyStoreFixture(t *testing.T, data []byte) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "sdn")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, policyStoreFixtureFile)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestFormat_ReadsEveryReleasedVersion opens every stored policy store
// version through loadPolicyStore, the reader the daemon runs at start, and
// checks the restored record.
func TestFormat_ReadsEveryReleasedVersion(t *testing.T) {
	entries, err := os.ReadDir(policyStoreFixtures)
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
			if version != "1" {
				t.Fatalf("fixture version %s has no expected decoding in this test", version)
			}
			data, err := os.ReadFile(filepath.Join(policyStoreFixtures, version, policyStoreFixtureFile))
			if err != nil {
				t.Fatal(err)
			}
			svc := &SDNService{policyStorePath: copyPolicyStoreFixture(t, data)}
			if err := svc.loadPolicyStore(); err != nil {
				t.Fatalf("load the version %s fixture: %v", version, err)
			}
			if len(svc.policies) != 1 {
				t.Fatalf("restored %d policies, want 1", len(svc.policies))
			}
			p := svc.policies["fixture-policy"]
			if p == nil {
				t.Fatal("policy fixture-policy was not restored")
			}
			if p.name != "fixture" || p.description != "a stored policy fixture" || p.policyType != "firewall" {
				t.Errorf("name, description, type = %q %q %q", p.name, p.description, p.policyType)
			}
			if p.priority != 300 || !p.enabled || p.status != "error" {
				t.Errorf("priority, enabled, status = %d %v %q", p.priority, p.enabled, p.status)
			}
			if len(p.targets) != 1 || p.targets[0].GetId() != "br0" {
				t.Errorf("targets = %v, want bridge br0", p.targets)
			}
			if len(p.bridgeNames) != 1 || p.bridgeNames[0] != "br0" || len(p.flowIDs) != 1 || p.flowIDs[0] != "flow-1" {
				t.Errorf("bridges, flow IDs = %v %v", p.bridgeNames, p.flowIDs)
			}
			if want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC); !p.createdAt.Equal(want) {
				t.Errorf("createdAt = %v, want %v", p.createdAt, want)
			}
			if len(p.pendingFlows) != 1 {
				t.Fatalf("pending flows = %d, want 1", len(p.pendingFlows))
			}
			f := p.pendingFlows[0]
			if f.bridge != "br0" || f.ruleID != "rule-1" || f.mod.Priority != 300 || f.mod.Match != "ip,nw_src=192.0.2.9" ||
				f.mod.Actions != "drop" || f.mod.Cookie != "0xa9f2f6480d870000" {
				t.Errorf("pending flow = %+v %+v", f, f.mod)
			}
		})
	}
	if seen == 0 {
		t.Fatal("no version directory in the fixture directory")
	}
}

// TestFormat_UnknownVersionIsTypedError changes the current fixture's version
// to 99 and checks that loadPolicyStore refuses it with a typed error naming
// it.
func TestFormat_UnknownVersionIsTypedError(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(policyStoreFixtures, "1", policyStoreFixtureFile))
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
	// A future store whose fields have another shape.
	future := []byte(`{"version":2,"policies":{"p1":{"rules":"allow"}}}`)

	for _, tc := range []struct {
		name    string
		data    []byte
		version int
	}{
		{name: "version 99", data: changed, version: 99},
		{name: "future shape", data: future, version: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &SDNService{policyStorePath: copyPolicyStoreFixture(t, tc.data)}
			err := svc.loadPolicyStore()
			var verr *ErrPolicyStoreVersion
			if !errors.As(err, &verr) {
				t.Fatalf("want *ErrPolicyStoreVersion, got %T: %v", err, err)
			}
			if verr.Found != tc.version || verr.Want != policyStoreVersion {
				t.Errorf("Found, Want = %d, %d, want %d, %d", verr.Found, verr.Want, tc.version, policyStoreVersion)
			}
			if len(svc.policies) != 0 {
				t.Errorf("a refused store restored %d policies", len(svc.policies))
			}
		})
	}
}
