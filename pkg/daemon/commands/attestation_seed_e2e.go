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

//go:build e2e_seed

package commands

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/manifest"
	attestationstore "github.com/jeremyhahn/go-trusted-platform/pkg/attestation/store"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// attestationSeedDirEnv names a directory of HostManifest JSON files
// (<id>.json) the e2e_seed daemon writes through the attestation store it
// serves at start. It is a test seed for the real-server web E2E (its
// daemon has no TPM session for BuildManifest); the production binary is
// built without the e2e_seed tag and never reads it.
const attestationSeedDirEnv = "PLATFORMD_ATTESTATION_SEED_DIR"

func init() {
	seedAttestationStore = seedAttestationStoreFromEnv
}

// seedAttestationStoreFromEnv seeds store from the directory named by
// attestationSeedDirEnv; unset, nothing is read.
func seedAttestationStoreFromEnv(logger *logging.Logger, store attestationstore.Store) error {
	seedDir := os.Getenv(attestationSeedDirEnv)
	if seedDir == "" {
		return nil
	}
	n, err := seedAttestationManifests(store, seedDir)
	if err != nil {
		return err
	}
	logger.Warn("attestation manifests seeded from "+attestationSeedDirEnv, "dir", seedDir, "manifests", n)
	return nil
}

// seedAttestationManifests puts every <id>.json HostManifest under dir into
// store, in file name order, and returns how many it wrote. A file that is
// unreadable, malformed or whose ID is not its file name fails the seed.
func seedAttestationManifests(store attestationstore.Store, dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("attestation seed: read %s: %w", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			return 0, fmt.Errorf("attestation seed: read %s: %w", path, err)
		}
		var m manifest.HostManifest
		if err := json.Unmarshal(data, &m); err != nil {
			return 0, fmt.Errorf("attestation seed: parse %s: %w", path, err)
		}
		if want := strings.TrimSuffix(name, ".json"); m.ID != want {
			return 0, fmt.Errorf("attestation seed: %s holds manifest ID %q, want %q", path, m.ID, want)
		}
		if err := store.PutManifest(&m); err != nil {
			return 0, fmt.Errorf("attestation seed: put %s: %w", m.ID, err)
		}
	}
	return len(names), nil
}
