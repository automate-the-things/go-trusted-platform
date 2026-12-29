// Copyright (c) 2026 Automate The Things, LLC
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

package arch

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// itPackageKeys are the package keys `make -s it-image` hashes that the
// integration-image job reads once and hands on as job outputs. A job that
// needs that job and names the integration image again (`make -s it-image`,
// or `ci-image-cache.sh pull it`, which runs it) must take both from those
// outputs: a key it re-reads itself can differ (scripts/apt-refresh-key.sh
// moves when Debian publishes during the build), and then it names a tag the
// build never saved. #3089: publish-integration-image set APK_INDEX_SUM only,
// and `ci-image-cache.sh pull it` failed with "it.tar does not hold <tag>".
var itPackageKeys = map[string]string{
	"APK_INDEX_SUM": "${{ needs.integration-image.outputs.apk_index_sum }}",
	"APT_REFRESH":   "${{ needs.integration-image.outputs.apt_refresh }}",
}

// itPackageKeyFindings lists, as "job:KEY", every job that needs
// integration-image, names the integration image, and does not take a
// package key from that job's outputs.
func itPackageKeyFindings(wf ciWorkflow) []string {
	var out []string
	for _, job := range wf.Jobs {
		if !slices.Contains(job.Needs, "integration-image") {
			continue
		}
		names := false
		for _, step := range job.Steps {
			if strings.Contains(step.Run, "make -s it-image") || strings.Contains(step.Run, "ci-image-cache.sh pull it") {
				names = true
				break
			}
		}
		if !names {
			continue
		}
		keys := make([]string, 0, len(itPackageKeys))
		for k := range itPackageKeys {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if job.Env[k] != itPackageKeys[k] {
				out = append(out, fmt.Sprintf("%s:%s", job.ID, k))
			}
		}
	}
	return out
}

func TestCIIntegrationImagePackageKeysFromBuildJob(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	require.Empty(t, itPackageKeyFindings(wf),
		"jobs that name the integration image after integration-image must take APK_INDEX_SUM and APT_REFRESH from its outputs (#3089)")

	// The check must see the publish job, so a rename cannot silence it.
	found := false
	for _, job := range wf.Jobs {
		if job.ID == "publish-integration-image" {
			found = true
		}
	}
	require.True(t, found, "ci.yml has no publish-integration-image job")
}

func TestCIIntegrationImagePackageKeysFindsOldWiring(t *testing.T) {
	const workflow = `name: CI
on: [push]
jobs:
  integration-image:
    runs-on: ubuntu-latest
    steps:
      - run: echo "IT_IMAGE=$(make -s it-image)" >> "$GITHUB_ENV"
  publish-integration-image:
    needs: [integration-image]
    runs-on: ubuntu-latest
    env:
      APK_INDEX_SUM: ${{ needs.integration-image.outputs.apk_index_sum }}
    steps:
      - run: scripts/ci-image-cache.sh pull it
  integration:
    needs: [integration-image]
    runs-on: ubuntu-latest
    env:
      APK_INDEX_SUM: ${{ needs.integration-image.outputs.apk_index_sum }}
      APT_REFRESH: ${{ needs.integration-image.outputs.apt_refresh }}
    steps:
      - run: echo "IT_IMAGE=$(make -s it-image)" >> "$GITHUB_ENV"
  unrelated:
    needs: [integration-image]
    runs-on: ubuntu-latest
    steps:
      - run: echo done
`
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, ".github", "workflows", "ci.yml"), []byte(workflow), 0o644))
	got := itPackageKeyFindings(loadCIWorkflow(t, root, ".github/workflows/ci.yml"))
	require.Equal(t, []string{"publish-integration-image:APT_REFRESH"}, got)
}
