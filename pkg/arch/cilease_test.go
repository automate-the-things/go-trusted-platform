// Copyright (c) 2026 Jeremy Hahn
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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// The integration image is named by its content, `make -s it-image`
// (ci-standard.md §9, #1272): every job and run of one tree on a daemon shares
// the tag, so no job removes it and only scripts/reap-stale-ci-stacks.sh (v5)
// does. A tag is safe from that reaper only while a lease, a created container,
// names its image, and the lease and every re-tag are taken under the daemon's
// image lock, which the reaper's image loop holds too (#1146). The toolchain
// image has no reaper prefix, so its build needs no lease, but it must not run
// between the integration build and that lease. The image job holds its lease
// only across the build and the save: its toolchain work runs after the
// release.
const (
	ciDockerBuild    = "make docker-build"
	ciToolchainBuild = "make docker-build-toolchain"
	ciToolchainRun   = "in-toolchain-image.sh"
	ciLeaseCreate    = `docker create --pull never --name "$IT_LEASE"`
	ciTemplateLease  = `docker create --pull never --name "$lease"`
	ciLeaseRemove    = `docker rm "$IT_LEASE"`
	ciImageRemove    = "docker image rm"
	ciImageRetag     = "docker tag "
	ciNameImage      = "make -s it-image"
	// ciTakeLease, ciImageLock and ciImageUnlock are the calls of the
	// template's lease functions, which each step defines or sources.
	ciTakeLease   = "take_lease"
	ciImageLock   = "image_lock go-trusted-platform-ci-image-lock 600 ||"
	ciImageUnlock = "image_unlock"
	ciDeclareFns  = "declare -f"
)

// ciCoupledBuild matches `make docker-build` itself, which builds the
// integration image and then the toolchain image in one call, so no lease
// can be taken between them.
var ciCoupledBuild = regexp.MustCompile(`make docker-build(\s|$)`)

// ciImageUse matches a use of IT_IMAGE itself, not of IT_IMAGE_ID or
// IT_IMAGE_IDENTITY.
var ciImageUse = regexp.MustCompile(`\$\{?IT_IMAGE\b`)

// ImageLeaseError reports a ci.yml job whose integration image is not held
// by a lease for the job's lifetime, or whose tag another job can remove.
type ImageLeaseError struct {
	File   string
	Line   int
	Job    string
	Reason string
}

func (e *ImageLeaseError) Error() string {
	return fmt.Sprintf("%s:%d: job %s: %s (#1146)", e.File, e.Line, e.Job, e.Reason)
}

// imageLeaseFindings reports, for every job of the workflow:
//   - an IT_IMAGE in the job env, or a step that uses IT_IMAGE before a step
//     names it with `make -s it-image`: a tag that is not the content's own
//     can name another tree's image;
//   - a `make docker-build*` step that does not lease the image after the
//     build, in the same step;
//   - a build that starts before the image an earlier build in the step
//     made is leased, `make docker-build` itself included: the reaper can
//     remove that image while the later build runs;
//   - a lease or a `docker tag` outside the image lock, where the reaper can
//     remove the tag between the job's check and its lease;
//   - a `docker image rm`: the content tag is shared, and only the reaper
//     removes it;
//   - toolchain work (its build or in-toolchain-image.sh) while the job holds
//     a lease, which spans only the build and the save;
//   - a lease that no `if: always()` step removes.
func imageLeaseFindings(wf ciWorkflow) []error {
	var findings []error
	jobs := mappingValue(wf.Doc, "jobs")
	for _, job := range wf.Jobs {
		finding := func(line int, reason string) {
			findings = append(findings, &ImageLeaseError{File: wf.File, Line: line, Job: job.ID, Reason: reason})
		}
		def := mappingValue(jobs, job.ID)
		named := false
		if image := mappingValue(mappingValue(def, "env"), "IT_IMAGE"); image != nil {
			finding(image.Line, "names IT_IMAGE in the job env, not with `make -s it-image` (ci-standard.md §9)")
			named = true
		}
		leased, holding := false, false
		for _, step := range job.Steps {
			if strings.Contains(step.Run, ciNameImage) {
				named = true
			} else if !named && ciImageUse.MatchString(step.Run) {
				finding(step.RunLine, "uses IT_IMAGE before a step names it with `make -s it-image`")
				named = true
			}
			built, locked, inFunction := false, false, false
			lines := strings.Split(step.Run, "\n")
			for i, line := range lines {
				trimmed := strings.TrimSpace(line)
				// The template's function definitions run nothing where
				// they stand; their calls below are what count.
				if strings.HasSuffix(trimmed, "() {") {
					inFunction = true
				}
				if inFunction {
					inFunction = trimmed != "}"
					continue
				}
				if strings.HasPrefix(trimmed, "#") {
					continue
				}
				if holding && (strings.Contains(line, ciToolchainBuild) || strings.Contains(line, ciToolchainRun)) {
					finding(step.RunLine+i, "runs toolchain work while it holds the integration image lease, which spans only the build and the save")
				}
				switch {
				case ciCoupledBuild.MatchString(line):
					finding(step.RunLine+i, "builds the toolchain image after the integration image in one make call, before a lease can hold it")
					built = true
				case strings.Contains(line, ciDockerBuild):
					if built {
						finding(step.RunLine+i, "starts a build before the image built above it is leased")
					}
					built = built || !strings.Contains(line, ciToolchainBuild)
				case strings.Contains(line, ciLeaseCreate), strings.Contains(line, ciTemplateLease),
					strings.Contains(line, ciTakeLease) && !strings.Contains(line, ciDeclareFns):
					if !locked {
						finding(step.RunLine+i, "takes the lease outside the image lock, where the reaper can remove the tag first")
					}
					leased, holding, built = true, true, false
				case strings.HasPrefix(trimmed, ciImageLock):
					locked = true
				case trimmed == ciImageUnlock:
					// An unlock right before an early exit ends only that
					// branch; the lines below it still run under the lock.
					locked = i+1 < len(lines) && strings.TrimSpace(lines[i+1]) == "exit 0"
				case strings.Contains(line, ciImageRetag) && !locked:
					finding(step.RunLine+i, "re-tags the image outside the image lock, where the reaper can remove the tag first")
				case strings.Contains(line, ciLeaseRemove):
					holding = false
				case strings.Contains(line, ciImageRemove):
					finding(step.RunLine+i, "removes an image tag, which every job and run of its tree shares; only the reaper removes it")
				}
			}
			if built {
				finding(step.RunLine, "builds an image it does not lease after the build in the same step")
			}
		}
		if leased && !leaseRemovedAlways(def) && !distributionLease(job) {
			finding(job.Line, "leases an image and no `if: always()` step removes the lease")
		}
	}
	return findings
}

// ciDistLeaseName is the name the integration-distribute job's lease carries
// (#3133): the lease holds the distributed image on its daemon for the legs
// after the job ends, so no step of the job removes it; the reaper does once
// it is stale.
const ciDistLeaseName = `go-trusted-platform-ci-lease-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-dist$DIST_SLOT-`

// distributionLease reports whether the job is the distribution job, whose
// lease outlives it for the legs.
func distributionLease(job ciJob) bool {
	if job.ID != ciDistJob {
		return false
	}
	for _, step := range job.Steps {
		if strings.Contains(step.Run, ciDistLeaseName) {
			return true
		}
	}
	return false
}

// leaseRemovedAlways reports whether a step of the job definition removes
// the lease under `if: always()`, so a failed or cancelled job releases it.
func leaseRemovedAlways(def *yaml.Node) bool {
	steps := mappingValue(def, "steps")
	if steps == nil {
		return false
	}
	for _, step := range steps.Content {
		cond, run := mappingValue(step, "if"), mappingValue(step, "run")
		if cond != nil && run != nil && strings.Contains(cond.Value, "always()") && strings.Contains(run.Value, ciLeaseRemove) {
			return true
		}
	}
	return false
}

func TestCIImagesAreLeasedForTheJobsLifetime(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	for _, finding := range imageLeaseFindings(wf) {
		t.Error(finding)
	}
}

func TestImageLeaseFindingsRejectUnleasedAndUnlockedImages(t *testing.T) {
	const workflow = `name: CI
on:
  push:
jobs:
  image:
    runs-on: bigdisk
    env:
      IT_IMAGE: ci-it:${{ github.run_id }}
    steps:
      - name: Build
        run: |
          make docker-build-integration IT_IMAGE="$IT_IMAGE"
      - name: Tear down
        if: always()
        run: docker image rm "$IT_IMAGE"
  legs:
    runs-on: bigdisk
    steps:
      - name: Lease
        run: |
          docker create --pull never --name "$IT_LEASE" "$IT_IMAGE_ID" true
          docker tag "$IT_IMAGE_ID" "$IT_IMAGE"
      - name: Name
        run: echo "IT_IMAGE=$(make -s it-image)" >> "$GITHUB_ENV"
      - name: Tear down
        run: docker rm "$IT_LEASE"
  sound:
    runs-on: bigdisk
    strategy:
      matrix:
        leg: [1, 2]
    steps:
      - name: Name
        run: echo "IT_IMAGE=$(make -s it-image)" >> "$GITHUB_ENV"
      - name: Lease
        run: |
          image_lock() {
            docker create --pull never --name "$lock" "$lock:base" true && return 0
          }
          take_lease() {
            docker create --pull never --name "$lease" "$id" true || return 1
          }
          image_lock go-trusted-platform-ci-image-lock 600 || exit 1
          if ! take_lease; then
            image_unlock
            make docker-build-it IT_IMAGE="$IT_IMAGE" BUILDX_CLIENT_LOAD=1
            image_lock go-trusted-platform-ci-image-lock 600 || exit 1
            take_lease || exit 1
          fi
          docker tag "$IT_LEASE_ID" "$IT_IMAGE"
          image_unlock
      - name: Tear down
        if: always()
        run: docker rm "$IT_LEASE"
  coupled:
    runs-on: bigdisk
    steps:
      - name: Name
        run: echo "IT_IMAGE=$(make -s it-image)" >> "$GITHUB_ENV"
      - name: Build
        run: |
          make docker-build IT_IMAGE="$IT_IMAGE"
          image_lock go-trusted-platform-ci-image-lock 600 || exit 1
          take_lease
      - name: Tear down
        if: always()
        run: docker rm "$IT_LEASE"
  interleaved:
    runs-on: bigdisk
    steps:
      - name: Name
        run: echo "IT_IMAGE=$(make -s it-image)" >> "$GITHUB_ENV"
      - name: Build
        run: |
          make docker-build-integration IT_IMAGE="$IT_IMAGE"
          make docker-build-toolchain
          image_lock go-trusted-platform-ci-image-lock 600 || exit 1
          take_lease
      - name: Tear down
        if: always()
        run: docker rm "$IT_LEASE"
  held:
    runs-on: bigdisk
    steps:
      - name: Name
        run: echo "IT_IMAGE=$(make -s it-image)" >> "$GITHUB_ENV"
      - name: Build
        run: |
          make docker-build-integration IT_IMAGE="$IT_IMAGE"
          image_lock go-trusted-platform-ci-image-lock 600 || exit 1
          take_lease
          image_unlock
      - name: Build the toolchain image
        run: make docker-build-toolchain
      - name: Lint
        run: scripts/in-toolchain-image.sh "$TOOLCHAIN_IMAGE" make lint
      - name: Tear down
        if: always()
        run: docker rm "$IT_LEASE"
  released:
    runs-on: bigdisk
    steps:
      - name: Name
        run: echo "IT_IMAGE=$(make -s it-image)" >> "$GITHUB_ENV"
      - name: Build
        run: |
          make docker-build-integration IT_IMAGE="$IT_IMAGE"
          image_lock go-trusted-platform-ci-image-lock 600 || exit 1
          take_lease
          image_unlock
      - name: Release the lease
        if: always()
        run: docker rm "$IT_LEASE"
      - name: Build the toolchain image
        run: make docker-build-toolchain
      - name: Lint
        run: scripts/in-toolchain-image.sh "$TOOLCHAIN_IMAGE" make lint
  unnamed:
    runs-on: bigdisk
    steps:
      - name: Soak
        run: make integration-test IT_IMAGE="$IT_IMAGE"
      - name: Name
        run: echo "IT_IMAGE=$(make -s it-image)" >> "$GITHUB_ENV"
`
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, ".github", "workflows", "ci.yml"), []byte(workflow), 0o644))

	findings := imageLeaseFindings(loadCIWorkflow(t, root, ".github/workflows/ci.yml"))
	var got []string
	for _, finding := range findings {
		var ile *ImageLeaseError
		require.ErrorAs(t, finding, &ile)
		got = append(got, fmt.Sprintf("%s:%d", ile.Job, ile.Line))
	}
	require.Equal(t, []string{
		"image:8", "image:12", "image:15",
		"legs:21", "legs:21", "legs:22", "legs:16",
		"coupled:62", "interleaved:76", "held:94", "held:96", "unnamed:122",
	}, got)
	require.Contains(t, findings[0].Error(), ".github/workflows/ci.yml:8: job image: names IT_IMAGE in the job env")
	require.Contains(t, findings[1].Error(), "ci.yml:12: job image: builds an image it does not lease")
	require.Contains(t, findings[2].Error(), "ci.yml:15: job image: removes an image tag")
	require.Contains(t, findings[3].Error(), "ci.yml:21: job legs: uses IT_IMAGE before a step names it")
	require.Contains(t, findings[4].Error(), "ci.yml:21: job legs: takes the lease outside the image lock")
	require.Contains(t, findings[5].Error(), "ci.yml:22: job legs: re-tags the image outside the image lock")
	require.Contains(t, findings[6].Error(), "ci.yml:16: job legs: leases an image and no `if: always()` step removes the lease")
	require.Contains(t, findings[7].Error(), "ci.yml:62: job coupled: builds the toolchain image after the integration image in one make call")
	require.Contains(t, findings[8].Error(), "ci.yml:76: job interleaved: starts a build before the image built above it is leased")
	require.Contains(t, findings[9].Error(), "ci.yml:94: job held: runs toolchain work while it holds the integration image lease")
	require.Contains(t, findings[10].Error(), "ci.yml:96: job held: runs toolchain work")
	require.Contains(t, findings[11].Error(), "ci.yml:122: job unnamed: uses IT_IMAGE before a step names it")
}

// A leg on another runner's daemon loads the image job's `docker save`. The
// load keeps the image but not its id, which is the config digest on the
// classic image store and the manifest digest on the containerd store (run
// 70938), so the leg leases what the load restored and compares the image
// job's identity, a hash of the layers' diff ids, which every store keeps.
// Its fallback build skips the warm build cache that took a leg past its
// timeout.
const (
	ciArtifactLoad    = "docker load -i"
	ciImageIDLease    = ciLeaseCreate + ` --label "ci.run-image=$IT_IMAGE" "$IT_IMAGE_ID"`
	ciLayerIdentity   = `docker image inspect -f '{{json .RootFS.Layers}}'`
	ciIdentityCompare = `= "$IT_IMAGE_IDENTITY" ]`
	ciIdentityOutput  = "image_identity=$("

	reasonImageIDLease      = "leases the image job's daemon-local IT_IMAGE_ID after the load; another image store gives the loaded image another id"
	reasonNoLayerCompare    = "does not compare the loaded image's layer identity with IT_IMAGE_IDENTITY"
	reasonIdentityNotLayers = "computes image_identity from something other than the layers' diff ids, which only those keep across image stores"
	reasonLegBuild          = "builds the integration image in a leg; the integration-image job is the run's only image build and a leg without its image fails closed (#2995)"
	// ciLegFailClosed ends the Load step's error for a leg left with no
	// image: the leg exits 1 after it and builds nothing (#2995).
	ciLegFailClosed = `and a leg never builds the image (#2995)"`
)

// legLoadFindings reports each way a workflow's artifact load or the
// identity it compares depends on the image store.
func legLoadFindings(wf ciWorkflow) []error {
	var findings []error
	for _, job := range wf.Jobs {
		finding := func(line int, reason string) {
			findings = append(findings, &ImageLeaseError{File: wf.File, Line: line, Job: job.ID, Reason: reason})
		}
		for _, step := range job.Steps {
			loads := strings.Contains(step.Run, ciArtifactLoad)
			for i, line := range strings.Split(step.Run, "\n") {
				switch {
				case strings.Contains(line, ciIdentityOutput) && !strings.Contains(line, ciLayerIdentity):
					finding(step.RunLine+i, reasonIdentityNotLayers)
				case loads && strings.Contains(line, ciImageIDLease):
					finding(step.RunLine+i, reasonImageIDLease)
				case job.ID == ciLegJob && strings.Contains(line, dockerBuildIt):
					// #2995: no step of a leg builds the image, whether
					// or not it loads one; the integration-image job is
					// the run's one image build.
					finding(step.RunLine+i, reasonLegBuild)
				}
			}
			if loads && (!strings.Contains(step.Run, ciLayerIdentity) || !strings.Contains(step.Run, ciIdentityCompare)) {
				finding(step.RunLine, reasonNoLayerCompare)
			}
		}
	}
	return findings
}

func TestCILegsLeaseTheImageTheirLoadRestored(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	for _, finding := range legLoadFindings(wf) {
		t.Error(finding)
	}
}

func TestLegLoadFindingsRejectStoreDependentLoads(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ciWorkflowFile))
	require.NoError(t, err)
	workflow := string(data)

	cases := []struct {
		name, old, new, reason string
	}{
		{
			name:   "lease by the image job's id",
			old:    `"$IT_LEASE" --label "ci.run-image=$IT_IMAGE" "$loaded_id"`,
			new:    `"$IT_LEASE" --label "ci.run-image=$IT_IMAGE" "$IT_IMAGE_ID"`,
			reason: reasonImageIDLease,
		},
		{
			name:   "compare the daemon-local id",
			old:    `[ "$loaded_identity" = "$IT_IMAGE_IDENTITY" ]`,
			new:    `[ "$loaded_id" = "$IT_IMAGE_ID" ]`,
			reason: reasonNoLayerCompare,
		},
		{
			name:   "hash the loaded image's id",
			old:    `'{{json .RootFS.Layers}}' "$loaded_id"`,
			new:    `'{{.Id}}' "$loaded_id"`,
			reason: reasonNoLayerCompare,
		},
		{
			name:   "image job publishes its id as the identity",
			old:    `'{{json .RootFS.Layers}}' "$image_id"`,
			new:    `'{{.Id}}' "$image_id"`,
			reason: reasonIdentityNotLayers,
		},
		{
			// #2995: a leg whose load left no image fails closed; a
			// per-leg build in its place, cold cache or not, is a finding.
			name:   "a leg builds the image",
			old:    ciLegFailClosed,
			new:    ciLegFailClosed + "\n            make docker-build-it IT_IMAGE=\"$IT_IMAGE\" BUILDX_CLIENT_LOAD=1 IT_WARM_CACHE=0",
			reason: reasonLegBuild,
		},
		{
			// A build in a leg step that loads nothing is a finding too.
			name:   "another leg step builds the image",
			old:    `rebuilt unverified (rulings 862, 876)"`,
			new:    `rebuilt unverified (rulings 862, 876)"` + "\n          make docker-build-it IT_IMAGE=\"$IT_IMAGE\" IT_WARM_CACHE=0",
			reason: reasonLegBuild,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, 1, strings.Count(workflow, tc.old), "the workflow no longer carries %q", tc.old)
			mutated := strings.Replace(workflow, tc.old, tc.new, 1)
			wf, err := parseCIWorkflow(ciWorkflowFile, []byte(mutated))
			require.NoError(t, err)

			findings := legLoadFindings(wf)
			require.Len(t, findings, 1)
			var lease *ImageLeaseError
			require.ErrorAs(t, findings[0], &lease)
			require.Equal(t, tc.reason, lease.Reason)
		})
	}
}

// On a self-hosted runner the integration image goes through the
// LAN registry the Actions secret CI_IMAGE_REGISTRY names, not a 3.4 GB
// GitHub artifact each leg downloads over the uplink. The artifact path stays
// for GitHub-hosted runners, which receive no secret value (the read is
// guarded), and for a runner with the secret unset.
const (
	ciImageJob = "integration-image"
	ciLegJob   = "integration"
	// ciDistJob pulls the image onto the legs' daemons before the legs
	// start (#3133); a leg pulls only where no distribution slot reached.
	ciDistJob         = "integration-distribute"
	ciRegistryEnv     = "IT_REGISTRY"
	ciRegistryValue   = "${{ runner.environment != 'github-hosted' && secrets.CI_IMAGE_REGISTRY || '' }}"
	ciImageNoRegistry = "env.IT_REGISTRY == ''"
	// ciImageUploadGuard is the GitHub upload's guard: no registry, or a run
	// publish-integration-image follows (#4043).
	ciImageMainRef     = "github.ref == 'refs/heads/main'"
	ciImageMainEvent   = "(github.event_name == 'push' || github.event_name == 'workflow_dispatch')"
	ciImageUploadIf    = "if: github.server_url == 'https://github.com' && steps.save.outcome == 'success'"
	ciImageUploadGuard = " && (" + ciImageNoRegistry + " || (" + ciImageMainRef + " && " + ciImageMainEvent + "))"
	ciImageRegistry    = "env.IT_REGISTRY != ''"
	ciLegNoRegistry    = "needs.integration-image.outputs.image_tag == ''"
	ciLegRegistry      = "needs.integration-image.outputs.image_tag != ''"
	ciLegNotLeased     = "steps.lease.outputs.leased != 'true'"
	ciUploadArtifact   = "actions/upload-artifact"
	ciDownloadArtfct   = "actions/download-artifact"
	ciKeysArtifact     = "ci-it-keys"

	reasonRegistryUnguarded  = "sets IT_REGISTRY to something other than the CI_IMAGE_REGISTRY secret on a self-hosted runner only"
	reasonUploadWithRegistry = "uploads the image artifact beside the LAN registry on a run publish-integration-image does not follow"
	reasonNoPublishArtifact  = "leaves publish-integration-image without the image artifact on a main push whose image went through the LAN registry"
	reasonDownloadWithRef    = "downloads the image artifact even when the image job pushed it to the LAN registry"
	reasonNoRegistryPush     = "has no push step to the LAN registry guarded by IT_REGISTRY, or no image_tag output from it"
	reasonPullNotGuarded     = "pulls from the LAN registry without the lease step first and an image_tag to pull"
	reasonPullNoLayerCompare = "does not compare the pulled image's layer identity with IT_IMAGE_IDENTITY"
	reasonNoRegistryPull     = "has no step that pulls the image job's image_tag from the LAN registry"
	reasonLegPulls           = "pulls the image in a leg before finding the distributed reference missing; the integration-distribute job pulls it before the legs start (#3133)"
	reasonPullRemovesRef     = "removes the registry reference another leg on the same daemon may still re-tag from"
	reasonPullRetagExits     = "re-tags the registry reference without a fallback, so a failed tag fails the leg"
	reasonPullExitHoldsLock  = "exits after image_lock without image_unlock, so the other legs on the daemon wait on a held lock"
	reasonTagCarriesRegistry = "puts the registry host in the image_tag job output, which GitHub Actions drops as masked"
	reasonLegNoRegistry      = "pulls without prefixing the image path with the guarded CI_IMAGE_REGISTRY secret"
	reasonLegNoImageTag      = "pulls without IT_IMAGE_TAG bound to the image job's image_tag output"

	// The push outputs the bare tag, and the leg rebuilds the reference from
	// the guarded secret.
	ciImageTagOutput   = "echo \"image_tag=${IT_LEASE_ID#sha256:}\""
	ciLegRegistryRef   = "IT_IMAGE_REF=\"$IT_REGISTRY/go-trusted-platform/it-image:$IT_IMAGE_TAG\""
	ciLegRegistryValue = "${{ runner.environment != 'github-hosted' && secrets.CI_IMAGE_REGISTRY || '' }}"
	ciLegImageTagValue = "${{ needs.integration-image.outputs.image_tag }}"

	// ciPullRemoveRef is the removal of the shared registry reference; a
	// leg that already pulled it and waits on the image lock re-tags from it.
	ciPullRemoveRef = `docker rmi "$IT_IMAGE_REF"`
	// ciPullRetagGuard re-tags under a guard whose else warns and leases
	// nothing: the distribution did not finish on that daemon (#3133).
	ciPullRetagGuard = `if ! docker tag "$IT_IMAGE_REF" "$IT_IMAGE"; then`
	ciPullRetagWarn  = "::warning::re-tagging $IT_IMAGE_REF as $IT_IMAGE failed;"
)

// ciRawStep is a workflow step as the registry check reads it.
type ciRawStep struct {
	ID   string            `yaml:"id"`
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	Env  map[string]string `yaml:"env"`
	With map[string]string `yaml:"with"`
	Line int               `yaml:"-"`
}

func ciRawJob(t *testing.T, wf ciWorkflow, id string) (*yaml.Node, []ciRawStep) {
	t.Helper()
	job := mappingValue(mappingValue(wf.Doc, "jobs"), id)
	require.NotNil(t, job, "%s has no job %s", wf.File, id)
	steps := mappingValue(job, "steps")
	require.NotNil(t, steps, "job %s has no steps", id)
	var raw []ciRawStep
	for _, node := range steps.Content {
		var step ciRawStep
		require.NoError(t, node.Decode(&step))
		step.Line = node.Line
		raw = append(raw, step)
	}
	return job, raw
}

func ciScalar(node *yaml.Node, keys ...string) string {
	for _, key := range keys {
		node = mappingValue(node, key)
	}
	if node == nil {
		return ""
	}
	return node.Value
}

// TestCIImageJobOutputsHoldNoRegistry holds Codex P1 on #2311: GitHub Actions
// drops a job output that holds a masked value, and the LAN registry address
// is masked, so the image job exports only the image tag and each leg
// rebuilds the registry reference from the guarded Actions secret
// CI_IMAGE_REGISTRY after its own mask step.
func TestCIImageJobOutputsHoldNoRegistry(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)

	imageJob, imageSteps := ciRawJob(t, wf, ciImageJob)
	require.Nil(t, mappingValue(mappingValue(imageJob, "outputs"), "image_ref"),
		"job %s exports image_ref, a value holding the masked registry that GitHub Actions drops", ciImageJob)
	pushed := false
	for _, step := range imageSteps {
		if step.ID != "push" {
			continue
		}
		pushed = true
		for _, line := range strings.Split(step.Run, "\n") {
			if !strings.Contains(line, "GITHUB_OUTPUT") {
				continue
			}
			require.NotContains(t, line, "image_ref=", "the push step writes image_ref to GITHUB_OUTPUT")
			require.NotContains(t, line, "$IT_REGISTRY", "the push step writes the registry to GITHUB_OUTPUT")
			require.NotContains(t, line, "${IT_REGISTRY", "the push step writes the registry to GITHUB_OUTPUT")
			require.NotContains(t, line, "$ref", "the push step writes the registry reference to GITHUB_OUTPUT")
			require.NotContains(t, line, "${ref", "the push step writes the registry reference to GITHUB_OUTPUT")
		}
	}
	require.True(t, pushed, "job %s has no step with id push", ciImageJob)

	// #3133: the distribution job pulls, and the legs lease what it
	// distributed; both read the registry.
	for _, j := range []struct{ id, step string }{
		{ciDistJob, "Distribute the integration image to this runner's daemon"},
		{ciLegJob, "Lease the distributed integration image"},
	} {
		_, legSteps := ciRawJob(t, wf, j.id)
		ciLegJob := j.id
		mask, pull := -1, -1
		for i, step := range legSteps {
			switch step.Name {
			case "Mask the LAN addresses":
				mask = i
				require.Equal(t, "scripts/ci-mask-lan.sh", strings.TrimSpace(step.Run),
					"the mask step of job %s does not run scripts/ci-mask-lan.sh", ciLegJob)
				require.Equal(t, ciRegistryValue, step.Env["CI_IMAGE_REGISTRY"],
					"the mask step of job %s does not read the guarded secret CI_IMAGE_REGISTRY", ciLegJob)
				require.Empty(t, step.Env["VARS_CI_IMAGE_REGISTRY"],
					"the mask step of job %s still reads the registry from vars", ciLegJob)
			case j.step:
				pull = i
				require.Equal(t, ciRegistryValue, step.Env["IT_REGISTRY"],
					"the pull step does not take IT_REGISTRY from the guarded secret CI_IMAGE_REGISTRY")
				require.Equal(t, "${{ needs.integration-image.outputs.image_tag }}", step.Env["IT_IMAGE_TAG"],
					"the pull step does not take IT_IMAGE_TAG from the image job's image_tag")
			}
		}
		require.NotEqual(t, -1, mask, "job %s has no step \"Mask the LAN addresses\"", ciLegJob)
		require.NotEqual(t, -1, pull, "job %s has no step %q", ciLegJob, j.step)
		require.Less(t, mask, pull, "job %s masks the LAN registry after its pull step", ciLegJob)
	}
}

// #2311 Codex P1 (ci-template v1.53): Actions prints a step's env in its log
// header before the run body, so a registry a step reads from `vars` is in
// the log in plaintext before any add-mask runs. ci.yml reads the LAN
// registry only from the guarded Actions secret CI_IMAGE_REGISTRY, which the
// runner masks itself, and no step masks a `vars` value in a VARS_* loop.
func TestCIWorkflowReadsNoRegistryVariable(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ciWorkflowFile))
	require.NoError(t, err)
	varsRegistry := regexp.MustCompile(`vars\.[A-Za-z0-9_]*REGISTRY\b`)
	for i, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		require.False(t, varsRegistry.MatchString(line),
			"%s:%d reads a registry from vars, which Actions prints in the step's log header: %s",
			ciWorkflowFile, i+1, strings.TrimSpace(line))
		// The forge credential masks loop over GIT_CONFIG_* with
		// "::add-mask::$val" too and stay; the loop this rejects is the one
		// over VARS_* copies of repository variables.
		require.NotContains(t, line, "VARS_",
			"%s:%d masks a vars value in a loop; read the registry from the guarded secret instead",
			ciWorkflowFile, i+1)
	}
}

// ciRun is a run of the image job as the `if:` of its save and upload steps
// reads it: the values of the contexts those conditions name.
type ciRun map[string]string

// newCIRun is a full-tier run whose earlier steps succeeded and which found no
// published image; registry is empty where the runner receives none.
func newCIRun(server, ref, event, registry string) ciRun {
	return ciRun{
		"github.server_url":  server,
		"github.ref":         ref,
		"github.event_name":  event,
		"env.IT_REGISTRY":    registry,
		"env.IT_PUBLISHED":   "",
		"env.CI_FULL_TIER":   "true",
		"steps.save.outcome": "success",
	}
}

const (
	ciGitHubServer = "https://github.com"
	ciMainRef      = "refs/heads/main"
	ciLANRegistry  = "registry.invalid:5000"
)

// published reports whether publish-integration-image follows the run.
func (r ciRun) published() bool {
	return r["github.server_url"] == ciGitHubServer && r["github.ref"] == ciMainRef &&
		(r["github.event_name"] == "push" || r["github.event_name"] == "workflow_dispatch")
}

// ciRegistryRuns is every kind of run whose image went through the LAN
// registry: each event on main and on another ref, on both servers.
func ciRegistryRuns() []ciRun {
	var runs []ciRun
	for _, server := range []string{ciGitHubServer, "https://forge.invalid"} {
		for _, ref := range []string{ciMainRef, "refs/heads/other"} {
			for _, event := range []string{"push", "workflow_dispatch", "pull_request", "merge_group", "schedule"} {
				runs = append(runs, newCIRun(server, ref, event, ciLANRegistry))
			}
		}
	}
	return runs
}

var errCICondition = errors.New("unsupported step condition")

// runs evaluates a step's `if:` for the run. The operators, their precedence
// and the parentheses of these conditions are Go's, so Go's parser reads them
// once the string quotes are swapped. A context the run does not hold is an
// error, so a new one cannot pass unread.
func (r ciRun) runs(cond string) (bool, error) {
	cond = strings.TrimSpace(cond)
	if inner, ok := strings.CutPrefix(cond, "${{"); ok {
		cond = strings.TrimSpace(strings.TrimSuffix(inner, "}}"))
	}
	if cond == "" {
		return true, nil
	}
	expr, err := parser.ParseExpr(strings.ReplaceAll(cond, "'", `"`))
	if err != nil {
		return false, fmt.Errorf("%w %q: %w", errCICondition, cond, err)
	}
	return r.truth(expr)
}

func (r ciRun) truth(expr ast.Expr) (bool, error) {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return r.truth(e.X)
	case *ast.BinaryExpr:
		if e.Op == token.EQL || e.Op == token.NEQ {
			x, errX := r.value(e.X)
			y, errY := r.value(e.Y)
			return (x == y) == (e.Op == token.EQL), errors.Join(errX, errY)
		}
		x, errX := r.truth(e.X)
		y, errY := r.truth(e.Y)
		err := errors.Join(errX, errY)
		switch e.Op {
		case token.LAND:
			return x && y, err
		case token.LOR:
			return x || y, err
		}
	}
	return false, fmt.Errorf("%w: operator or term %T", errCICondition, expr)
}

func (r ciRun) value(expr ast.Expr) (string, error) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			return strconv.Unquote(e.Value)
		}
	case *ast.SelectorExpr:
		name := e.Sel.Name
		x := e.X
		for {
			sel, ok := x.(*ast.SelectorExpr)
			if !ok {
				break
			}
			name, x = sel.Sel.Name+"."+name, sel.X
		}
		if root, ok := x.(*ast.Ident); ok {
			if value, held := r[root.Name+"."+name]; held {
				return value, nil
			}
			return "", fmt.Errorf("%w: unknown context %s.%s", errCICondition, root.Name, name)
		}
	}
	return "", fmt.Errorf("%w: value %T", errCICondition, expr)
}

// isImageUpload reports an upload of the image itself. #3146: ci-it-keys is
// the image's package keys for release.yml, a few bytes, not the image: it is
// uploaded on main on every runner.
func isImageUpload(step ciRawStep) bool {
	return strings.Contains(step.Uses, ciUploadArtifact) && step.With["name"] != ciKeysArtifact
}

// uploadsBesideRegistry reports whether the step runs with the LAN registry
// set on any run publish-integration-image does not follow.
func uploadsBesideRegistry(t *testing.T, step ciRawStep) bool {
	t.Helper()
	for _, run := range ciRegistryRuns() {
		runs, err := run.runs(step.If)
		require.NoError(t, err, "%s", step.Name)
		if runs && !run.published() {
			return true
		}
	}
	return false
}

// publishArtifactFindings holds #4043: publish-integration-image runs only
// with the image job's artifact, so the step that sets that output and an
// upload both run on every run it follows, with the LAN registry set as
// without it. Without them the run is green and main's image is missing.
func publishArtifactFindings(t *testing.T, wf ciWorkflow) []error {
	t.Helper()
	imageJob, steps := ciRawJob(t, wf, ciImageJob)
	artifact := ciScalar(imageJob, "outputs", "artifact")
	saveLine, uploadLine := imageJob.Line, imageJob.Line
	saved, uploaded := true, true
	for _, event := range []string{"push", "workflow_dispatch"} {
		for _, registry := range []string{"", ciLANRegistry} {
			run := newCIRun(ciGitHubServer, ciMainRef, event, registry)
			saves, uploads := false, false
			for _, step := range steps {
				isSave := step.ID != "" && artifact == "${{ steps."+step.ID+".outputs.artifact }}"
				if !isSave && !isImageUpload(step) {
					continue
				}
				runs, err := run.runs(step.If)
				require.NoError(t, err, "%s", step.Name)
				if isSave {
					saveLine, saves = step.Line, saves || runs
				} else {
					uploadLine, uploads = step.Line, uploads || runs
				}
			}
			saved, uploaded = saved && saves, uploaded && uploads
		}
	}
	var findings []error
	if !saved {
		findings = append(findings, &ImageLeaseError{File: wf.File, Line: saveLine, Job: ciImageJob, Reason: reasonNoPublishArtifact})
	}
	if !uploaded {
		findings = append(findings, &ImageLeaseError{File: wf.File, Line: uploadLine, Job: ciImageJob, Reason: reasonNoPublishArtifact})
	}
	return findings
}

func registryPathFindings(t *testing.T, wf ciWorkflow) []error {
	var findings []error
	finding := func(job string, line int, reason string) {
		findings = append(findings, &ImageLeaseError{File: wf.File, Line: line, Job: job, Reason: reason})
	}

	imageJob, imageSteps := ciRawJob(t, wf, ciImageJob)
	// A job's env has no runner context, so a step selects IT_REGISTRY from
	// its own env and hands it to the later steps through GITHUB_ENV.
	selected, pushed := false, false
	for _, step := range imageSteps {
		if step.Env[ciRegistryEnv] == ciRegistryValue && strings.Contains(step.Run, ciRegistryEnv+"=$"+ciRegistryEnv) &&
			strings.Contains(step.Run, "$GITHUB_ENV") {
			selected = true
		}
	}
	if !selected {
		finding(ciImageJob, imageJob.Line, reasonRegistryUnguarded)
	}
	for _, step := range imageSteps {
		if isImageUpload(step) && uploadsBesideRegistry(t, step) {
			finding(ciImageJob, step.Line, reasonUploadWithRegistry)
		}
		if strings.Contains(step.Run, "docker push") && strings.Contains(step.If, ciImageRegistry) && step.ID != "" &&
			ciScalar(imageJob, "outputs", "image_tag") == "${{ steps."+step.ID+".outputs.image_tag }}" {
			pushed = true
			if !strings.Contains(step.Run, ciImageTagOutput) {
				finding(ciImageJob, step.Line, reasonTagCarriesRegistry)
			}
		}
	}
	if !pushed {
		finding(ciImageJob, imageJob.Line, reasonNoRegistryPush)
	}

	_, legSteps := ciRawJob(t, wf, ciLegJob)
	for _, step := range legSteps {
		if strings.Contains(step.Uses, ciDownloadArtfct) && !strings.Contains(step.If, ciLegNoRegistry) {
			finding(ciLegJob, step.Line, reasonDownloadWithRef)
		}
		if pull := strings.Index(step.Run, "docker pull"); pull >= 0 {
			if miss := strings.Index(step.Run, ciLegRefMissing); miss < 0 || miss > pull {
				finding(ciLegJob, step.Line, reasonLegPulls)
			}
		}
	}

	// #3133: the distribution job pulls the image onto each legs' daemon.
	distJob, distSteps := ciRawJob(t, wf, ciDistJob)
	leaseAt, pulled := -1, false
	for i, step := range distSteps {
		if step.ID == "lease" {
			leaseAt = i
		}
		if !strings.Contains(step.Run, "docker pull") {
			continue
		}
		pulled = true
		if leaseAt < 0 || !strings.Contains(step.If, ciLegNotLeased) || !strings.Contains(step.If, ciLegRegistry) {
			finding(ciDistJob, step.Line, reasonPullNotGuarded)
		}
		if !strings.Contains(step.Run, ciLayerIdentity) || !strings.Contains(step.Run, ciIdentityCompare) {
			finding(ciDistJob, step.Line, reasonPullNoLayerCompare)
		}
		if step.Env[ciRegistryEnv] != ciLegRegistryValue || !strings.Contains(step.Run, ciLegRegistryRef) {
			finding(ciDistJob, step.Line, reasonLegNoRegistry)
		}
		if step.Env["IT_IMAGE_TAG"] != ciLegImageTagValue {
			finding(ciDistJob, step.Line, reasonLegNoImageTag)
		}
		if strings.Contains(step.Run, ciPullRemoveRef) {
			finding(ciDistJob, step.Line, reasonPullRemovesRef)
		}
		if !strings.Contains(step.Run, ciPullRetagGuard) || !strings.Contains(step.Run, ciPullRetagWarn) {
			finding(ciDistJob, step.Line, reasonPullRetagExits)
		}
		// Every early exit once the lock is held releases it in the same branch.
		locked, prev := false, ""
		for _, line := range strings.Split(step.Run, "\n") {
			line = strings.TrimSpace(line)
			// image_lock "<name>" takes a named lock, such as the pull lock.
			if strings.HasPrefix(line, ciImageLock) || strings.HasPrefix(line, `image_lock "`) {
				locked = true
			}
			if locked && line == "exit 0" && prev != ciImageUnlock {
				finding(ciDistJob, step.Line, reasonPullExitHoldsLock)
				break
			}
			prev = line
		}
	}
	if !pulled {
		finding(ciDistJob, distJob.Line, reasonNoRegistryPull)
	}
	return findings
}

func TestCIIntegrationImageUsesTheLANRegistryOnSelfHostedRunners(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	for _, finding := range registryPathFindings(t, wf) {
		t.Error(finding)
	}
}

// ciDistUnfinished ends the distribution job's warnings.
const ciDistUnfinished = " this daemon's distribution did not finish; a leg placed on it pulls the image itself"

// ciJobSpan is the byte span of the job id's text in the workflow: from its
// key line to the next top-level line of the jobs map.
func ciJobSpan(t *testing.T, workflow, id string) (int, int) {
	t.Helper()
	start := strings.Index(workflow, "\n  "+id+":\n")
	require.GreaterOrEqual(t, start, 0, "the workflow has no job %s", id)
	start++
	end := start
	for {
		next := strings.Index(workflow[end:], "\n  ")
		if next < 0 || end+next+3 >= len(workflow) {
			return start, len(workflow)
		}
		end += next + 1
		if c := workflow[end+2]; c != ' ' && c != '\n' {
			return start, end
		}
	}
}

func TestRegistryPathFindingsRejectArtifactsBesideTheRegistry(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ciWorkflowFile))
	require.NoError(t, err)
	workflow := string(data)

	// job scopes a mutation to one job's text: the distribution job and the
	// legs share step text (#3133).
	cases := []struct {
		name, old, new, reason, job string
	}{
		{
			name:   "GitHub upload without the registry guard",
			old:    ciImageUploadIf + ciImageUploadGuard,
			new:    ciImageUploadIf,
			reason: reasonUploadWithRegistry,
		},
		{
			name:   "upload beside the registry on every ref",
			old:    ciImageUploadIf + ciImageUploadGuard,
			new:    ciImageUploadIf + " && (" + ciImageNoRegistry + " || " + ciImageMainEvent + ")",
			reason: reasonUploadWithRegistry,
		},
		{
			name:   "upload beside the registry on every event",
			old:    ciImageUploadIf + ciImageUploadGuard,
			new:    ciImageUploadIf + " && (" + ciImageNoRegistry + " || " + ciImageMainRef + ")",
			reason: reasonUploadWithRegistry,
		},
		{
			name:   "upload beside the registry in a merge group",
			old:    ciImageUploadIf + ciImageUploadGuard,
			new:    ciImageUploadIf + ciImageUploadGuard + " || github.event_name == 'merge_group'",
			reason: reasonUploadWithRegistry,
		},
		{
			name: "registry on GitHub-hosted runners too",
			// The image job's select step; the pull step reads the same
			// guarded value and is not this mutation's target.
			old:    ciRegistryEnv + ": " + ciRegistryValue + "\n        run: echo \"" + ciRegistryEnv + "=$" + ciRegistryEnv,
			new:    ciRegistryEnv + ": ${{ secrets.CI_IMAGE_REGISTRY }}\n        run: echo \"" + ciRegistryEnv + "=$" + ciRegistryEnv,
			reason: reasonRegistryUnguarded,
		},
		{
			name:   "image_tag carries the registry",
			old:    ciImageTagOutput,
			new:    `echo "image_tag=$ref"`,
			reason: reasonTagCarriesRegistry,
		},
		{
			name:   "leg pulls the bare path",
			job:    ciDistJob,
			old:    ciLegRegistryRef,
			new:    `IT_IMAGE_REF="go-trusted-platform/it-image:$IT_IMAGE_TAG"`,
			reason: reasonLegNoRegistry,
		},
		{
			name:   "leg pull without the image tag binding",
			job:    ciDistJob,
			old:    "IT_REGISTRY: " + ciLegRegistryValue + "\n          IT_IMAGE_TAG: " + ciLegImageTagValue,
			new:    "IT_REGISTRY: " + ciLegRegistryValue,
			reason: reasonLegNoImageTag,
		},
		{
			name:   "GitHub download beside the registry",
			old:    "if: steps.lease.outputs.leased != 'true' && " + ciLegNoRegistry + " && github.server_url == 'https://github.com'",
			new:    "if: steps.lease.outputs.leased != 'true' && github.server_url == 'https://github.com'",
			reason: reasonDownloadWithRef,
		},
		{
			name:   "pull on a leased leg",
			job:    ciDistJob,
			old:    ciLegNotLeased + " && " + ciLegRegistry + "\n",
			new:    ciLegRegistry + "\n",
			reason: reasonPullNotGuarded,
		},
		{
			name:   "pull compares the daemon-local id",
			job:    ciDistJob,
			old:    `[ "$pulled_identity" = "$IT_IMAGE_IDENTITY" ]`,
			new:    `[ "$pulled_id" = "$IT_IMAGE_ID" ]`,
			reason: reasonPullNoLayerCompare,
		},
		{
			name:   "pull removes the registry reference after re-tagging",
			job:    ciDistJob,
			old:    "          if pulled_id=$(docker image inspect -f '{{.Id}}' \"$IT_IMAGE\") &&\n",
			new:    "          " + ciPullRemoveRef + " >/dev/null 2>&1 || true\n          if pulled_id=$(docker image inspect -f '{{.Id}}' \"$IT_IMAGE\") &&\n",
			reason: reasonPullRemovesRef,
		},
		{
			name:   "pull re-tags without a fallback",
			job:    ciDistJob,
			old:    ciPullRetagGuard,
			new:    "docker tag \"$IT_IMAGE_REF\" \"$IT_IMAGE\"\n          if false; then",
			reason: reasonPullRetagExits,
		},
		{
			name:   "pull exits on a failed re-tag with the lock held",
			job:    ciDistJob,
			old:    ciPullRetagWarn + ciDistUnfinished + "\"\n            " + ciImageUnlock + "\n            exit 0\n",
			new:    ciPullRetagWarn + ciDistUnfinished + "\"\n            exit 0\n",
			reason: reasonPullExitHoldsLock,
		},
		{
			name:   "a leg pulls before finding the distributed image missing",
			job:    ciLegJob,
			old:    "          " + ciLegRefMissing + "\n",
			new:    "          docker pull \"$IT_IMAGE_REF\" || true\n          " + ciLegRefMissing + "\n",
			reason: reasonLegPulls,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			start, end := 0, len(workflow)
			if tc.job != "" {
				start, end = ciJobSpan(t, workflow, tc.job)
			}
			scope := workflow[start:end]
			require.Equal(t, 1, strings.Count(scope, tc.old), "the workflow no longer carries %q", tc.old)
			mutated := workflow[:start] + strings.Replace(scope, tc.old, tc.new, 1) + workflow[end:]
			wf, err := parseCIWorkflow(ciWorkflowFile, []byte(mutated))
			require.NoError(t, err)

			findings := registryPathFindings(t, wf)
			require.Len(t, findings, 1)
			var lease *ImageLeaseError
			require.ErrorAs(t, findings[0], &lease)
			require.Equal(t, tc.reason, lease.Reason)
		})
	}
}

func TestCIPublishJobReceivesTheImageArtifactBesideTheRegistry(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	for _, finding := range publishArtifactFindings(t, wf) {
		t.Error(finding)
	}
}

// TestPublishArtifactFindingsRejectAMainPushWithoutTheArtifact reverts the
// save and the upload to their conditions before #4043, one and both.
func TestPublishArtifactFindingsRejectAMainPushWithoutTheArtifact(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ciWorkflowFile))
	require.NoError(t, err)

	const (
		saveIf    = "if: env.IT_PUBLISHED != '1' && env.CI_FULL_TIER == 'true'"
		saveGuard = " && (" + ciImageNoRegistry + " || (github.server_url == 'https://github.com' && " + ciImageMainRef + " && " + ciImageMainEvent + "))"
	)
	save := []string{saveIf + saveGuard, "if: env.IT_PUBLISHED != '1' && " + ciImageNoRegistry + " && env.CI_FULL_TIER == 'true'"}
	upload := []string{ciImageUploadIf + ciImageUploadGuard, "if: " + ciImageNoRegistry + " && github.server_url == 'https://github.com' && steps.save.outcome == 'success'"}
	noDispatch := []string{upload[0], strings.Replace(upload[0], ciImageMainEvent, "github.event_name == 'push'", 1)}

	for _, tc := range []struct {
		name  string
		edits [][]string
	}{
		{"save skipped with the registry", [][]string{save}},
		{"upload skipped with the registry", [][]string{upload}},
		{"both skipped with the registry", [][]string{save, upload}},
		{"upload skipped on a dispatched run", [][]string{noDispatch}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := string(data)
			for _, edit := range tc.edits {
				require.Equal(t, 1, strings.Count(mutated, edit[0]), "the workflow no longer carries %q", edit[0])
				mutated = strings.Replace(mutated, edit[0], edit[1], 1)
			}
			wf, err := parseCIWorkflow(ciWorkflowFile, []byte(mutated))
			require.NoError(t, err)

			findings := publishArtifactFindings(t, wf)
			require.Len(t, findings, len(tc.edits))
			for _, finding := range findings {
				var lease *ImageLeaseError
				require.ErrorAs(t, finding, &lease)
				require.Equal(t, reasonNoPublishArtifact, lease.Reason)
			}
		})
	}
}

func TestCIRunRejectsAConditionItCannotRead(t *testing.T) {
	run := newCIRun(ciGitHubServer, ciMainRef, "push", ciLANRegistry)
	for _, cond := range []string{
		"env.UNKNOWN == ''",
		"always()",
		"env.IT_REGISTRY",
		"env.IT_REGISTRY == ",
		"env.IT_REGISTRY > ''",
		"env.IT_REGISTRY == 1",
	} {
		_, err := run.runs(cond)
		require.ErrorIs(t, err, errCICondition, "%s", cond)
	}
}

// ImageArchiveError is a ci.yml step that leaves the integration image's
// `docker save` archive where the checkout copy of every toolchain step, or
// a build context, picks it up (#1272).
type ImageArchiveError struct {
	File   string
	Line   int
	Job    string
	Reason string
}

func (e *ImageArchiveError) Error() string {
	return fmt.Sprintf("%s:%d: job %s: %s (#1272)", e.File, e.Line, e.Job, e.Reason)
}

const (
	ciArchive       = "it.tar"
	ciArchiveSave   = `docker save -o "$RUNNER_TEMP/it.tar"`
	ciArchiveRemove = `"$RUNNER_TEMP/it.tar"`
	ciArchiveCopy   = `IN_IMAGE_COPY="$RUNNER_TEMP/it.tar:`
	ciArchiveTrivy  = "trivy image (integration image)"
)

// ciArchiveTemp is a path to the archive under the runner's temp directory.
var ciArchiveTemp = regexp.MustCompile(`(\$\{\{ *runner\.temp *\}\}|\$\{?RUNNER_TEMP\}?)/([\w.-]+/)*it\.tar`)

// imageArchiveFindings lists the steps that name it.tar outside
// $RUNNER_TEMP, give it to a toolchain step other than the trivy image step,
// or save it with no `if: always()` step removing it.
func imageArchiveFindings(wf ciWorkflow) []error {
	var findings []error
	jobs := mappingValue(wf.Doc, "jobs")
	for _, job := range wf.Jobs {
		finding := func(line int, reason string) {
			findings = append(findings, &ImageArchiveError{File: wf.File, Line: line, Job: job.ID, Reason: reason})
		}
		steps := mappingValue(mappingValue(jobs, job.ID), "steps")
		if steps == nil {
			continue
		}
		saved, removed := false, false
		for _, step := range steps.Content {
			var name, run, path string
			if node := mappingValue(step, "name"); node != nil {
				name = node.Value
			}
			if node := mappingValue(step, "run"); node != nil {
				run = node.Value
			}
			if node := mappingValue(mappingValue(step, "with"), "path"); node != nil {
				path = node.Value
			}
			for _, text := range []string{run, path} {
				if strings.Count(text, ciArchive) > len(ciArchiveTemp.FindAllString(text, -1)) {
					finding(step.Line, "names it.tar outside $RUNNER_TEMP, where the checkout copy and the build context pick it up")
				}
			}
			toolchain := strings.Contains(run, ciToolchainRun)
			if toolchain && strings.Contains(run, ciArchive) && name != ciArchiveTrivy {
				finding(step.Line, "gives it.tar to a toolchain step other than "+ciArchiveTrivy)
			}
			if name == ciArchiveTrivy && (!toolchain || !strings.Contains(run, ciArchiveCopy)) {
				finding(step.Line, "runs trivy without IN_IMAGE_COPY of $RUNNER_TEMP/it.tar")
			}
			saved = saved || strings.Contains(run, ciArchiveSave)
			cond := mappingValue(step, "if")
			if cond != nil && strings.Contains(cond.Value, "always()") && strings.Contains(run, "rm -f") && strings.Contains(run, ciArchiveRemove) {
				removed = true
			}
		}
		if saved && !removed {
			finding(job.Line, "saves it.tar and no `if: always()` step removes it")
		}
	}
	return findings
}

// scansWorkflowFile runs the integration image's trivy scan from ci-template
// v1.42: the scan reads an advisory database, so it left
// ci.yml's hermetic gate.
const scansWorkflowFile = ".github/workflows/scans.yml"

// scansArchive is scans.yml's name for the archive. ci-template v1.85
// (#3026) renamed ci.yml's to it.tar, the name publish-integration-image
// loads; scans.yml keeps its own, under the same rules.
const scansArchive = "it-image.tar"

func TestCIKeepsTheImageArchiveOutOfTheCheckout(t *testing.T) {
	root := repoRoot(t)
	for _, file := range []string{ciWorkflowFile, scansWorkflowFile} {
		data, err := os.ReadFile(filepath.Join(root, file))
		require.NoError(t, err)
		if file == scansWorkflowFile {
			data = []byte(strings.ReplaceAll(string(data), scansArchive, ciArchive))
		}
		wf, err := parseCIWorkflow(file, data)
		require.NoError(t, err)
		for _, finding := range imageArchiveFindings(wf) {
			t.Error(finding)
		}
	}
	data, err := os.ReadFile(filepath.Join(root, scansWorkflowFile))
	require.NoError(t, err)
	require.Contains(t, strings.ReplaceAll(string(data), scansArchive, ciArchive), ciArchiveSave, "the trivy save step writes the archive under $RUNNER_TEMP")
	require.Contains(t, string(data), "name: "+ciArchiveTrivy)
}

// ciShellJob is a job's steps as plain names and run scripts.
type ciShellJob struct {
	Steps []struct {
		Name string `yaml:"name"`
		Run  string `yaml:"run"`
	} `yaml:"steps"`
}

const (
	// registryConfigMake starts the line that makes a registry step's own
	// Docker config: scripts/ci-docker-config.sh (#2896) writes the auths
	// entry, under umask 077, into a fresh RUNNER_TEMP directory.
	registryConfigMake   = `registry_config=$(scripts/ci-docker-config.sh `
	registryConfigHelper = "../../scripts/ci-docker-config.sh"
	registryConfigUse    = `DOCKER_CONFIG=$registry_config docker `
	registryConfigRm     = `rm -rf "$registry_config"`
)

var registryRefRemoval = regexp.MustCompile(`docker (rmi|image rm)\b[^\n]*"\$(ref|IT_IMAGE_REF)"`)

// registryCredentialFindings holds Codex P1s (a) and (c) on #1919: a
// registry login writes only to a per-job Docker config under RUNNER_TEMP
// that the step's EXIT trap removes, and no job removes a registry
// reference (the reaper owns them).
func registryCredentialFindings(jobs map[string]ciShellJob) []error {
	var errs []error
	for id, job := range jobs {
		for _, step := range job.Steps {
			if (id == "integration-image" || id == "integration") && registryRefRemoval.MatchString(step.Run) {
				errs = append(errs, fmt.Errorf("%s / %q removes the registry reference; the reaper owns it", id, step.Name))
			}
			if strings.Contains(step.Run, "docker login") {
				errs = append(errs, fmt.Errorf("%s / %q runs docker login, which can store the registry password in the runner's native credential helper; write the auths entry into the step's own config.json", id, step.Name))
			}
			// A bounded command (`timeout 900 docker pull`, #2386) is still a
			// registry step: normalize it before picking the steps to check.
			normalized := regexp.MustCompile(`\btimeout \d+ docker `).ReplaceAllString(step.Run, "docker ")
			if !strings.Contains(step.Run, "docker login") && !strings.Contains(normalized, registryConfigUse) {
				continue
			}
			lines := strings.Split(step.Run, "\n")
			made, trapped := -1, -1
			for i, line := range lines {
				line = strings.TrimSpace(line)
				switch {
				case strings.Contains(line, registryConfigMake) && made < 0:
					made = i
				case strings.HasPrefix(line, "trap "):
					if made >= 0 && strings.Contains(line, registryConfigRm) && strings.HasSuffix(line, " EXIT") {
						trapped = i
					} else if trapped >= 0 {
						errs = append(errs, fmt.Errorf("%s / %q replaces the EXIT trap that removes the Docker config", id, step.Name))
					}
				}
				for _, cmd := range []string{"docker login", "docker push", "docker pull"} {
					// A bounded command (`DOCKER_CONFIG=... timeout 900 docker pull`, #2386)
					// still runs under the per-job Docker config.
					bounded := regexp.MustCompile(`\btimeout \d+ docker `).ReplaceAllString(line, "docker ")
					if strings.Contains(line, cmd) && !strings.Contains(bounded, registryConfigUse+strings.TrimPrefix(cmd, "docker ")) {
						errs = append(errs, fmt.Errorf("%s / %q runs %s outside the per-job Docker config: %s", id, step.Name, cmd, line))
					}
					if strings.Contains(line, cmd) && (made < 0 || trapped < 0) {
						errs = append(errs, fmt.Errorf("%s / %q runs %s before making the Docker config and trapping its removal", id, step.Name, cmd))
					}
				}
			}
			if made < 0 {
				errs = append(errs, fmt.Errorf("%s / %q does not write its registry auths into its own config.json with %s", id, step.Name, registryConfigMake))
			}
			if trapped < 0 {
				errs = append(errs, fmt.Errorf("%s / %q does not remove the Docker config in its EXIT trap", id, step.Name))
			}
		}
	}
	return errs
}

func ciShellJobs(t *testing.T) map[string]ciShellJob {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	require.NoError(t, err)
	var wf struct {
		Jobs map[string]ciShellJob `yaml:"jobs"`
	}
	require.NoError(t, yaml.Unmarshal(data, &wf))
	require.Contains(t, wf.Jobs, "integration-image")
	require.Contains(t, wf.Jobs, "integration")
	return wf.Jobs
}

func TestCIRegistryLoginsUseAPerJobDockerConfigAndLeaveRegistryRefsToTheReaper(t *testing.T) {
	jobs := ciShellJobs(t)
	steps := 0
	for _, job := range jobs {
		for _, step := range job.Steps {
			require.NotContains(t, step.Run, "docker login", "%q: registry credentials go into the step's own config.json, never through docker login", step.Name)
			if strings.Contains(regexp.MustCompile(`\btimeout \d+ docker `).ReplaceAllString(step.Run, "docker "), registryConfigUse) {
				steps++
			}
		}
	}
	require.GreaterOrEqual(t, steps, 2, "the push and the pull step use their own Docker config")
	require.Empty(t, registryCredentialFindings(jobs))
}

func TestRegistryCredentialFindingsRejectTheRunnersDockerConfig(t *testing.T) {
	job := func(run string) map[string]ciShellJob {
		var j ciShellJob
		j.Steps = append(j.Steps, struct {
			Name string `yaml:"name"`
			Run  string `yaml:"run"`
		}{Name: "push", Run: run})
		return map[string]ciShellJob{"integration-image": j}
	}
	makeLine := registryConfigMake + `"$IT_REGISTRY") || exit 1`
	// A step writing its own config beside the helper, as before #2896.
	ownConfig := "registry_config=$(mktemp -d \"$RUNNER_TEMP/docker-config.XXXXXX\") || exit 1"
	writer := "umask 077\nauth=$(printf '%s:%s' \"$REGISTRY_USER\" \"$REGISTRY_PASSWORD\" | base64 | tr -d '\\n')\nprintf '{\"auths\": {\"r\": {\"auth\": \"%s\"}}}' \"$auth\" > \"$registry_config/config.json\"\n"
	good := makeLine + "\ntrap 'image_unlock; " + registryConfigRm + "' EXIT\n" +
		"DOCKER_CONFIG=$registry_config docker push \"$ref\"\n"
	require.Empty(t, registryCredentialFindings(job(good)))
	guarded := "if ! " + registryConfigMake + `"${IT_IMAGE_REF%%/*}"); then` + "\n  exit 0\nfi\ntrap '" + registryConfigRm + "' EXIT\n" +
		"DOCKER_CONFIG=$registry_config timeout 900 docker pull \"$ref\"\n"
	require.Empty(t, registryCredentialFindings(job(guarded)))
	for name, run := range map[string]string{
		"docker login":   good + "printf x | DOCKER_CONFIG=$registry_config docker login --password-stdin r\n",
		"default config": "printf x | docker login --password-stdin r\ndocker push \"$ref\"\n",
		"own config":     ownConfig + "\ntrap '" + registryConfigRm + "' EXIT\n" + writer + "DOCKER_CONFIG=$registry_config docker push \"$ref\"\n",
		"no trap":        makeLine + "\nDOCKER_CONFIG=$registry_config docker push \"$ref\"\n",
		"trap replaced":  makeLine + "\ntrap '" + registryConfigRm + "' EXIT\ntrap image_unlock EXIT\nDOCKER_CONFIG=$registry_config docker push \"$ref\"\n",
		"push outside":   good + "docker push \"$ref\"\n",
		"producer rmi":   good + "trap 'docker rmi \"$ref\"' EXIT\n",
		// Codex round 3 on #2386: a bounded pull is still a registry step.
		"bounded pull no trap":    makeLine + "\n(set -o pipefail; DOCKER_CONFIG=$registry_config timeout 900 docker pull \"$ref\" 2>&1 | tee \"$log\")\n",
		"bounded pull own config": ownConfig + "\ntrap '" + registryConfigRm + "' EXIT\nDOCKER_CONFIG=$registry_config timeout 900 docker pull \"$ref\"\n",
	} {
		require.NotEmpty(t, registryCredentialFindings(job(run)), name)
	}
}

// TestCIDockerConfigHelperWritesItsOwnAuths: the one Docker-config helper
// the registry steps call (#2896) writes the base64 user:password auths
// entry under umask 077 into its own directory, never by docker login.
func TestCIDockerConfigHelperWritesItsOwnAuths(t *testing.T) {
	data, err := os.ReadFile(registryConfigHelper)
	require.NoError(t, err)
	script := string(data)
	for _, want := range []string{"set -euo pipefail", `mktemp -d "${RUNNER_TEMP`, "umask 077", "base64", `"auths`, "config.json"} {
		require.Contains(t, script, want)
	}
	require.NotContains(t, script, "docker login")
	info, err := os.Stat(registryConfigHelper)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&0o111, "the helper is executable")
}

// TestCIRegistryStepsKeepTheRunnersDockerContext holds Codex P1 (a) on #1919:
// DOCKER_CONFIG also selects the Docker context, so the per-step config that
// isolates the registry credential must keep the runner's context. Push,
// pull and the tags around them all reach the same daemon.
// ciPullOtherDaemon runs between the push and the pull on the one fake
// daemon: the pull step runs on a leg whose daemon lacks the image, so the
// registry tag the push left is not there, and the step pulls it.
const ciPullOtherDaemon = `docker rmi "$IT_REGISTRY/go-trusted-platform/it-image:$IT_IMAGE_TAG"` + "\n"

func TestCIRegistryStepsKeepTheRunnersDockerContext(t *testing.T) {
	t.Parallel()
	push := ciStepRun(t, ciImageJob, "push")
	pull := ciStepRun(t, ciDistJob, "pull")
	for name, tc := range map[string]struct {
		env  []string
		want string
	}{
		"context in the runner's config": {want: "ci-ctx"},
		"DOCKER_HOST set":                {env: []string{"DOCKER_HOST=unix:///run/ci-docker.sock"}, want: "default"},
	} {
		t.Run(name, func(t *testing.T) {
			setup := func(home string) {
				contexts := filepath.Join(home, ".docker", "contexts")
				require.NoError(t, os.MkdirAll(contexts, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(contexts, "ci-ctx"), nil, 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(home, ".docker", "config.json"), []byte(`{"currentContext": "ci-ctx"}`), 0o644))
			}
			r := runRegistrySteps(t, setup, tc.env, push, ciPullOtherDaemon, pull)
			require.NoError(t, r.err, r.log)
			require.Contains(t, r.output, "leased=true", r.log)
			for _, log := range []string{"push-context", "pull-context", "tag-context"} {
				got := strings.Fields(r.read(log))
				require.NotEmpty(t, got, log)
				for _, ctx := range got {
					require.Equal(t, tc.want, ctx, "%s:\n%s", log, r.log)
				}
			}
			left, err := filepath.Glob(filepath.Join(r.tmp, "docker-config.*"))
			require.NoError(t, err)
			require.Empty(t, left)
		})
	}
}

// TestCIRegistryStepsWriteTheirOwnAuths: Codex P1 round 4 on #1919. With no
// auths in config.json the Docker CLI detects an installed native credential
// helper (pass, secretservice), so docker login would store the registry
// password in the runner user's shared store, beyond the temp config. Each
// registry step writes its own auths entry instead, and with one present the
// CLI keeps the file store: the fake helpers on PATH are never called.
func TestCIRegistryStepsWriteTheirOwnAuths(t *testing.T) {
	t.Parallel()
	push := ciStepRun(t, ciImageJob, "push")
	pull := ciStepRun(t, ciDistJob, "pull")
	auth := base64.StdEncoding.EncodeToString([]byte("ci:secret"))
	for name, tc := range map[string]struct {
		setup func(home string)
		ctx   string
	}{
		"default context": {},
		"runner context": {ctx: "ci-ctx", setup: func(home string) {
			contexts := filepath.Join(home, ".docker", "contexts")
			require.NoError(t, os.MkdirAll(contexts, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(contexts, "ci-ctx"), nil, 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(home, ".docker", "config.json"), []byte(`{"currentContext": "ci-ctx"}`), 0o644))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := runRegistrySteps(t, tc.setup, nil, push, ciPullOtherDaemon, pull)
			require.NoError(t, r.err, r.log)
			require.Contains(t, r.output, "leased=true", r.log)
			require.Empty(t, r.read("login"), "no registry step runs docker login:\n%s", r.log)
			require.Empty(t, r.read("helper-calls"), "a native credential helper was called:\n%s", r.log)
			for _, log := range []string{"push-config", "pull-config"} {
				var cfg struct {
					CurrentContext string `json:"currentContext"`
					Auths          map[string]struct {
						Auth string `json:"auth"`
					} `json:"auths"`
				}
				require.NoError(t, json.Unmarshal([]byte(r.read(log)), &cfg), "%s: %q\n%s", log, r.read(log), r.log)
				require.Equal(t, auth, cfg.Auths["registry.invalid:5000"].Auth, log)
				require.Equal(t, tc.ctx, cfg.CurrentContext, log)
			}
		})
	}
}

func TestImageArchiveFindingsRejectAnArchiveInTheCheckout(t *testing.T) {
	const workflow = `name: CI
on:
  push:
jobs:
  relative:
    runs-on: bigdisk
    steps:
      - name: Save the integration image for trivy
        run: docker save -o it.tar "$IT_IMAGE"
      - name: trivy image (integration image)
        run: scripts/in-toolchain-image.sh "$TOOLCHAIN_IMAGE" trivy image --input it.tar
      - name: Tear down
        if: always()
        run: rm -f it.tar
  leaky:
    runs-on: bigdisk
    steps:
      - name: Save the integration image for trivy
        run: docker save -o "$RUNNER_TEMP/it.tar" "$IT_IMAGE"
      - name: Lint
        run: IN_IMAGE_COPY="$RUNNER_TEMP/it.tar:/src/x.tar" scripts/in-toolchain-image.sh "$TOOLCHAIN_IMAGE" make lint
      - name: Upload
        with:
          path: it.tar
  sound:
    runs-on: bigdisk
    steps:
      - name: Save the integration image for trivy
        run: docker save -o "$RUNNER_TEMP/it.tar" "$IT_IMAGE"
      - name: trivy image (integration image)
        run: |
          IN_IMAGE_COPY="$RUNNER_TEMP/it.tar:/src/integration-image.tar" \
          scripts/in-toolchain-image.sh "$TOOLCHAIN_IMAGE" trivy image --input /src/integration-image.tar
      - name: Upload
        with:
          path: ${{ runner.temp }}/it.tar
      - name: Tear down
        if: always()
        run: rm -f "$RUNNER_TEMP/gomodauth.env" "$RUNNER_TEMP/it.tar"
`
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, ".github", "workflows", "ci.yml"), []byte(workflow), 0o644))

	findings := imageArchiveFindings(loadCIWorkflow(t, root, ".github/workflows/ci.yml"))
	var got []string
	for _, finding := range findings {
		var iae *ImageArchiveError
		require.ErrorAs(t, finding, &iae)
		got = append(got, fmt.Sprintf("%s:%d", iae.Job, iae.Line))
	}
	require.Equal(t, []string{
		"relative:8", "relative:10", "relative:10", "relative:12",
		"leaky:20", "leaky:22", "leaky:15",
	}, got)
	require.Contains(t, findings[0].Error(), "ci.yml:8: job relative: names it.tar outside $RUNNER_TEMP")
	require.Contains(t, findings[2].Error(), "ci.yml:10: job relative: runs trivy without IN_IMAGE_COPY")
	require.Contains(t, findings[3].Error(), "ci.yml:12: job relative: names it.tar outside $RUNNER_TEMP")
	require.Contains(t, findings[4].Error(), "ci.yml:20: job leaky: gives it.tar to a toolchain step other than trivy image (integration image)")
	require.Contains(t, findings[5].Error(), "ci.yml:22: job leaky: names it.tar outside $RUNNER_TEMP")
	require.Contains(t, findings[6].Error(), "ci.yml:15: job leaky: saves it.tar and no `if: always()` step removes it")
}
