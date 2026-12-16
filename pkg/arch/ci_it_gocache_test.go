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
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The integration Go build cache workflow (it-gocache.yml) failed main twice
// (#3321): its builder's boot pull of moby/buildkit went out under the
// runner's own Docker config, whose docker.io credential Docker Hub refused,
// and its modules stage fetched every module from proxy.golang.org over the
// WAN, where one HTTP/2 stream reset failed the run. The workflow now boots
// the builder under the job's private Docker config (a ghcr.io credential
// alone), and seeds the modules stage from main's module cache image through
// a loopback proxy passed as GO_BUILD_PROXY (the goproxy secret).
const itGocacheWorkflowFile = ".github/workflows/it-gocache.yml"

// itGocacheFindings reports each step of wf that boots a buildx builder
// without the private Docker config, and a docker-build-it that takes no
// loopback module proxy from main's module cache image.
func itGocacheFindings(wf ciWorkflow) []string {
	var problems []string
	seeded, built := false, false
	for _, job := range wf.Jobs {
		for _, st := range job.Steps {
			run := st.Run
			if strings.Contains(run, "scripts/ci-image-cache.sh pull modcache") {
				seeded = true
			}
			boot := strings.Index(run, "docker buildx create")
			if b := strings.Index(run, "--bootstrap"); b >= 0 && (boot < 0 || b < boot) {
				boot = b
			}
			if boot >= 0 {
				cfg := strings.Index(run, "scripts/ci-it-base-cache.sh config")
				export := strings.Index(run, "export DOCKER_CONFIG=")
				if cfg < 0 || export < 0 || cfg > export || export > boot {
					problems = append(problems, fmt.Sprintf("%s:%d: job %s: boots the builder without first exporting the private Docker config of scripts/ci-it-base-cache.sh config, so the moby/buildkit pull carries the runner's docker.io credential", wf.File, st.RunLine, job.ID))
				}
			}
			if strings.Contains(run, "make docker-build-it") {
				built = true
				if !strings.Contains(run, `make docker-build-it ${bp:+"$bp"}`) ||
					!strings.Contains(run, "modproxy=http://127.0.0.1:") ||
					!strings.Contains(run, `bp="GO_BUILD_PROXY=$modproxy|https://proxy.golang.org"`) {
					problems = append(problems, fmt.Sprintf("%s:%d: job %s: make docker-build-it takes no loopback GO_BUILD_PROXY, so the modules stage fetches every module over the WAN", wf.File, st.RunLine, job.ID))
				}
			}
		}
	}
	if !built {
		problems = append(problems, wf.File+": no step runs make docker-build-it")
	}
	if !seeded {
		problems = append(problems, wf.File+": no step pulls main's module cache image (scripts/ci-image-cache.sh pull modcache)")
	}
	return problems
}

func TestCIITGocacheSeedsModulesAndBootsAnonymously(t *testing.T) {
	for _, p := range itGocacheFindings(loadCIWorkflow(t, repoRoot(t), itGocacheWorkflowFile)) {
		t.Error(p)
	}
}

func TestCIITGocacheFindingsCatchBreaks(t *testing.T) {
	good := loadCIWorkflow(t, repoRoot(t), itGocacheWorkflowFile)
	require.Empty(t, itGocacheFindings(good))
	for _, c := range []struct{ name, from, to, want string }{
		{"the builder boots under the runner's config", "export DOCKER_CONFIG=$base_cfg\n", "", "boots the builder without"},
		{"the build takes no module proxy", `make docker-build-it ${bp:+"$bp"}`, "make docker-build-it", "no loopback GO_BUILD_PROXY"},
		{"the proxy is the public one", "modproxy=http://127.0.0.1:", "modproxy=https://proxy.golang.org:", "no loopback GO_BUILD_PROXY"},
		{"no module cache image", "scripts/ci-image-cache.sh pull modcache", "false", "no step pulls main's module cache image"},
	} {
		t.Run(c.name, func(t *testing.T) {
			wf := loadCIWorkflow(t, repoRoot(t), itGocacheWorkflowFile)
			hit := false
			for i := range wf.Jobs {
				for k := range wf.Jobs[i].Steps {
					st := &wf.Jobs[i].Steps[k]
					if strings.Contains(st.Run, c.from) {
						st.Run = strings.Replace(st.Run, c.from, c.to, 1)
						hit = true
					}
				}
			}
			require.True(t, hit, "the workflow no longer holds %q", c.from)
			got := strings.Join(itGocacheFindings(wf), "\n")
			require.Contains(t, got, c.want)
		})
	}
}
