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
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// Files in a tmpfs count as the container's memory, so an integration
// container bounds /tmp and keeps its temporary files on a volume (#4353).

// IntegrationTmpError is an integration container whose temporary files can
// fill the runner's memory.
type IntegrationTmpError struct {
	Reason string
}

func (e *IntegrationTmpError) Error() string {
	return "integration container: " + e.Reason
}

// containerTmp is what decides where a container's temporary files go: its
// tmpfs mounts, its volumes (both in docker's short syntax) and its environment.
type containerTmp struct {
	Tmpfs       []string          `yaml:"tmpfs"`
	Volumes     []string          `yaml:"volumes"`
	Environment map[string]string `yaml:"environment"`
}

// containerTmpFinding returns the first reason c's temporary files can fill
// the runner's memory, or nil.
func containerTmpFinding(c containerTmp) error {
	sized := false
	for _, mount := range c.Tmpfs {
		path, opts, _ := strings.Cut(mount, ":")
		if path != "/tmp" {
			continue
		}
		for _, opt := range strings.Split(opts, ",") {
			// size=0 is a tmpfs without a limit.
			if size, ok := strings.CutPrefix(opt, "size="); ok && strings.Trim(size, "0") != "" {
				sized = true
			}
		}
	}
	if !sized {
		return &IntegrationTmpError{Reason: "/tmp is no tmpfs with a size"}
	}
	var volumes []string
	for _, v := range c.Volumes {
		parts := strings.Split(v, ":")
		switch {
		case len(parts) == 1:
			volumes = append(volumes, v)
		case !strings.HasPrefix(parts[0], "/") && !strings.HasPrefix(parts[0], "."):
			volumes = append(volumes, parts[1])
		}
	}
	for _, name := range []string{"TMPDIR", "GOTMPDIR"} {
		dir := c.Environment[name]
		if dir == "" {
			return &IntegrationTmpError{Reason: name + " is not set"}
		}
		if !slices.Contains(volumes, dir) {
			return &IntegrationTmpError{Reason: name + "=" + dir + " is no volume"}
		}
	}
	return nil
}

// dockerRunTmp reads the --tmpfs, -v and -e arguments of a docker run recipe.
func dockerRunTmp(recipe string) containerTmp {
	c := containerTmp{Environment: map[string]string{}}
	args := strings.Fields(recipe)
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "--tmpfs":
			c.Tmpfs = append(c.Tmpfs, args[i+1])
		case "-v":
			c.Volumes = append(c.Volumes, args[i+1])
		case "-e":
			name, value, _ := strings.Cut(args[i+1], "=")
			c.Environment[name] = value
		}
	}
	return c
}

// TestIntegrationContainersBoundTmp holds both ways to start the integration
// container to containerTmpFinding.
func TestIntegrationContainersBoundTmp(t *testing.T) {
	t.Run("compose service", func(t *testing.T) {
		var doc struct {
			Services map[string]containerTmp `yaml:"services"`
		}
		require.NoError(t, yaml.Unmarshal([]byte(devcontainerFile(t, "compose.yaml")), &doc))
		require.Contains(t, doc.Services, "integration")
		require.NoError(t, containerTmpFinding(doc.Services["integration"]))
	})
	t.Run("run-integration-suite", func(t *testing.T) {
		recipe := makeExpand(t, "run-integration-suite")
		require.Contains(t, recipe, "docker run")
		require.NoError(t, containerTmpFinding(dockerRunTmp(recipe)))
	})
}

func TestContainerTmpFinding(t *testing.T) {
	const good = "docker run --tmpfs /tmp:exec,size=4g -v /var/tmp -v /src:/workspace -e TMPDIR=/var/tmp -e GOTMPDIR=/var/tmp image"
	require.NoError(t, containerTmpFinding(dockerRunTmp(good)))
	require.NoError(t, containerTmpFinding(dockerRunTmp(strings.Replace(good, "-v /var/tmp", "-v scratch:/var/tmp", 1))), "a named volume")

	for _, tc := range []struct {
		name, old, new, reason string
	}{
		{"no tmpfs", "--tmpfs /tmp:exec,size=4g ", "", "/tmp is no tmpfs with a size"},
		{"no size", ",size=4g", "", "/tmp is no tmpfs with a size"},
		{"a size of zero", "size=4g", "size=0", "/tmp is no tmpfs with a size"},
		{"no TMPDIR", "-e TMPDIR=/var/tmp ", "", "TMPDIR is not set"},
		{"no GOTMPDIR", "-e GOTMPDIR=/var/tmp ", "", "GOTMPDIR is not set"},
		{"TMPDIR in the tmpfs", " TMPDIR=/var/tmp", " TMPDIR=/tmp", "TMPDIR=/tmp is no volume"},
		{"GOTMPDIR in the tmpfs", " GOTMPDIR=/var/tmp", " GOTMPDIR=/tmp", "GOTMPDIR=/tmp is no volume"},
		{"no volume", "-v /var/tmp ", "", "TMPDIR=/var/tmp is no volume"},
		{"a bind mount", "-v /var/tmp", "-v /srv:/var/tmp", "TMPDIR=/var/tmp is no volume"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Contains(t, good, tc.old)
			var tmpErr *IntegrationTmpError
			require.ErrorAs(t, containerTmpFinding(dockerRunTmp(strings.Replace(good, tc.old, tc.new, 1))), &tmpErr)
			require.Equal(t, tc.reason, tmpErr.Reason)
		})
	}
}
