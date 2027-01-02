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

package container

import (
	"errors"
	"testing"
)

func TestContainerConfigValidate_964(t *testing.T) {
	valid := func() *ContainerConfig {
		return &ContainerConfig{Name: "web-1", Image: "docker.io/library/alpine:latest"}
	}
	tests := []struct {
		name   string
		mutate func(c *ContainerConfig)
		want   error
	}{
		{"empty name", func(c *ContainerConfig) { c.Name = "" }, ErrInvalidName},
		{"malformed name", func(c *ContainerConfig) { c.Name = "bad name!" }, ErrInvalidName},
		{"empty image", func(c *ContainerConfig) { c.Image = "" }, ErrInvalidImage},
		{"invalid network mode", func(c *ContainerConfig) { c.Network.Mode = "bogus" }, ErrInvalidNetworkMode},
		{"invalid service mode", func(c *ContainerConfig) { c.Service.Mode = "bogus" }, ErrInvalidServiceMode},
		{"negative pids limit", func(c *ContainerConfig) { c.Resources.PidsLimit = -1 }, ErrInvalidResourceConfig},
		{"mount without target", func(c *ContainerConfig) { c.Mounts = []MountConfig{{Source: "/src"}} }, ErrInvalidMountConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := valid()
			tt.mutate(c)
			if err := c.Validate(); !errors.Is(err, tt.want) {
				t.Fatalf("Validate() = %v, want %v", err, tt.want)
			}
		})
	}

	t.Run("nil config", func(t *testing.T) {
		var c *ContainerConfig
		if err := c.Validate(); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("Validate() = %v, want %v", err, ErrInvalidSpec)
		}
	})
	t.Run("valid config", func(t *testing.T) {
		if err := valid().Validate(); err != nil {
			t.Fatalf("Validate() = %v, want nil", err)
		}
	})
}
