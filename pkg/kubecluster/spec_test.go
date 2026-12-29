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

//go:build kubernetes

package kubecluster

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSpecValidate(t *testing.T) {
	valid := Spec{Name: "prod-1", Tenant: "acme", KubernetesMinor: "1.36", Workers: 3}

	tests := []struct {
		name   string
		change func(*Spec)
		field  string // empty: the spec is valid
	}{
		{"valid", func(*Spec) {}, ""},
		{"no workers", func(s *Spec) { s.Workers = 0 }, ""},
		{"one-character name", func(s *Spec) { s.Name = "a" }, ""},
		{"longest name", func(s *Spec) { s.Name = strings.Repeat("a", 63) }, ""},

		{"empty name", func(s *Spec) { s.Name = "" }, "Name"},
		{"name too long", func(s *Spec) { s.Name = strings.Repeat("a", 64) }, "Name"},
		{"upper-case name", func(s *Spec) { s.Name = "Prod" }, "Name"},
		{"dotted name", func(s *Spec) { s.Name = "prod.eu" }, "Name"},
		{"name with leading hyphen", func(s *Spec) { s.Name = "-prod" }, "Name"},
		{"name with trailing hyphen", func(s *Spec) { s.Name = "prod-" }, "Name"},
		{"name with trailing newline", func(s *Spec) { s.Name = "prod\n" }, "Name"},

		{"empty tenant", func(s *Spec) { s.Tenant = "" }, "Tenant"},
		{"blank tenant", func(s *Spec) { s.Tenant = " \t" }, "Tenant"},

		{"empty minor", func(s *Spec) { s.KubernetesMinor = "" }, "KubernetesMinor"},
		{"major only", func(s *Spec) { s.KubernetesMinor = "1" }, "KubernetesMinor"},
		{"patch release", func(s *Spec) { s.KubernetesMinor = "1.36.2" }, "KubernetesMinor"},
		{"minor with v prefix", func(s *Spec) { s.KubernetesMinor = "v1.36" }, "KubernetesMinor"},
		{"minor with leading zero", func(s *Spec) { s.KubernetesMinor = "1.036" }, "KubernetesMinor"},
		{"minor not a number", func(s *Spec) { s.KubernetesMinor = "1.x" }, "KubernetesMinor"},

		{"negative workers", func(s *Spec) { s.Workers = -1 }, "Workers"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := valid
			tt.change(&spec)

			err := spec.Validate()
			if tt.field == "" {
				require.NoError(t, err)
				return
			}
			var invalid *InvalidSpecError
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, tt.field, invalid.Field)
			assert.NotEmpty(t, invalid.Reason)
			assert.Contains(t, err.Error(), tt.field)
			assert.Contains(t, err.Error(), invalid.Reason)
		})
	}
}

func TestCheckControlNodes(t *testing.T) {
	tests := []struct {
		name    string
		have    int
		refused bool
	}{
		{"none", 0, true},
		{"one", 1, true},
		{"two", 2, true},
		{"three", 3, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckControlNodes("acme", tt.have)
			if !tt.refused {
				require.NoError(t, err)
				return
			}
			var tooFew *TooFewControlNodesError
			require.ErrorAs(t, err, &tooFew)
			assert.Equal(t, TooFewControlNodesError{Tenant: "acme", Have: tt.have, Need: 3}, *tooFew)
			assert.Contains(t, err.Error(), "acme")
		})
	}
}
