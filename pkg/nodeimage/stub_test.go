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

//go:build !kubernetes

package nodeimage

import (
	"errors"
	"strings"
	"testing"
)

// Without the tag the recipe functions fail with ErrNotBuilt, also for a
// minor the tagged build supports.
func TestStub_NotBuilt(t *testing.T) {
	if r, err := Recipes(); !errors.Is(err, ErrNotBuilt) || r != nil {
		t.Errorf("Recipes = %v, %v, want ErrNotBuilt", r, err)
	}
	if _, err := Lookup(OldestMinor); !errors.Is(err, ErrNotBuilt) {
		t.Errorf("Lookup = %v, want ErrNotBuilt", err)
	}
	if doc, err := RenderKubeletConfig(KubeletParams{}); !errors.Is(err, ErrNotBuilt) || doc != nil {
		t.Errorf("RenderKubeletConfig = %q, %v, want ErrNotBuilt", doc, err)
	}
	if !strings.Contains(ErrNotBuilt.Error(), "-tags kubernetes") {
		t.Errorf("ErrNotBuilt does not name the build tag: %v", ErrNotBuilt)
	}
}
