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

// Recipes fails with ErrNotBuilt: this build carries no recipe.
func Recipes() ([]Recipe, error) { return nil, ErrNotBuilt }

// Lookup fails with ErrNotBuilt for every minor.
func Lookup(Minor) (Recipe, error) { return Recipe{}, ErrNotBuilt }

// RenderKubeletConfig fails with ErrNotBuilt for all parameters.
func RenderKubeletConfig(KubeletParams) ([]byte, error) { return nil, ErrNotBuilt }
