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

package nodeimage

import (
	"errors"
	"strings"
	"testing"
)

// validRecipes returns a table that passes the rule, one recipe per minor.
func validRecipes(minors ...Minor) []Recipe {
	recipes := make([]Recipe, 0, len(minors))
	for _, m := range minors {
		version := "v" + m.String() + ".0"
		recipes = append(recipes, recipe(m, version, false, strings.Repeat("a1", 32), strings.Repeat("b2", 32)))
	}
	return recipes
}

// wantRecipeError checks that the rule refuses the table with a RecipeError
// on the minor, whose text holds reason.
func wantRecipeError(t *testing.T, recipes []Recipe, minor Minor, reason string) {
	t.Helper()
	err := checkRecipes(recipes)
	var re *RecipeError
	if !errors.As(err, &re) {
		t.Fatalf("checkRecipes = %v, want a RecipeError", err)
	}
	if re.Minor != minor || !strings.Contains(re.Error(), reason) {
		t.Fatalf("checkRecipes = %q (minor %s), want minor %s and %q", re, re.Minor, minor, reason)
	}
}

// The shipped table passes the rule, and what Recipes returns is a copy.
func TestCheckRecipes_Table(t *testing.T) {
	if err := checkRecipes(table); err != nil {
		t.Fatalf("the shipped table is refused: %v", err)
	}
	if err := checkRecipes(validRecipes(36, 37, 38)); err != nil {
		t.Fatalf("a valid table is refused: %v", err)
	}
	got, err := Recipes()
	if err != nil {
		t.Fatalf("Recipes: %v", err)
	}
	if len(got) != len(table) {
		t.Fatalf("Recipes returned %d recipes, the table has %d", len(got), len(table))
	}
	got[0].Artifacts[0].SHA256 = ""
	if err := checkRecipes(table); err != nil {
		t.Fatalf("a caller changed the table through Recipes: %v", err)
	}
	for _, want := range table {
		r, err := Lookup(want.Minor)
		if err != nil {
			t.Fatalf("Lookup(%s): %v", want.Minor, err)
		}
		if r.Minor != want.Minor || r.KubeletVersion != want.KubeletVersion {
			t.Fatalf("Lookup(%s) = %s %s", want.Minor, r.Minor, r.KubeletVersion)
		}
	}
}

func TestCheckRecipes_RefusesOlderThan136(t *testing.T) {
	wantRecipeError(t, validRecipes(35, 36, 37), 35, "older than 1.36")
}

func TestCheckRecipes_RefusesFourMinors(t *testing.T) {
	wantRecipeError(t, validRecipes(36, 37, 38, 39), 0, "at most 3")
}

// A gap, a repeated minor, a wrong order and an empty table are all refused.
func TestCheckRecipes_RefusesGap(t *testing.T) {
	wantRecipeError(t, validRecipes(36, 38), 38, "does not follow 1.36")
	wantRecipeError(t, validRecipes(36, 36), 36, "does not follow 1.36")
	wantRecipeError(t, validRecipes(37, 36), 36, "does not follow 1.37")
	wantRecipeError(t, nil, 0, "no recipe")
}

// Every architecture has exactly one artifact, with a digest and the URL of
// the recipe's own kubelet release.
func TestCheckRecipes_RefusesMissingDigest(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Recipe)
		reason string
	}{
		{"no digest", func(r *Recipe) { r.Artifacts[1].SHA256 = "" }, "arm64: the SHA-256"},
		{"short digest", func(r *Recipe) { r.Artifacts[0].SHA256 = "a1b2" }, "amd64: the SHA-256"},
		{"not hexadecimal", func(r *Recipe) { r.Artifacts[0].SHA256 = strings.Repeat("zz", 32) }, "amd64: the SHA-256"},
		{"upper-case digest", func(r *Recipe) { r.Artifacts[0].SHA256 = strings.Repeat("A1", 32) }, "amd64: the SHA-256"},
		{"no artifact for an architecture", func(r *Recipe) { r.Artifacts = r.Artifacts[:1] }, "arm64: 0 artifacts"},
		{"two artifacts for an architecture", func(r *Recipe) { r.Artifacts[1] = r.Artifacts[0] }, "amd64: 2 artifacts"},
		{"unknown architecture", func(r *Recipe) {
			r.Artifacts = append(r.Artifacts, Artifact{Arch: "s390x"})
		}, `unknown architecture "s390x"`},
		{"URL of another release", func(r *Recipe) {
			r.Artifacts[0].URL = strings.Replace(r.Artifacts[0].URL, "v1.36.0", "v1.36.1", 1)
		}, "amd64: the URL"},
		{"kubelet of another minor", func(r *Recipe) { r.KubeletVersion = "v1.37.0" }, "is not a release of 1.36"},
		{"kubelet pre-release", func(r *Recipe) { r.KubeletVersion = "v1.36.0-rc.1" }, "is not a release of 1.36"},
		{"no kubelet version", func(r *Recipe) { r.KubeletVersion = "" }, "is not a release of 1.36"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			recipes := validRecipes(36)
			tc.change(&recipes[0])
			wantRecipeError(t, recipes, 36, tc.reason)
		})
	}
}

func TestLookup_UnsupportedMinor(t *testing.T) {
	newest := table[len(table)-1].Minor
	for _, m := range []Minor{0, OldestMinor - 1, newest + 1} {
		_, err := Lookup(m)
		var me *MinorError
		if !errors.As(err, &me) {
			t.Fatalf("Lookup(%s) = %v, want a MinorError", m, err)
		}
		if me.Value != m.String() || !strings.Contains(me.Error(), newest.String()) {
			t.Fatalf("Lookup(%s) = %q, want it to name the minor and the supported ones", m, me)
		}
	}
}
