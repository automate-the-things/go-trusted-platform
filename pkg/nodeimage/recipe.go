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
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// maxMinors is how many minors have a recipe at most: upstream supports the
// three newest.
const maxMinors = 3

// arches are the architectures every recipe has an artifact for.
var arches = []string{"amd64", "arm64"}

// table holds the recipes, the oldest minor first. A digest is the SHA-256 of
// the published binary, equal to the .sha256 file upstream publishes beside
// it.
var table = []Recipe{
	recipe(36, "v1.36.8", false,
		"de833aea4f44b8d855aa240e7d7e66dca7c67a420ea600b213756b35c59935c1",
		"7e76f517956a93c44ac8f471fe5b12da6129256249628aa95bb43b454d97a7d4"),
	recipe(37, "v1.37.4", true,
		"a5ff029af81e589483737d40bf1e1a755bdee0cc84eebddcb270999cfbe209cf",
		"de1384450c1fb83199883eedfbd747d7722c88d3ba6ea78251cdb606bc1b4fbc"),
	recipe(38, "v1.38.0", true,
		"5d0162dbabbb0bb933e77032e488ed1f96b7276f9d52d5e1d0d6034d31ab5c44",
		"14397fa5aa1eacb6575a890dedad0c55ec3d6da0906f78d058f0916071a32608"),
}

func recipe(m Minor, version string, podCertificates bool, amd64, arm64 string) Recipe {
	return Recipe{
		Minor:          m,
		KubeletVersion: version,
		Artifacts: []Artifact{
			{Arch: "amd64", URL: kubeletURL(version, "amd64"), SHA256: amd64},
			{Arch: "arm64", URL: kubeletURL(version, "arm64"), SHA256: arm64},
		},
		PodCertificates: podCertificates,
	}
}

// kubeletURL is where upstream publishes the kubelet of a release.
func kubeletURL(version, arch string) string {
	return "https://dl.k8s.io/release/" + version + "/bin/linux/" + arch + "/kubelet"
}

// Recipes returns the recipe of every supported minor, the oldest first. The
// caller owns the result.
func Recipes() ([]Recipe, error) {
	if err := checkRecipes(table); err != nil {
		return nil, err
	}
	recipes := slices.Clone(table)
	for i := range recipes {
		recipes[i].Artifacts = slices.Clone(recipes[i].Artifacts)
	}
	return recipes, nil
}

// Lookup returns the recipe of the minor, or a MinorError that names the
// supported minors when it has none.
func Lookup(m Minor) (Recipe, error) {
	recipes, err := Recipes()
	if err != nil {
		return Recipe{}, err
	}
	supported := make([]string, 0, len(recipes))
	for _, r := range recipes {
		if r.Minor == m {
			return r, nil
		}
		supported = append(supported, r.Minor.String())
	}
	return Recipe{}, &MinorError{
		Value:  m.String(),
		Reason: "no node image; supported: " + strings.Join(supported, ", "),
	}
}

// checkRecipes is the minor rule: one to maxMinors recipes, consecutive, the
// oldest first, none older than OldestMinor, each complete.
func checkRecipes(recipes []Recipe) error {
	if len(recipes) == 0 {
		return &RecipeError{Reason: "no recipe"}
	}
	if len(recipes) > maxMinors {
		return &RecipeError{Reason: fmt.Sprintf("%d minors, at most %d are supported", len(recipes), maxMinors)}
	}
	for i, r := range recipes {
		if r.Minor < OldestMinor {
			return &RecipeError{Minor: r.Minor, Reason: "older than " + OldestMinor.String()}
		}
		if i > 0 && r.Minor != recipes[i-1].Minor+1 {
			return &RecipeError{Minor: r.Minor, Reason: "does not follow " + recipes[i-1].Minor.String()}
		}
		if reason := checkRecipe(r); reason != "" {
			return &RecipeError{Minor: r.Minor, Reason: reason}
		}
	}
	return nil
}

// checkRecipe returns why one recipe is not complete, or "".
func checkRecipe(r Recipe) string {
	patch, ok := strings.CutPrefix(r.KubeletVersion, "v"+r.Minor.String()+".")
	if _, err := strconv.ParseUint(patch, 10, 16); !ok || err != nil {
		return fmt.Sprintf("kubelet version %q is not a release of %s", r.KubeletVersion, r.Minor)
	}
	count := map[string]int{}
	for _, a := range r.Artifacts {
		if !slices.Contains(arches, a.Arch) {
			return fmt.Sprintf("unknown architecture %q", a.Arch)
		}
		count[a.Arch]++
	}
	for _, arch := range arches {
		if count[arch] != 1 {
			return fmt.Sprintf("%s: %d artifacts, want one", arch, count[arch])
		}
	}
	for _, a := range r.Artifacts {
		if sum, err := hex.DecodeString(a.SHA256); err != nil || len(sum) != 32 || hex.EncodeToString(sum) != a.SHA256 {
			return a.Arch + ": the SHA-256 is not 64 lower-case hexadecimal digits"
		}
		if a.URL != kubeletURL(r.KubeletVersion, a.Arch) {
			return fmt.Sprintf("%s: the URL %q is not that of kubelet %s", a.Arch, a.URL, r.KubeletVersion)
		}
	}
	return ""
}
