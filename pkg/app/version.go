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

package app

import (
	"runtime/debug"
	"slices"
	"strings"
	"unicode"
)

// The build stamps, set with -ldflags -X by the Makefile. Each is a function
// of the commit alone (reproducible-builds): BuildDate is the commit's time in
// UTC (RFC 3339), GitTag the commit's tag or, untagged, the commit. No stamp
// names the build user or the checkout's branch.
var (
	Name,
	Repository,
	Package,
	Version,
	BuildDate,
	GitTag,
	GitHash,
	Image string
)

type AppVersion struct {
	Name       string `json:"name"`
	Repository string `json:"repository"`
	Package    string `json:"package"`
	Version    string `json:"version"`
	GitTag     string `json:"gitTag"`
	GitHash    string `json:"gitHash"`
	BuildDate  string `json:"buildDate"`
}

func GetVersion() *AppVersion {
	return &AppVersion{
		Name:       Name,
		Repository: Repository,
		Package:    Package,
		Version:    Version,
		GitTag:     GitTag,
		GitHash:    GitHash,
		BuildDate:  BuildDate}
}

// BuildTags returns the build tags this binary was compiled with, sorted and
// each named once. The Go toolchain records them in the binary, so they need
// no build stamp. The result is empty when the binary was built without tags
// or carries no build information.
func BuildTags() []string {
	return buildTags(debug.ReadBuildInfo)
}

// buildTags reads the tags from the "-tags" setting of the build information
// that read returns. The go command accepts a list separated by commas or by
// spaces, so both are split.
func buildTags(read func() (*debug.BuildInfo, bool)) []string {
	info, ok := read()
	if !ok || info == nil {
		return nil
	}
	var tags []string
	for _, setting := range info.Settings {
		if setting.Key != "-tags" {
			continue
		}
		tags = append(tags, strings.FieldsFunc(setting.Value, func(r rune) bool {
			return r == ',' || unicode.IsSpace(r)
		})...)
	}
	slices.Sort(tags)
	return slices.Compact(tags)
}
