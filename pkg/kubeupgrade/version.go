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

package kubeupgrade

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
)

// Version is a Kubernetes release version. A minor on its own has Patch 0.
type Version struct {
	Major, Minor, Patch int
}

// ParseVersion reads "1.37" or "1.37.2", each with an optional leading v. It
// refuses everything else, pre-release and build suffixes included.
func ParseVersion(s string) (Version, error) {
	parts := strings.Split(strings.TrimPrefix(s, "v"), ".")
	if len(parts) != 2 && len(parts) != 3 {
		return Version{}, versionError(s)
	}
	var n [3]int
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		// Atoi also takes a sign and leading zeros. The round trip refuses them.
		if err != nil || v < 0 || strconv.Itoa(v) != p {
			return Version{}, versionError(s)
		}
		n[i] = v
	}
	return Version{Major: n[0], Minor: n[1], Patch: n[2]}, nil
}

func versionError(s string) error {
	return fmt.Errorf("kubeupgrade: %q is not a Kubernetes version: want 1.37 or v1.37.2", s)
}

// MinorOf is the version's minor: the version without its patch.
func (v Version) MinorOf() Version {
	return Version{Major: v.Major, Minor: v.Minor}
}

// Less reports whether v is an older release than o.
func (v Version) Less(o Version) bool {
	return v.compare(o) < 0
}

func (v Version) compare(o Version) int {
	return cmp.Or(cmp.Compare(v.Major, o.Major), cmp.Compare(v.Minor, o.Minor), cmp.Compare(v.Patch, o.Patch))
}

// String is the version with its patch, without a leading v.
func (v Version) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// minorString is the version's minor as upstream writes it: 1.37.
func (v Version) minorString() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}
