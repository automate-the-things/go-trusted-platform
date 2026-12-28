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

package cli

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// TestPublicNames_MatchTheFile holds the settings of platformctl's
// configuration file. The defaults are those of the context platformctl
// uses when there is no file.
func TestPublicNames_MatchTheFile(t *testing.T) {
	publicnames.MatchFile(t, publicnames.KindConfigKeys, "platformctl",
		publicnames.ConfigKeys(publicnames.TagYAML, "", DefaultConfig()))
}
