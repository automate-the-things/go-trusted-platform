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

package wireversion_test

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/wireversion"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/conformance/provider"
)

// The SDK cannot import this module, so it states the contract number itself.
func TestWireVersion_SDKStatesTheSameNumber(t *testing.T) {
	if provider.WireVersion != uint32(wireversion.WireVersion) {
		t.Errorf("the SDK's provider.WireVersion is %d, the platform's WireVersion is %d",
			provider.WireVersion, wireversion.WireVersion)
	}
}
