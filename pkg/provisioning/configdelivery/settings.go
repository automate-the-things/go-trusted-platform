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

package configdelivery

// Settings is the platform config's `provisioning:` section: the admin
// settings config delivery reads at start-up.
type Settings struct {
	// RequireEK makes a pre-registered device's EK certificate mandatory
	// before its config is delivered (#2608). Unset means true; an admin
	// relaxes it with `require-ek: false`, after which a profile without a
	// prestaged EK resolves on MAC or serial alone. A profile that has one
	// still refuses a different EK.
	RequireEK *bool `yaml:"require-ek,omitempty" json:"require_ek,omitempty" mapstructure:"require-ek"`
}

// Apply copies the settings onto params. A nil Settings leaves params as
// they are, so EK matching stays enforced.
func (s *Settings) Apply(params *ServiceParams) {
	if s == nil || params == nil {
		return
	}
	if s.RequireEK != nil {
		requireEK := *s.RequireEK
		params.RequireEKMatch = &requireEK
	}
}
