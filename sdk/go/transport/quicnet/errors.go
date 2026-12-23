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

package quicnet

import (
	"errors"
	"fmt"
)

// ErrSourceRateLimited is returned from the listener's connection admission
// when the source IP of an attempt is over its pre-authentication budget.
// The attempt is refused before the TLS handshake starts.
var ErrSourceRateLimited = errors.New("quicnet: source over its connection rate limit")

// ErrPrefixRateLimited is returned from the listener's connection admission
// when the aggregated prefix an attempt's source belongs to (PrefixBits4 /
// PrefixBits6) is over its pre-authentication budget. The attempt is
// refused before the TLS handshake starts.
var ErrPrefixRateLimited = errors.New("quicnet: source prefix over its connection rate limit")

// ConfigError reports an invalid Config field.
type ConfigError struct {
	Field  string
	Reason string
}

func (e *ConfigError) Error() string {
	return fmt.Sprintf("quicnet: invalid config %s: %s", e.Field, e.Reason)
}
