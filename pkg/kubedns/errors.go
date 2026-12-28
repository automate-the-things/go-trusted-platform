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

package kubedns

import (
	"errors"
	"fmt"
)

// ErrNotBuilt is returned by a binary built without the `kubernetes` tag.
var ErrNotBuilt = errors.New("the cluster DNS zone is not built into this binary: " +
	"Kubernetes support sits behind the `kubernetes` build tag, which the server build " +
	"carries and device and appliance profiles leave out; rebuild with -tags kubernetes " +
	"(make build WITH_KUBERNETES=1)")

// InvalidNameError refuses an input that cannot be part of a DNS record. Field
// names the input ("zone", "namespace", "service", "port", "hostname", ...)
// and Value is what it held.
type InvalidNameError struct {
	Field string
	Value string
}

func (e *InvalidNameError) Error() string {
	return fmt.Sprintf("kubedns: invalid %s %q", e.Field, e.Value)
}
