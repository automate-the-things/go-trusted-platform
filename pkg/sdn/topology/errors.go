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

package topology

// ErrPortUnread is the cause of a CollectError for a port the bridge carries
// and the switch's database did not give.
var ErrPortUnread error = &portUnreadError{}

type portUnreadError struct{}

func (*portUnreadError) Error() string { return "a port of the bridge could not be read" }

// CollectError is a failed read of the switch: what was read, and of which
// bridge or port. Name is empty when the bridges themselves were not read.
type CollectError struct {
	What  string
	Name  string
	Cause error
}

func (e *CollectError) Error() string {
	msg := "topology: read " + e.What
	if e.Name != "" {
		msg += " of " + e.Name
	}
	return msg + ": " + e.Cause.Error()
}

func (e *CollectError) Unwrap() error { return e.Cause }
