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

// Package bootonce makes a node's firmware start a staged boot image once. The
// default image is not changed, so any reset after that start brings it back.
package bootonce

import "errors"

// ErrBootOnceUnsupported reports that the node's firmware offers no means to
// start an image once.
var ErrBootOnceUnsupported = errors.New("bootonce: the firmware cannot start an image once")

// Firmware is one firmware's own means to start the staged image once. The
// firmware has no lock, so the caller makes one call at a time.
type Firmware interface {
	// Arm makes the next start, and only that one, the staged image. When it
	// fails, nothing is armed.
	Arm() error
	// Disarm takes back what Arm did, before or after the start. It is safe to
	// repeat.
	Disarm() error
	// StartedOnce reports whether this start of the node is the armed one. It
	// reports false once Disarm has run.
	StartedOnce() (bool, error)
}

// Means finds one firmware mechanism on this node. It returns an error that
// matches ErrBootOnceUnsupported when the node does not have the mechanism.
type Means func() (Firmware, error)

// Select returns the first mechanism the node has. A node that has none is
// refused with ErrBootOnceUnsupported, and a mechanism whose presence cannot be
// told ends the search with its error.
func Select(means ...Means) (Firmware, error) {
	for _, find := range means {
		firmware, err := find()
		if errors.Is(err, ErrBootOnceUnsupported) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return firmware, nil
	}
	return nil, ErrBootOnceUnsupported
}
