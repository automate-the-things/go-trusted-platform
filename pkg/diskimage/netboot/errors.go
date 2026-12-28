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

package netboot

// NotX86_64EFIError is a file given as the x86-64 iPXE that is not an x86-64
// EFI application: x86-64 firmware could not start it, whoever signed it.
type NotX86_64EFIError struct {
	File   string
	Reason string
	Err    error
}

func (e *NotX86_64EFIError) Error() string {
	msg := "diskimage/netboot: " + e.File + " is not an x86-64 EFI application: " + e.Reason
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *NotX86_64EFIError) Unwrap() error { return e.Err }

// PreviousBuildKeptError is a new build that could not take the place of the
// published one, which could not be put back either. The published build is
// complete at Path until an operator moves it.
type PreviousBuildKeptError struct {
	Path string
	Err  error
}

func (e *PreviousBuildKeptError) Error() string {
	return "the previous build is kept at " + e.Path + " and is not published: " + e.Err.Error()
}

func (e *PreviousBuildKeptError) Unwrap() error { return e.Err }
