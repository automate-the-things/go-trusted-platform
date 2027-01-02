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

import "strconv"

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

// BootServerURLError is a boot server address a diskless set cannot be built
// for: the set's image names the root under it, and the image is signed.
type BootServerURLError struct {
	URL    string
	Reason string
}

func (e *BootServerURLError) Error() string {
	if e.URL == "" {
		return "diskimage/netboot: a diskless set needs the boot server's address (http://<host>:<port>), which its signed image names"
	}
	return "diskimage/netboot: boot server address " + strconv.Quote(e.URL) + " " + e.Reason
}

// DisklessKeyFileError is a diskless set whose Secure Boot DB key is a file. A
// set is served over the network, so its image is signed in the KMS alone.
type DisklessKeyFileError struct {
	// Ref is the platform config's reference; empty when it names none and
	// the key would come from the keys directory.
	Ref string
}

func (e *DisklessKeyFileError) Error() string {
	where := "the platform config names no kms:// key (secure-boot.db.key-uri)"
	if e.Ref != "" {
		where = "secure-boot.db.key-uri is " + strconv.Quote(e.Ref)
	}
	return "diskimage/netboot: a diskless set is signed by a DB key held in the KMS, and " + where
}
