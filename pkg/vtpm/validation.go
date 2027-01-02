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

package vtpm

import (
	"errors"
	"os"
	"syscall"
)

// ErrBundleUnreadable indicates that the store holds a bundle but could not
// read it, so nothing is known about its content. The message leaves the cause
// out, because the cause can name a path of the host; Unwrap returns it.
type ErrBundleUnreadable struct {
	ID    string
	Cause error
}

func (e ErrBundleUnreadable) Error() string {
	return "vtpm: bundle " + e.ID + " could not be read"
}

func (e ErrBundleUnreadable) Unwrap() error {
	return e.Cause
}

// ValidationFault separates the two meanings of an error from ValidateBundle.
// It returns nil when the bundle with the given ID was read and found invalid:
// err is then the answer of the validation. Otherwise the validation did not
// run, and the result is the error to report: ErrBundleNotFound, or
// ErrBundleUnreadable with err as its cause.
func ValidationFault(id string, err error) error {
	if err == nil {
		return nil
	}

	var notFound ErrBundleNotFound
	if errors.As(err, &notFound) {
		return notFound
	}
	var unreadable ErrBundleUnreadable
	if errors.As(err, &unreadable) {
		return unreadable
	}

	var mismatch ErrChecksumMismatch
	var invalidManifest ErrInvalidManifest
	var unsupportedVersion ErrUnsupportedManifestVersion
	if errors.As(err, &mismatch) || errors.As(err, &invalidManifest) || errors.As(err, &unsupportedVersion) {
		return nil
	}
	return ErrBundleUnreadable{ID: id, Cause: err}
}

// isAbsent reports whether a file error means that no such file exists. A name
// that the file system cannot hold is absent too.
func isAbsent(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOTDIR) ||
		errors.Is(err, syscall.ENAMETOOLONG) ||
		errors.Is(err, syscall.EINVAL)
}
