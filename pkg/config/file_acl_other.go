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

//go:build !linux

package config

import (
	"errors"
	"os"
)

// canExchange says that the system has no call that exchanges two files in one
// step, or none that is used here.
const canExchange = false

func exchangePaths(a, b string) error {
	return &os.LinkError{Op: "exchange", Old: a, New: b, Err: errors.ErrUnsupported}
}

// findWriter: the system does not tell who has a file open.
func findWriter(*os.File) writerState { return writerUnknown }

// readAccessACL finds no ACL: only Linux keeps a file's access ACL in the
// extended attribute that a rollback carries over.
func readAccessACL(*os.File) ([]byte, error) { return nil, nil }

// writeAccessACL does nothing; see readAccessACL.
func writeAccessACL(*os.File, []byte) error { return nil }
