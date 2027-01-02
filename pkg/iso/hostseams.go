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

package iso

import "os"

// closeOutput closes a file the build has written. The close reports a write
// the file system took but could not store, so callers check it before they
// publish the file. A var so tests can make it fail.
var closeOutput = (*os.File).Close

// syncOutput puts a file the build has written, or the folder it took its name
// in, on the disk. A var so tests can see the order and make it fail.
var syncOutput = (*os.File).Sync
