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

package installer

import (
	"fmt"
	"os"
	"path/filepath"
)

// TPMPolicyRecordName is the file name of the `.tpmpolicy` binding record,
// kept on the ESP beside the sealed object it binds (SPEC, installer row).
const TPMPolicyRecordName = ".tpmpolicy"

// tpmPolicyRecordTempPattern names the temporary file a write stages the new
// record in, in the record's own directory so the rename never crosses a
// filesystem.
const tpmPolicyRecordTempPattern = ".tpmpolicy.tmp-*"

// tpmPolicyRecordRename is os.Rename in production. A test substitutes it to
// stop a write between the durable temporary file and the rename, the window a
// crash or power loss can hit.
var tpmPolicyRecordRename = os.Rename

// WriteTPMPolicyRecord replaces the `.tpmpolicy` binding record at path with
// record, atomically: the bytes go to a temporary file in the same directory,
// which is fsynced, renamed over path, and then the directory is fsynced so the
// new name survives power loss. A failure at any step before the rename leaves
// the previous record byte-for-byte in place and removes the temporary file; a
// reader sees either the old record or the new one, never a partial file.
//
// The record is opaque here. Its format, version and integrity belong to the
// go-xkms record codec (docs/plans/1692.md, "The `.tpmpolicy` binding record");
// this function never parses it. An empty record is refused, because no codec
// version encodes to zero bytes and writing one would destroy the binding.
func WriteTPMPolicyRecord(path string, record []byte) (err error) {
	if path == "" {
		return ErrTPM("the .tpmpolicy record path is empty", nil)
	}
	if len(record) == 0 {
		return ErrTPM("refusing to write an empty .tpmpolicy record to "+path+
			"; the previous record is left in place", nil)
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, tpmPolicyRecordTempPattern)
	if err != nil {
		return ErrTPM("cannot create the temporary .tpmpolicy record in "+dir, err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			if removeErr := os.Remove(tmpPath); removeErr != nil && !os.IsNotExist(removeErr) && err != nil {
				err = fmt.Errorf("%w (and the temporary file %s was not removed: %v)", err, tmpPath, removeErr)
			}
		}
	}()

	if _, err := tmp.Write(record); err != nil {
		return ErrTPM("cannot write the temporary .tpmpolicy record "+tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		return ErrTPM("fsync of the temporary .tpmpolicy record "+tmpPath+" failed", err)
	}
	if err := tmp.Close(); err != nil {
		return ErrTPM("cannot close the temporary .tpmpolicy record "+tmpPath, err)
	}
	if err := tpmPolicyRecordRename(tmpPath, path); err != nil {
		return ErrTPM("cannot rename the new .tpmpolicy record over "+path+
			"; the previous record is left in place", err)
	}
	renamed = true

	d, err := os.Open(dir)
	if err != nil {
		return ErrTPM("cannot open "+dir+" to fsync the new .tpmpolicy record's name", err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return ErrTPM("fsync of "+dir+" after replacing the .tpmpolicy record failed", err)
	}
	return nil
}

// ReadTPMPolicyRecord returns the bytes of the `.tpmpolicy` binding record at
// path, unparsed: decoding, and refusing an unknown version, is the go-xkms
// codec's. A missing record is returned as an error that matches
// os.ErrNotExist under errors.Is, so a caller can tell "never written" from a
// read failure.
func ReadTPMPolicyRecord(path string) ([]byte, error) {
	if path == "" {
		return nil, ErrTPM("the .tpmpolicy record path is empty", nil)
	}
	record, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrTPM("cannot read the .tpmpolicy record "+path, err)
	}
	return record, nil
}
