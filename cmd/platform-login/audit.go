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

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

const (
	// auditLogPath is the audit log of a node's own programs, the path the
	// boot program's configuration names (pkg/boot/commands).
	auditLogPath = "/var/log/platformd/audit.log"

	// kernelLogPath takes the record when the audit log cannot.
	kernelLogPath = "/dev/kmsg"

	auditEvent      = "console-login"
	outcomeAccepted = "accepted"
	outcomeRefused  = "refused"
)

// auditRecord is one login, accepted or refused. It holds no PIN.
type auditRecord struct {
	Time       time.Time `json:"time"`
	Event      string    `json:"event"`
	Outcome    string    `json:"outcome"`
	Account    string    `json:"account"`
	Credential string    `json:"credential"`
	Terminal   string    `json:"terminal,omitempty"`
	Reason     string    `json:"reason,omitempty"`
}

// auditTrail appends the records of one terminal, one JSON document per line.
type auditTrail struct {
	path      string
	kernelLog string
	terminal  string
}

// record appends rec to the audit log and, when that fails (a full or
// read-only disk), writes it to the kernel log. It needs neither the network
// nor platformd.
func (t *auditTrail) record(rec auditRecord) error {
	rec.Time = time.Now().UTC()
	rec.Event = auditEvent
	rec.Terminal = t.terminal
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	logErr := os.MkdirAll(filepath.Dir(t.path), 0o750)
	if logErr == nil {
		logErr = writeLine(t.path, os.O_CREATE|os.O_APPEND, line, true)
	}
	if logErr == nil {
		return nil
	}
	if kernelErr := writeLine(t.kernelLog, 0, append([]byte("platform-login: "), line...), false); kernelErr != nil {
		return errors.Join(logErr, kernelErr)
	}
	return nil
}

// writeLine writes line to path in one call.
func writeLine(path string, flags int, line []byte, sync bool) error {
	f, err := os.OpenFile(path, os.O_WRONLY|flags, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	if err == nil && sync {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
