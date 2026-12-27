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

package iam

import (
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	iamsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/iam"
)

// refusalReason returns why status does not report success.
func refusalReason(status *iamsvc.OperationStatus) string {
	if status == nil {
		return cli.RefusalReason("")
	}
	return cli.RefusalReason(status.Message)
}

// checkStatus returns an error when a reply does not report success, so a
// refused operation makes the command exit non-zero in every output format.
// msg names the failed operation. The caller has printed the reply in format,
// so a refusal is not described again. A reply without a status says so only
// in the table line, so in the other formats it is still to be described.
func checkStatus(format cli.OutputFormat, msg string, status *iamsvc.OperationStatus) error {
	if status != nil && status.Success {
		return nil
	}
	err := &WrappedError{Msg: msg, Err: &MessageError{Msg: refusalReason(status)}}
	if status == nil && format != cli.OutputFormatTable {
		return err
	}
	return &cli.RenderedError{Err: err}
}
