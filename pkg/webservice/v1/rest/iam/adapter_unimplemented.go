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
	"errors"

	qberrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// verbRefused reports whether err is the backend's refusal of the verb
// itself (docs/plans/3336.md row 9), by its code or type only, never its
// text: an SDK error decides by its own code first, then a gRPC status,
// and with neither, the embedded transport's UnknownMethodError.
func verbRefused(err error) bool {
	var qb *qberrors.QBError
	if errors.As(err, &qb) {
		return qb.Code == qberrors.CodeUnimplemented
	}
	if st, ok := status.FromError(err); ok {
		return st.Code() == codes.Unimplemented
	}
	var unknown *embedded.UnknownMethodError
	return errors.As(err, &unknown)
}

// appOperationUnsupported types an application verb's failure err that
// verbRefused reads as the backend refusing the verb (Update or
// RotateSecret): it records op as unsupported and returns
// ErrAppOperationUnsupported, which the handler answers 501 under a fixed
// body. Any other error is returned unchanged.
func (a *QuicBaaSIAMAdapter) appOperationUnsupported(op, verb string, err error) error {
	if err == nil || !verbRefused(err) {
		return err
	}
	a.noteUnsupported(op, err)
	return ErrAppOperationUnsupported{Op: verb, Err: err}
}
