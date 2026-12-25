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

package issuance

import (
	"context"
	"errors"
	"math/big"
	"strings"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	baaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
)

// errNoRevocationSource is the cause when neither the CA nor an object store
// can say whether a certificate is revoked.
var errNoRevocationSource = errors.New("no revocation source is configured")

// RevocationLookupError reports that a certificate's revocation status could
// not be established. It is never a verdict: the certificate may be revoked.
type RevocationLookupError struct {
	Cause error
}

func (e *RevocationLookupError) Error() string {
	return "certificate revocation status could not be established: " + e.Cause.Error()
}

func (e *RevocationLookupError) Unwrap() error { return e.Cause }

// RevocationChecker is a CA that answers whether a serial is revoked.
type RevocationChecker interface {
	IsRevoked(serial *big.Int) (bool, error)
}

// RevocationObjects reads the records the CA writes when it revokes.
type RevocationObjects interface {
	GetObject(ctx context.Context, req *objectstorage.GetObjectRequest) (*objectstorage.GetObjectResponse, error)
}

// IsRevoked reports whether the serial is revoked, by the CA or by the
// revocation record it stores at "revocations/<serial-decimal>.json": the
// CA's own answer comes from memory that Revoke does not update. Either
// source may be nil. One source saying "revoked" decides it; "not revoked"
// needs every configured source to have answered, and any failed lookup is a
// *RevocationLookupError.
func IsRevoked(ctx context.Context, ca RevocationChecker, objects RevocationObjects, serial *big.Int) (bool, error) {
	if ca == nil && objects == nil {
		return false, &RevocationLookupError{Cause: errNoRevocationSource}
	}
	var lookupErr error
	if ca != nil {
		revoked, err := ca.IsRevoked(serial)
		if err == nil && revoked {
			return true, nil
		}
		lookupErr = err
	}
	if objects != nil {
		_, err := objects.GetObject(ctx, &objectstorage.GetObjectRequest{
			Key: "revocations/" + serial.Text(10) + ".json",
		})
		if err == nil {
			return true, nil
		}
		if !isMissingObject(err) {
			lookupErr = errors.Join(lookupErr, err)
		}
	}
	if lookupErr != nil {
		return false, &RevocationLookupError{Cause: lookupErr}
	}
	return false, nil
}

// isMissingObject reports whether err says the object does not exist. Remote
// transports answer an SDK not-found error and the embedded one a database
// error; the object stores behind them answer only text. A bare "not found"
// is not enough: a missing host or service is an outage, not a miss.
func isMissingObject(err error) bool {
	if baaserrors.IsNotFound(err) || quicbaas.IsDatabaseErrorCode(err, quicbaas.ErrNotFound) {
		return true
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "object not found") || strings.Contains(text, "key not found")
}
