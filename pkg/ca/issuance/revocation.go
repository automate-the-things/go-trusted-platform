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

	"github.com/jeremyhahn/go-quicbaas/pkg/catalog"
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

// IsRevoked reports whether the serial is revoked, by the CA or by a
// revocation record at "revocations/<serial-decimal>.json" in the object
// store. Either source may be nil. One source saying "revoked" decides it;
// "not revoked" needs every source that can hold the answer to have given
// it, and any failed lookup is a *RevocationLookupError. A store that refuses
// the record's name cannot hold the record: the CA's answer then stands
// alone, and without a CA nothing was established.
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
		nameRefused := catalogCode(err) == catalog.ErrCodeKeyInvalid
		if !isMissingObject(err) && (!nameRefused || ca == nil) {
			lookupErr = errors.Join(lookupErr, err)
		}
	}
	if lookupErr != nil {
		return false, &RevocationLookupError{Cause: lookupErr}
	}
	return false, nil
}

// isMissingObject reports whether err says the object does not exist. Remote
// transports answer an SDK not-found error, the embedded one a database error
// and an object store adapter only text. The object storage service answers
// "object not found" for every catalog failure, an outage included, so the
// catalog's own code decides when err carries one. A bare "not found" is not
// enough: a missing host or service is an outage. Neither is "key not found":
// a backend says it for a record the catalog lists but the backend has lost.
func isMissingObject(err error) bool {
	if code := catalogCode(err); code != "" {
		return code == catalog.ErrCodeEntryNotFound
	}
	return baaserrors.IsNotFound(err) || quicbaas.IsDatabaseErrorCode(err, quicbaas.ErrNotFound) ||
		strings.Contains(strings.ToLower(err.Error()), objectNotFound)
}

// objectNotFound is the object storage service's wording of a failed catalog
// lookup; the cause follows it.
const objectNotFound = "object not found"

// catalogCode returns the code of the catalog error in err, or "" when there
// is none. A remote transport keeps only the text, in which the code is the
// word between the service's wording and the next colon.
func catalogCode(err error) catalog.ErrorCode {
	var catalogErr *catalog.CatalogError
	if errors.As(err, &catalogErr) {
		return catalogErr.Code
	}
	_, cause, found := strings.Cut(err.Error(), objectNotFound+": ")
	if !found {
		return ""
	}
	code, _, found := strings.Cut(cause, ":")
	if !found || strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") != "" {
		return ""
	}
	return catalog.ErrorCode(code)
}
