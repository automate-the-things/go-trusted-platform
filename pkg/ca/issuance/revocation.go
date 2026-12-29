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
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// errNoRevocationSource is the cause when neither the CA nor an object store
// can say whether a certificate is revoked.
var errNoRevocationSource = errors.New("no revocation source is configured")

// ErrRevocationStatusUnknown is what every transport answers its caller when
// the lookup failed. The cause names internal hosts and stores, so it goes to
// the server's log and not into the answer.
var ErrRevocationStatusUnknown = errors.New("certificate revocation status could not be established")

// RevocationLookupError reports that a certificate's revocation status could
// not be established. It is never a verdict: the certificate may be revoked.
type RevocationLookupError struct {
	Cause error
}

func (e *RevocationLookupError) Error() string {
	return ErrRevocationStatusUnknown.Error() + ": " + e.Cause.Error()
}

func (e *RevocationLookupError) Unwrap() error { return e.Cause }

// RevocationChecker is a CA that answers whether a serial is revoked.
type RevocationChecker interface {
	IsRevoked(serial *big.Int) (bool, error)
}

// RevocationObjects reads the revocation records kept as objects.
type RevocationObjects interface {
	GetObject(ctx context.Context, req *objectstorage.GetObjectRequest) (*objectstorage.GetObjectResponse, error)
}

// RevocationRecordKeeper is a CA that exposes its object store, which holds
// the revocation records written before go-xkms v0.49; the CA keeps the later
// ones in its revocation store. The object store adds the CA's own namespace
// and path.
type RevocationRecordKeeper interface {
	ObjectStore() xkmssdk.ObjectStorage
}

// IsRevoked reports whether the serial is revoked: by the CA, by the record
// "revocations/<serial-decimal>.json" in the CA's own object store, or by a
// record of that name in objects. The CA and objects may each be nil. One
// source saying "revoked" decides it; "not revoked" needs every source to
// have given it, and any failed lookup is a *RevocationLookupError.
//
// The CA answers from its revocation store. Its object store is asked as well
// because it can hold a record of an earlier version that was not carried over
// yet, as during a rolling upgrade. A refusal of the bare name by objects,
// which the embedded catalog always gives, is no answer: it is passed over
// only when the CA's own object store was asked and has no record.
func IsRevoked(ctx context.Context, ca RevocationChecker, objects RevocationObjects, serial *big.Int) (bool, error) {
	if ca == nil && objects == nil {
		return false, &RevocationLookupError{Cause: errNoRevocationSource}
	}
	key := "revocations/" + serial.Text(10) + ".json"
	var lookupErr error
	recordsRead := false
	if ca != nil {
		revoked, err := ca.IsRevoked(serial)
		if err == nil && revoked {
			return true, nil
		}
		lookupErr = err
		if records := recordStore(ca); records != nil {
			found, err := hasRecord(ctx, records, key)
			if found {
				return true, nil
			}
			recordsRead = err == nil
			lookupErr = errors.Join(lookupErr, err)
		}
	}
	if objects != nil {
		_, err := objects.GetObject(ctx, &objectstorage.GetObjectRequest{Key: key})
		if err == nil {
			return true, nil
		}
		nameRefused := catalogCode(err) == catalog.ErrCodeKeyInvalid
		if !isMissingObject(err) && (!nameRefused || !recordsRead) {
			lookupErr = errors.Join(lookupErr, err)
		}
	}
	if lookupErr != nil {
		return false, &RevocationLookupError{Cause: lookupErr}
	}
	return false, nil
}

// recordStore returns the object store of the CA, or nil when the CA has none.
func recordStore(ca RevocationChecker) xkmssdk.ObjectStorage {
	keeper, ok := ca.(RevocationRecordKeeper)
	if !ok {
		return nil
	}
	return keeper.ObjectStore()
}

// hasRecord reports whether the store holds the key. The record's existence
// is the revocation; its content is not read.
func hasRecord(ctx context.Context, records xkmssdk.ObjectStorage, key string) (bool, error) {
	record, err := records.GetWithContext(ctx, key)
	if err == nil {
		// The record was found; a failed close changes nothing about it.
		_ = record.Close()
		return true, nil
	}
	if isMissingObject(err) {
		return false, nil
	}
	return false, err
}

// isMissingObject reports whether err says the object does not exist: an SDK
// not-found error of a remote transport, or a database not-found error. The
// object storage service answers "object not found" for every catalog
// failure, an outage included, so the catalog's own code decides when err
// carries one. Text alone never does.
func isMissingObject(err error) bool {
	if code := catalogCode(err); code != "" {
		return code == catalog.ErrCodeEntryNotFound
	}
	return baaserrors.IsNotFound(err) || quicbaas.IsDatabaseErrorCode(err, quicbaas.ErrNotFound)
}

// objectNotFound is the object storage service's wording of a failed catalog
// lookup; the cause follows it.
const objectNotFound = "object not found"

// catalogCode returns the code of the catalog error in err, or "" when there
// is none. A remote transport keeps only the text, in which the code is the
// word between the service's wording and the next colon; the text is that of
// err or of an error it wraps.
func catalogCode(err error) catalog.ErrorCode {
	var catalogErr *catalog.CatalogError
	if errors.As(err, &catalogErr) {
		return catalogErr.Code
	}
	for ; err != nil; err = errors.Unwrap(err) {
		_, cause, found := strings.Cut(err.Error(), objectNotFound+": ")
		if !found {
			continue
		}
		code, _, found := strings.Cut(cause, ":")
		if found && code != "" && strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") == "" {
			return catalog.ErrorCode(code)
		}
	}
	return ""
}
