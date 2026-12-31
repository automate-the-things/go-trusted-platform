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

// Package deviceclass classifies the errors of the device and profile services
// for the REST handlers that call them, so the webservice router and the
// daemon-only routes answer one error with one status.
package deviceclass

import (
	"errors"

	"google.golang.org/grpc/codes"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/errclass"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// Code returns the class of a device or profile service error:
// InvalidArgument, NotFound, AlreadyExists, or Internal for everything else.
// The error's type decides, never its text, so a storage fault that says
// "not found" is Internal. A nil error is OK.
func Code(err error) codes.Code {
	switch {
	case err == nil:
		return codes.OK
	case isValidation(err), isInvalidID(err):
		return codes.InvalidArgument
	case isNotFound(err):
		return codes.NotFound
	case isAlreadyExists(err):
		return codes.AlreadyExists
	default:
		return codes.Internal
	}
}

// isNotFound reports whether err is a typed miss: the DAO's own, the
// datastore's, or the store's.
func isNotFound(err error) bool {
	var (
		byID    quicbaas.ErrNotFound
		byIndex quicbaas.ErrNotFoundByIndex
	)
	return errors.As(err, &byID) ||
		errors.As(err, &byIndex) ||
		errors.Is(err, datastore.ErrRecordNotFound) ||
		errclass.Code(err) == codes.NotFound
}

// isAlreadyExists reports whether err is a taken device serial or profile ID,
// or a typed refusal of the store to write over what it holds.
func isAlreadyExists(err error) bool {
	var serialTaken device.ErrDeviceSerialExists
	var profileTaken device.ErrProfileIDTaken
	return errors.As(err, &serialTaken) || errors.As(err, &profileTaken) || errclass.Code(err) == codes.AlreadyExists
}

// isInvalidID reports whether err is the device or the profile service's
// refusal of an unusable ID.
func isInvalidID(err error) bool {
	var profileID device.ErrInvalidProfileID
	return errors.Is(err, device.ErrInvalidDeviceID) || errors.As(err, &profileID)
}

// isValidation reports whether err is one of the typed refusals the device or
// the profile service returns for a request the caller must correct.
func isValidation(err error) bool {
	var (
		vlans       device.ErrProfileVLANsNotDistinct
		retired     device.ErrRetiredNetworkKey
		tlsName     device.ErrTLSServerNameClearConflict
		diceID      entities.ErrInvalidDICEDeviceID
		fwHash      entities.ErrInvalidGoldenFWHash
		deviceClass entities.ErrInvalidDeviceClass
		networkPort device.ErrNetworkPortNotAssignable
	)
	return errors.As(err, &vlans) ||
		errors.As(err, &networkPort) ||
		errors.As(err, &retired) ||
		errors.As(err, &tlsName) ||
		errors.As(err, &diceID) ||
		errors.As(err, &fwHash) ||
		errors.As(err, &deviceClass)
}
