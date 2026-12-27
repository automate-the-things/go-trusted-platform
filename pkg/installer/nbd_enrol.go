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

//go:build nbd

package installer

import "context"

// enrollNBDIdentity enrols a diskless-nbd node before its first attach: the
// export authenticates the node by its IDevID, so the installer refuses to
// use the export until the node holds one. It runs before the TPM clear and
// before any disk is touched, so a failed enrollment changes no disk.
func (i *installer) enrollNBDIdentity(ctx context.Context) error {
	if i.enroller == nil {
		return ErrEnrollment("refusing to attach the NBD export", &EnrollmentError{
			Reason: "no enrollment client is configured",
		})
	}
	idevid, err := i.enroller.EnrollIdentity(ctx)
	if err != nil {
		return ErrEnrollment("refusing to attach the NBD export", &EnrollmentError{
			Reason: "enrollment failed",
			Err:    err,
		})
	}
	if idevid == nil {
		return ErrEnrollment("refusing to attach the NBD export", &EnrollmentError{
			Reason: "enrollment returned no IDevID certificate",
		})
	}
	i.logger.Info("[INSTALLER] diskless-nbd node enrolled",
		"idevid_subject", idevid.Subject.CommonName,
		"idevid_serial", idevid.SerialNumber.String())
	return nil
}
