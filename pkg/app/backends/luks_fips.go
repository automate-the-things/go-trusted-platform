// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package backends

import (
	"errors"
	"fmt"
	"strconv"

	luks2 "github.com/jeremyhahn/go-luks2/pkg/luks2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/fips"
)

// luksFIPSActive reports whether the shared FIPS keyslot policy is active for
// the keyslots this daemon writes. The rule itself is fips.KeyslotPolicyActive.
func luksFIPSActive() bool {
	return fips.KeyslotPolicyActive()
}

// resolveLUKSKeyslotPolicy applies the shared FIPS keyslot policy to the KDF
// and hash of a keyslot about to be written.
func resolveLUKSKeyslotPolicy(kdfType, hash *string) error {
	return fips.ResolveKeyslotPolicy(kdfType, hash)
}

// fipsAddKeyOptions builds AddKeyOptions with the platform's FIPS keyslot
// policy already applied.
//
// The daemon's LUKS API previously called luks2.AddKey with nil options on
// every enrolment path. go-luks2 documents an unset KDF as defaulting to
// argon2id and does not consult /proc/sys/crypto/fips_enabled itself, so those
// calls persisted non-approved keyslots on a FIPS-activated host — the public
// API being the surface most likely to be used, and the one where it mattered
// most.
//
// Outside FIPS this returns options that leave everything empty, so go-luks2's
// own defaults apply exactly as before.
func fipsAddKeyOptions() (*luks2.AddKeyOptions, error) {
	opts := &luks2.AddKeyOptions{}
	if err := resolveLUKSKeyslotPolicy(&opts.KDFType, &opts.Hash); err != nil {
		return nil, err
	}
	return opts, nil
}

// fipsRecoveryKeyPolicy applies the same keyslot policy to a recovery key.
//
// RecoveryKeyOptions carries a KDFType that go-luks2 also defaults to argon2id,
// and it has no hash field, so only the KDF is resolved. A recovery key is a
// keyslot like any other — it unlocks the volume — so leaving it outside the
// policy would have left a FIPS-activated system with one non-approved keyslot
// among approved ones, which is the same exposure with a smaller blast radius.
func fipsRecoveryKeyPolicy(kdfType *string) error {
	var noHash string
	return resolveLUKSKeyslotPolicy(kdfType, &noHash)
}

// ErrLUKSRotationKDFNotApproved indicates ChangePassphrase refused, under the
// FIPS keyslot policy, to rotate a keyslot whose KDF or PBKDF2 hash the policy
// does not approve (argon2id, argon2i, PBKDF2 with SHA-1), or whose KDF it
// cannot read. go-luks2 ChangeKey keeps the slot's KDF, so the rotation would
// write another such keyslot (#28). The wrapped error names the cause.
var ErrLUKSRotationKDFNotApproved = errors.New("luks backend: passphrase rotation refused: the keyslot KDF is not FIPS-approved")

// checkLUKSRotationKDF refuses the rotation of keyslot slot on device when the
// FIPS keyslot policy would not approve the KDF go-luks2 ChangeKey carries
// forward into the rotated slot. It fails closed: an unreadable header, a slot
// that is not on the volume, a slot with no KDF and a PBKDF2 slot that names no
// hash are refused, as are the KDFs and hashes fips.ValidateKeyslotForMode
// refuses or does not know.
func checkLUKSRotationKDF(device string, slot int32) error {
	_, meta, err := luks2.ReadHeader(device)
	if err != nil {
		return fmt.Errorf("%w: keyslot %d: read the LUKS2 header of %s: %w", ErrLUKSRotationKDFNotApproved, slot, device, err)
	}
	ks := meta.Keyslots[strconv.Itoa(int(slot))]
	if ks == nil || ks.KDF == nil {
		return fmt.Errorf("%w: keyslot %d: no KDF on %s", ErrLUKSRotationKDFNotApproved, slot, device)
	}
	if ks.KDF.Type == fips.KDFPBKDF2 && ks.KDF.Hash == "" {
		return fmt.Errorf("%w: keyslot %d: PBKDF2 names no hash", ErrLUKSRotationKDFNotApproved, slot)
	}
	if err := fips.ValidateKeyslotForMode(ks.KDF.Type, ks.KDF.Hash, true); err != nil {
		return fmt.Errorf("%w: keyslot %d: %w", ErrLUKSRotationKDFNotApproved, slot, err)
	}
	return nil
}
