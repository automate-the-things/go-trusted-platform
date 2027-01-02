// Copyright (c) 2024 Jeremy Hahn
// Copyright (c) 2024 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed under the GNU Affero General Public
// License v3.0 and a Commercial License. See LICENSE file in the root
// directory.

package commands

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTypedErrors_SayWhatFailedAndKeepTheirCause(t *testing.T) {
	cause := &MessageError{Msg: "boom"}
	cases := []struct {
		name  string
		err   error
		want  string
		wraps bool
	}{
		{name: "provision missing SDK", err: ErrProvisionMissingSDK{}, want: "quicbaas SDK client is required"},
		{name: "provision missing CA", err: ErrProvisionMissingCA{}, want: "CA trust pool provider is required"},
		{name: "provision issue", err: ErrProvisionIssue{Role: "server", Cause: cause}, want: "server certificate issuance failed: boom", wraps: true},
		{name: "provision persist", err: ErrProvisionPersist{Path: "/x/cert.pem", Cause: cause}, want: "failed to persist /x/cert.pem: boom", wraps: true},
		{name: "TLS requires app", err: ErrTLSIdentityRequiresApp{}, want: "requires an initialized app"},
		{name: "TLS requires config", err: ErrTLSIdentityRequiresConfig{}, want: "requires a daemon config"},
		{name: "TLS requires platform dir", err: ErrTLSIdentityRequiresPlatformDir{}, want: "requires a platform directory"},
		{name: "TLS not provisioned", err: ErrTLSIdentityNotProvisioned{}, want: "was not provisioned"},
		{name: "TLS keystore", err: ErrTLSIdentityKeystore{Op: "load", Cause: cause}, want: "keystore load failed: boom", wraps: true},
		{name: "migration TLS no CA", err: ErrMigrationTLSNoCA{}, want: "certificate authority is not configured"},
		{name: "migration TLS issue", err: ErrMigrationTLSIssue{Role: "client", Cause: cause}, want: "client certificate issuance failed: boom", wraps: true},
		{name: "migration TLS write", err: ErrMigrationTLSWrite{Path: "/x/key.pem", Cause: cause}, want: "failed to write /x/key.pem: boom", wraps: true},
		{name: "migration peer", err: ErrMigrationPeer{Op: "prepare", Cause: cause}, want: "prepare failed: boom", wraps: true},
		{name: "migration peer rejected", err: ErrMigrationPeerRejected{Op: "finalize", Message: "no room"}, want: "finalize rejected by destination: no room"},
		{name: "desired config decode", err: &ErrDesiredConfigDecode{Key: "gateway.desired", Cause: cause}, want: "gateway.desired does not decode as a desired config: boom"},
		{name: "desired VPN configured", err: &ErrDesiredVPNConfigured{Key: "gateway.vpn"}, want: "gateway.vpn is managed through VPNService"},
		{name: "vTPM CA", err: ErrNilVTPMCA{}, want: "certificate authority is not configured"},
		{name: "caller anchors empty", err: ErrCallerAnchorsEmpty{Path: "/x/ca.pem"}, want: "/x/ca.pem contains no CA certificate"},
		{name: "caller anchors unreadable", err: ErrCallerAnchorsUnreadable{Path: "/x/ca.pem", Cause: cause}, want: "/x/ca.pem is unusable: boom", wraps: true},
		{name: "message", err: &MessageError{Msg: "plain"}, want: "plain"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Contains(t, tc.err.Error(), tc.want)
			if tc.wraps {
				assert.ErrorIs(t, tc.err, cause)
			}
		})
	}
}
