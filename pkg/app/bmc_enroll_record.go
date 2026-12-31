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

package app

import (
	"crypto/x509"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// nextBMCEnrollment returns the enrollment record a finished ceremony stores.
// It starts from prev, so a step that was skipped keeps what an earlier
// ceremony recorded. newLeaf is the certificate this ceremony deployed, or nil
// when it did not replace the certificate. prev is not changed and may be nil.
func nextBMCEnrollment(prev *entities.BMCEnrollment, result *BMCEnrollResult, newLeaf *x509.Certificate, tlsaPublished bool) *entities.BMCEnrollment {
	var old, next entities.BMCEnrollment
	if prev != nil {
		old, next = *prev, *prev
	}
	next.EnrolledAt = time.Now().UTC()
	next.Host = result.Hostname
	next.Port = bmcEndpointPort(result.Endpoint)
	if old.Port == 0 && old.DNSName != "" && !ownsBareAddress(next.Port) {
		// The earlier ceremony published its TLSA records under port 443.
		next.LegacyTLSAName = old.DNSName
		next.LegacyTLSAPin = old.PinSPKISHA256
	}

	captured := result.FactoryCertMeta
	// A certificate with a recorded serial was issued by the platform. When the
	// BMC still serves it, the captured one is not the factory certificate.
	servesPlatformCert := old.CertSerial != "" && captured.SPKISHA256 == old.PinSPKISHA256
	if captured.SHA256 != "" && !servesPlatformCert {
		next.FactoryCertSHA256 = captured.SHA256
	}

	if result.DNSName != "" && result.DNSName != old.DNSName {
		// The TLSA records of the earlier ceremony are under the old name.
		next.DNSName = result.DNSName
		next.TLSAPublished = false
	}

	switch {
	case newLeaf != nil:
		next.PinSPKISHA256 = result.PinSPKISHA256
		next.CertSerial = newLeaf.SerialNumber.String()
		next.CertNotAfter = newLeaf.NotAfter
		next.TLSAPublished = tlsaPublished
	case result.PinSPKISHA256 != "" && result.PinSPKISHA256 != old.PinSPKISHA256:
		// The BMC serves another certificate than the recorded one.
		next.PinSPKISHA256 = result.PinSPKISHA256
		next.CertSerial = ""
		next.CertNotAfter = time.Time{}
		next.TLSAPublished = false
	}
	return &next
}
