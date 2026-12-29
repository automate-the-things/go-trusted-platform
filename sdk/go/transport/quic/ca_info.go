// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package quic

import (
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/internal/cawire"
)

// caSummaryWire mirrors the daemon's CertificateSummary.
type caSummaryWire struct {
	Serial       string `codec:"serial"`
	CommonName   string `codec:"common_name"`
	Issuer       string `codec:"issuer"`
	NotBefore    int64  `codec:"not_before"`
	NotAfter     int64  `codec:"not_after"`
	Status       string `codec:"status"`
	KeyAlgorithm string `codec:"key_algorithm"`
}

// caInfoWire mirrors the daemon's CAInfoResponse: the CA's fields at the top
// level, times in unix seconds and enums as the CA's own names.
type caInfoWire struct {
	CommonName       string           `codec:"common_name"`
	IsInitialized    bool             `codec:"is_initialized"`
	IsIntermediate   bool             `codec:"is_intermediate"`
	DefaultAlgorithm string           `codec:"default_algorithm"`
	DefaultValidity  int32            `codec:"default_validity"`
	RootCert         *caSummaryWire   `codec:"root_cert"`
	Intermediates    []*caSummaryWire `codec:"intermediates"`
	Timestamp        int64            `codec:"timestamp"`
}

func init() {
	methodResponseDecoders[platformv1.CAService_GetCAInfo_FullMethodName] =
		responseDecoder(platformv1.CAService_GetCAInfo_FullMethodName, applyCAInfo)
}

// applyCAInfo places the daemon's flat CA info on GetCAInfoResponse.
func applyCAInfo(wire *caInfoWire, out *platformv1.GetCAInfoResponse) error {
	info := &platformv1.CAInfo{
		CommonName:          wire.CommonName,
		IsInitialized:       wire.IsInitialized,
		IsIntermediate:      wire.IsIntermediate,
		RootCert:            wire.RootCert.toProto(),
		DefaultAlgorithm:    wire.DefaultAlgorithm,
		DefaultValidityDays: wire.DefaultValidity,
	}
	for _, c := range wire.Intermediates {
		info.Intermediates = append(info.Intermediates, c.toProto())
	}
	out.CaInfo = info
	out.Timestamp = cawire.Time(wire.Timestamp)
	return nil
}

// toProto converts the summary to the message gRPC sends; nil stays nil.
func (c *caSummaryWire) toProto() *platformv1.CertificateSummary {
	if c == nil {
		return nil
	}
	return &platformv1.CertificateSummary{
		Serial:       c.Serial,
		CommonName:   c.CommonName,
		Issuer:       c.Issuer,
		NotBefore:    cawire.Time(c.NotBefore),
		NotAfter:     cawire.Time(c.NotAfter),
		Status:       cawire.Status(c.Status),
		KeyAlgorithm: cawire.KeyAlgorithm(c.KeyAlgorithm),
	}
}
