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

package rest

import (
	"encoding/json"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/internal/cawire"
)

// caSummaryWire is one certificate in the node's CA info body.
type caSummaryWire struct {
	Serial       string `json:"serial"`
	CommonName   string `json:"common_name"`
	Issuer       string `json:"issuer"`
	NotBefore    int64  `json:"not_before"`
	NotAfter     int64  `json:"not_after"`
	Status       string `json:"status"`
	KeyAlgorithm string `json:"key_algorithm"`
}

// caInfoWire is the node's body of GET /api/v1/ca/info: the CA's fields at the
// top level, times in unix seconds and enums as the CA's own names.
type caInfoWire struct {
	CommonName       string          `json:"common_name"`
	IsInitialized    bool            `json:"is_initialized"`
	IsIntermediate   bool            `json:"is_intermediate"`
	RootCert         *caSummaryWire  `json:"root_cert"`
	Intermediates    []caSummaryWire `json:"intermediates"`
	DefaultAlgorithm string          `json:"default_algorithm"`
	DefaultValidity  int32           `json:"default_validity_days"`
	Timestamp        int64           `json:"timestamp"`
}

func init() {
	restResponseDecoders[platformv1.CAService_GetCAInfo_FullMethodName] =
		wireDecoder(platformv1.CAService_GetCAInfo_FullMethodName, decodeCAInfo)
}

// decodeCAInfo reads the CA info of either server: the web service wraps it in
// caInfo as protojson, the node sends it flat.
func decodeCAInfo(raw []byte) (*platformv1.GetCAInfoResponse, error) {
	var wrapped struct {
		CamelCase json.RawMessage `json:"caInfo"`
		SnakeCase json.RawMessage `json:"ca_info"`
	}
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	if len(wrapped.CamelCase) > 0 || len(wrapped.SnakeCase) > 0 {
		out := &platformv1.GetCAInfoResponse{}
		if err := decodeJSONResult(raw, out); err != nil {
			return nil, ErrUnmarshalFailed{Err: err}
		}
		return out, nil
	}

	var wire caInfoWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	info := &platformv1.CAInfo{
		CommonName:          wire.CommonName,
		IsInitialized:       wire.IsInitialized,
		IsIntermediate:      wire.IsIntermediate,
		RootCert:            wire.RootCert.toProto(),
		DefaultAlgorithm:    wire.DefaultAlgorithm,
		DefaultValidityDays: wire.DefaultValidity,
	}
	for i := range wire.Intermediates {
		info.Intermediates = append(info.Intermediates, wire.Intermediates[i].toProto())
	}
	return &platformv1.GetCAInfoResponse{CaInfo: info, Timestamp: cawire.Time(wire.Timestamp)}, nil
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
