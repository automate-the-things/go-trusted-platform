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

//go:build codec_msgpack

package quic

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// daemonCertificateSummary and daemonCAInfo have the fields of the structs in
// pkg/api/quic/ca_handlers.go, whose Go names are the keys on the wire.
type daemonCertificateSummary struct {
	Serial, CommonName, Issuer string
	NotBefore, NotAfter        int64
	Status, KeyAlgorithm       string
}

type daemonCAInfo struct {
	CommonName                    string
	IsInitialized, IsIntermediate bool
	DefaultAlgorithm              string
	DefaultValidity               int32
	RootCert                      *daemonCertificateSummary
	Intermediates                 []*daemonCertificateSummary
	Timestamp                     int64
}

// TestGetCAInfo_DecodesTheDaemonsFlatBody sends the call through the adapter
// and wants the message gRPC sends.
func TestGetCAInfo_DecodesTheDaemonsFlatBody(t *testing.T) {
	payload, err := quicwire.EncodePayload(&daemonCAInfo{
		CommonName: "Issuing CA", IsInitialized: true, IsIntermediate: true,
		DefaultAlgorithm: "ECDSA-P256", DefaultValidity: 365,
		RootCert: &daemonCertificateSummary{
			Serial: "1", CommonName: "Root CA", Issuer: "Root CA",
			NotBefore: 1700000000, NotAfter: 1800000000, Status: "VALID", KeyAlgorithm: "ECDSA",
		},
		Intermediates: []*daemonCertificateSummary{{Serial: "2", Status: "REVOKED", KeyAlgorithm: "RSA"}},
		Timestamp:     1798505936,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn := newConnWithSender(t, &recordingSender{respPayload: payload})
	got := &platformv1.GetCAInfoResponse{}
	if err := conn.Invoke(context.Background(), platformv1.CAService_GetCAInfo_FullMethodName, &platformv1.GetCAInfoRequest{}, got); err != nil {
		t.Fatal(err)
	}
	at := func(unix int64) *timestamppb.Timestamp { return timestamppb.New(time.Unix(unix, 0)) }
	want := &platformv1.GetCAInfoResponse{
		CaInfo: &platformv1.CAInfo{
			CommonName: "Issuing CA", IsInitialized: true, IsIntermediate: true,
			DefaultAlgorithm: "ECDSA-P256", DefaultValidityDays: 365,
			RootCert: &platformv1.CertificateSummary{
				Serial: "1", CommonName: "Root CA", Issuer: "Root CA", NotBefore: at(1700000000), NotAfter: at(1800000000),
				Status:       platformv1.CertificateStatus_CERTIFICATE_STATUS_VALID,
				KeyAlgorithm: platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256,
			},
			Intermediates: []*platformv1.CertificateSummary{{
				Serial: "2", NotBefore: at(0), NotAfter: at(0),
				Status:       platformv1.CertificateStatus_CERTIFICATE_STATUS_REVOKED,
				KeyAlgorithm: platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_2048,
			}},
		},
		Timestamp: at(1798505936),
	}
	if !proto.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
