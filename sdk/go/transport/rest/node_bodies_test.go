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
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// invokeAgainstBody sends an RPC to a server that answers with body.
func invokeAgainstBody(t *testing.T, method string, body []byte, req, reply proto.Message) error {
	t.Helper()
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
	return a.Connection().Invoke(context.Background(), method, req, reply)
}

// TestGetCAInfo_DecodesBothServers reads the node's flat body and the web
// service's protojson into the same message.
func TestGetCAInfo_DecodesBothServers(t *testing.T) {
	want := &platformv1.GetCAInfoResponse{
		CaInfo: &platformv1.CAInfo{
			CommonName: "Issuing CA", IsInitialized: true, IsIntermediate: true,
			RootCert: &platformv1.CertificateSummary{
				Serial: "1", CommonName: "Root CA", Issuer: "Root CA",
				NotBefore: timestamppb.New(time.Unix(1700000000, 0)), NotAfter: timestamppb.New(time.Unix(1800000000, 0)),
				Status:       platformv1.CertificateStatus_CERTIFICATE_STATUS_VALID,
				KeyAlgorithm: platformv1.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256,
			},
			Intermediates: []*platformv1.CertificateSummary{{
				Serial: "2", CommonName: "Issuing CA", Issuer: "Root CA",
				NotBefore: timestamppb.New(time.Unix(1700000001, 0)), NotAfter: timestamppb.New(time.Unix(1700000002, 0)),
				Status:       platformv1.CertificateStatus_CERTIFICATE_STATUS_EXPIRED,
				KeyAlgorithm: platformv1.KeyAlgorithm_KEY_ALGORITHM_RSA_2048,
			}},
			DefaultAlgorithm: "ECDSA-P256", DefaultValidityDays: 365,
		},
		Timestamp: timestamppb.New(time.Unix(1798505936, 0)),
	}
	wrapped, err := protojson.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"web service": wrapped,
		"node": []byte(`{"common_name":"Issuing CA","is_initialized":true,"is_intermediate":true,
			"root_cert":{"serial":"1","common_name":"Root CA","issuer":"Root CA","not_before":1700000000,"not_after":1800000000,"status":"VALID","key_algorithm":"ECDSA"},
			"intermediates":[{"serial":"2","common_name":"Issuing CA","issuer":"Root CA","not_before":1700000001,"not_after":1700000002,"status":"EXPIRED","key_algorithm":"RSA"}],
			"default_algorithm":"ECDSA-P256","default_validity_days":365,"timestamp":1798505936}`),
	} {
		t.Run(name, func(t *testing.T) {
			got := &platformv1.GetCAInfoResponse{}
			if err := invokeAgainstBody(t, platformv1.CAService_GetCAInfo_FullMethodName, body, &platformv1.GetCAInfoRequest{}, got); err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(got, want) {
				t.Errorf("got  %v\nwant %v", got, want)
			}
		})
	}
}

func TestGetCAInfo_RefusesABodyOfAnotherShape(t *testing.T) {
	for _, body := range []string{`[]`, `{"timestamp":"now"}`, `{"caInfo":7}`} {
		err := invokeAgainstBody(t, platformv1.CAService_GetCAInfo_FullMethodName, []byte(body),
			&platformv1.GetCAInfoRequest{}, &platformv1.GetCAInfoResponse{})
		if status.Code(err) != codes.Internal {
			t.Errorf("%s: err = %v, want Internal", body, err)
		}
	}
}

// TestDecodeProtoBody_ReadsStructTimes reads what encoding/json makes of a
// message: the node's cluster routes answer with it.
func TestDecodeProtoBody_ReadsStructTimes(t *testing.T) {
	now := timestamppb.New(time.Unix(1798505936, 5))
	members := []*platformv1.ClusterNode{{Id: "a", JoinedAt: now}, {Id: "b", JoinedAt: timestamppb.New(time.Unix(7, 0)), LastHeartbeat: now}}
	clusterStatus := &platformv1.GetClusterStatusResponse{LocalNode: members[0], Nodes: members, Timestamp: now}
	nodes := &platformv1.ListClusterNodesResponse{Nodes: members}

	for _, tc := range []struct {
		method           string
		req, want, reply proto.Message
	}{
		{platformv1.ClusterService_GetStatus_FullMethodName, &platformv1.GetClusterStatusRequest{}, clusterStatus, &platformv1.GetClusterStatusResponse{}},
		{platformv1.ClusterService_ListNodes_FullMethodName, &platformv1.ListClusterNodesRequest{}, nodes, &platformv1.ListClusterNodesResponse{}},
	} {
		body, err := json.Marshal(tc.want)
		if err != nil {
			t.Fatal(err)
		}
		if err := invokeAgainstBody(t, tc.method, body, tc.req, tc.reply); err != nil {
			t.Fatalf("%s: %v (body %s)", tc.method, err, body)
		}
		if !proto.Equal(tc.reply, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.method, tc.reply, tc.want)
		}
	}
}

// TestDecodeProtoBody_TimestampForms accepts the two forms the node sends, an
// RFC 3339 string and the struct of encoding/json, and refuses every other.
func TestDecodeProtoBody_TimestampForms(t *testing.T) {
	for value, want := range map[string]*timestamppb.Timestamp{
		`"2023-11-14T22:13:20Z"`:             {Seconds: 1700000000},
		`{"seconds":1700000000,"nanos":5}`:   {Seconds: 1700000000, Nanos: 5},
		`{"seconds":-1}`:                     {Seconds: -1},
		`{"nanos":999999999}`:                {Nanos: 999999999},
		`{}`:                                 {}, // 1970, with both parts left out
		`{"second":1700000000}`:              nil,
		`{"seconds":1700000000,"zone":"Z"}`:  nil,
		`{"seconds":"1700000000"}`:           nil,
		`{"seconds":1.5}`:                    nil,
		`{"seconds":0}`:                      nil,
		`{"seconds":null}`:                   nil,
		`{"seconds":253402300800}`:           nil,
		`{"seconds":9223372036854775807}`:    nil,
		`{"seconds":1,"nanos":1000000000}`:   nil,
		`{"seconds":1,"nanos":-1}`:           nil,
		`{"seconds":1,"nanos":4294967296}`:   nil,
		`{"seconds":99999999999999999999}`:   nil,
		`"yesterday"`:                        nil,
		`1700000000`:                         nil,
		`[{"seconds":1700000000,"nanos":5}]`: nil,
	} {
		var got platformv1.ClusterNode
		err := decodeProtoBody([]byte(`{"id":"a","joined_at":`+value+`,"last_heartbeat":{"seconds":7}}`), &got)
		if want == nil {
			if err == nil {
				t.Errorf("%s was read as %v, want an error", value, got.GetJoinedAt().AsTime())
			}
			continue
		}
		if err != nil || !proto.Equal(got.GetJoinedAt(), want) {
			t.Errorf("%s: got %v, err = %v, want %v", value, got.GetJoinedAt(), err, want)
		}
	}
}
