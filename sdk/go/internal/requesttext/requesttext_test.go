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

package requesttext

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const invalid = "caf\xe9"

func TestCheck_NamesTheFieldThatIsNotUTF8(t *testing.T) {
	cases := []struct {
		name  string
		msg   proto.Message
		field string
	}{
		{"string", &platformv1.GenerateKeyRequest{Name: invalid}, "name"},
		{"first field in descriptor order", &platformv1.GenerateKeyRequest{Owner: invalid, Description: invalid}, "description"},
		{"map value", &platformv1.GenerateKeyRequest{Tags: map[string]string{"k": invalid}}, "tags"},
		{"map key", &platformv1.GenerateKeyRequest{Tags: map[string]string{invalid: "v"}}, "tags"},
		{"nested message", &platformv1.EnrolVPNPeerRequest{Peer: &platformv1.VPNPeer{DeviceId: invalid}}, "peer.device_id"},
		{"second list entry", &platformv1.VPNPeer{Zones: []string{"a", invalid}}, "zones"},
		{"message in a map", &structpb.Struct{Fields: map[string]*structpb.Value{
			"k": structpb.NewStringValue(invalid)}}, "fields.string_value"},
		{"message in a list", &structpb.ListValue{Values: []*structpb.Value{
			structpb.NewStringValue("a"), structpb.NewStringValue(invalid)}}, "values.string_value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Check(tc.msg)
			var notUTF8 ErrNotUTF8
			if !errors.As(err, &notUTF8) {
				t.Fatalf("err = %v, want ErrNotUTF8", err)
			}
			if notUTF8.Field != tc.field {
				t.Errorf("field = %q, want %q", notUTF8.Field, tc.field)
			}
			if want := tc.field + " is not valid UTF-8"; err.Error() != want {
				t.Errorf("err = %q, want %q", err, want)
			}
		})
	}
}

func TestCheck_AcceptsWhatJSONCarriesUnchanged(t *testing.T) {
	cases := map[string]proto.Message{
		"empty":       &platformv1.GenerateKeyRequest{},
		"nil message": (*platformv1.GenerateKeyRequest)(nil),
		"text": &platformv1.GenerateKeyRequest{
			Name: "a/b", Description: "café 方針 \uFFFD", Tags: map[string]string{"é": "\u2028"},
			KeySpec: &platformv1.KMSKeySpec{Exportable: true},
		},
		"bytes field": &platformv1.ImportKeyRequest{KeyMaterial: []byte(invalid), Name: "k"},
	}
	for name, msg := range cases {
		t.Run(name, func(t *testing.T) {
			if err := Check(msg); err != nil {
				t.Errorf("Check: %v", err)
			}
		})
	}
}
