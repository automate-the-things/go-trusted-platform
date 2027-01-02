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
	"strconv"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// requestTextCase is one text field of a request that travels in a JSON body.
type requestTextCase struct {
	// field is the path of the field in the request message.
	field string
	// request builds the request that carries text in that field.
	request func(text string) iamPolicyRouteCase
	// sent reads the field back from the JSON body the server received.
	sent func(body map[string]json.RawMessage) json.RawMessage
}

// topLevel reads a top-level field of the body.
func topLevel(name string) func(map[string]json.RawMessage) json.RawMessage {
	return func(body map[string]json.RawMessage) json.RawMessage { return body[name] }
}

// firstZone reads the first entry of the body's zones.
func firstZone(body map[string]json.RawMessage) json.RawMessage {
	var zones []json.RawMessage
	if err := json.Unmarshal(body["zones"], &zones); err != nil || len(zones) == 0 {
		return nil
	}
	return zones[0]
}

// envTag reads the value of the body's "env" tag.
func envTag(body map[string]json.RawMessage) json.RawMessage {
	var tags map[string]json.RawMessage
	if err := json.Unmarshal(body["tags"], &tags); err != nil {
		return nil
	}
	return tags["env"]
}

// onlyTagKey reads the key of the body's single tag.
func onlyTagKey(body map[string]json.RawMessage) json.RawMessage {
	var tags map[string]string
	if err := json.Unmarshal(body["tags"], &tags); err != nil {
		return nil
	}
	for key := range tags {
		if quoted, err := json.Marshal(key); err == nil {
			return quoted
		}
	}
	return nil
}

func requestTextCases() []requestTextCase {
	generate := func(build func(string) *platformv1.GenerateKeyRequest) func(string) iamPolicyRouteCase {
		return func(text string) iamPolicyRouteCase {
			return iamPolicyRouteCase{
				name:       "GenerateKey",
				grpcMethod: platformv1.KeyManagementService_GenerateKey_FullMethodName,
				req:        build(text),
				resp:       &platformv1.GenerateKeyResponse{},
				reply:      `{}`,
			}
		}
	}
	importKey := func(build func(string) *platformv1.ImportKeyRequest) func(string) iamPolicyRouteCase {
		return func(text string) iamPolicyRouteCase {
			return iamPolicyRouteCase{
				name:       "ImportKey",
				grpcMethod: platformv1.KeyManagementService_ImportKey_FullMethodName,
				req:        build(text),
				resp:       &platformv1.ImportKeyResponse{},
				reply:      `{}`,
			}
		}
	}
	enrol := func(build func(string) *platformv1.VPNPeer) func(string) iamPolicyRouteCase {
		return func(text string) iamPolicyRouteCase {
			return iamPolicyRouteCase{
				name:       "EnrolPeer",
				grpcMethod: platformv1.VPNService_EnrolPeer_FullMethodName,
				req:        &platformv1.EnrolVPNPeerRequest{Peer: build(text)},
				resp:       &platformv1.EnrolVPNPeerResponse{},
				reply:      `{}`,
			}
		}
	}
	template := func(build func(string) *platformv1.CreateTemplateOptions) func(string) iamPolicyRouteCase {
		return func(text string) iamPolicyRouteCase {
			return iamPolicyRouteCase{
				name:       "CreateTemplate",
				grpcMethod: platformv1.VTPMService_CreateTemplate_FullMethodName,
				req:        &platformv1.CreateTemplateRequest{Options: build(text)},
				resp:       &platformv1.CreateTemplateResponse{},
				reply:      `{"id":"tpl-1","ek_algorithm":"RSA"}`,
			}
		}
	}
	return []requestTextCase{
		{"name", generate(func(v string) *platformv1.GenerateKeyRequest {
			return &platformv1.GenerateKeyRequest{Name: v}
		}), topLevel("name")},
		{"description", generate(func(v string) *platformv1.GenerateKeyRequest {
			return &platformv1.GenerateKeyRequest{Name: "k", Description: v}
		}), topLevel("description")},
		{"owner", generate(func(v string) *platformv1.GenerateKeyRequest {
			return &platformv1.GenerateKeyRequest{Name: "k", Owner: v}
		}), topLevel("owner")},
		{"tags", generate(func(v string) *platformv1.GenerateKeyRequest {
			return &platformv1.GenerateKeyRequest{Name: "k", Tags: map[string]string{"env": v}}
		}), envTag},
		{"tags", generate(func(v string) *platformv1.GenerateKeyRequest {
			return &platformv1.GenerateKeyRequest{Name: "k", Tags: map[string]string{v: "prod"}}
		}), onlyTagKey},
		{"name", importKey(func(v string) *platformv1.ImportKeyRequest {
			return &platformv1.ImportKeyRequest{Name: v}
		}), topLevel("name")},
		{"description", importKey(func(v string) *platformv1.ImportKeyRequest {
			return &platformv1.ImportKeyRequest{Name: "k", Description: v}
		}), topLevel("description")},
		{"wrapping_key_id", importKey(func(v string) *platformv1.ImportKeyRequest {
			return &platformv1.ImportKeyRequest{Name: "k", WrappingKeyId: v}
		}), topLevel("wrapping_key_id")},
		{"tags", importKey(func(v string) *platformv1.ImportKeyRequest {
			return &platformv1.ImportKeyRequest{Name: "k", Tags: map[string]string{"env": v}}
		}), envTag},
		{"peer.tenant_id", enrol(func(v string) *platformv1.VPNPeer {
			return &platformv1.VPNPeer{TenantId: v, DeviceId: "d"}
		}), topLevel("tenant_id")},
		{"peer.device_id", enrol(func(v string) *platformv1.VPNPeer {
			return &platformv1.VPNPeer{TenantId: "t", DeviceId: v}
		}), topLevel("device_id")},
		{"peer.zones", enrol(func(v string) *platformv1.VPNPeer {
			return &platformv1.VPNPeer{TenantId: "t", DeviceId: "d", Zones: []string{v}}
		}), firstZone},
		{"options.id", template(func(v string) *platformv1.CreateTemplateOptions {
			return &platformv1.CreateTemplateOptions{Id: v}
		}), topLevel("id")},
		{"options.description", template(func(v string) *platformv1.CreateTemplateOptions {
			return &platformv1.CreateTemplateOptions{Id: "tpl-1", Description: v}
		}), topLevel("description")},
	}
}

// TestRequestText_InvalidUTF8Refused: encoding/json replaces bytes that are
// not UTF-8 in a string, so the daemon would store another text than the
// caller gave. Such a text is refused by the name of its field before
// anything is sent.
func TestRequestText_InvalidUTF8Refused(t *testing.T) {
	for _, tc := range requestTextCases() {
		for _, text := range []string{"caf\xe9", "a\xc3", "\xed\xa0\x80"} {
			req := tc.request(text)
			t.Run(req.name+" "+tc.field+" "+strconv.Quote(text), func(t *testing.T) {
				requireRefusedBeforeTheWire(t, req, tc.field+" is not valid UTF-8")
			})
		}
	}
}

// TestRequestText_ValidTextArrivesUnchanged: a valid text, also one with a
// slash, characters outside ASCII or U+FFFD itself, is sent as it is.
func TestRequestText_ValidTextArrivesUnchanged(t *testing.T) {
	for _, tc := range requestTextCases() {
		for _, text := range []string{"a/b", "café 方針", "\uFFFD", "a\u2028<&>"} {
			req := tc.request(text)
			t.Run(req.name+" "+tc.field+" "+strconv.Quote(text), func(t *testing.T) {
				rec := &policyBodyRecorder{}
				a, _ := adapterAgainst(t, rec.handler(t, req.reply))
				if err := a.Connection().Invoke(context.Background(), req.grpcMethod, req.req, req.resp); err != nil {
					t.Fatalf("Invoke: %v", err)
				}
				var got string
				if err := json.Unmarshal(tc.sent(rec.body), &got); err != nil {
					t.Fatalf("%s in %v is not a JSON string: %v", tc.field, rec.body, err)
				}
				if got != text {
					t.Errorf("%s = %q, want %q", tc.field, got, text)
				}
			})
		}
	}
}
