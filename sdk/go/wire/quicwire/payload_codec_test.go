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

package quicwire

import (
	"bytes"
	"encoding/json"
	"testing"
)

type stdJSONInner struct {
	KeyId string `codec:"key_id"`
}

type stdJSONCodecSide struct {
	KeyId   string            `codec:"key_id"`
	Version int64             `codec:"key_version"`
	Secret  string            `codec:"-"`
	Inner   *stdJSONInner     `codec:"inner"`
	List    []stdJSONInner    `codec:"list"`
	ByName  map[string]string `codec:"by_name"`
	Raw     []byte            `codec:"raw"`
}

// stdJSONJSONSide is the peer type a protobuf message would be: the same
// wire names, spelled through json tags.
type stdJSONJSONSide struct {
	KeyId   string `json:"key_id,omitempty"`
	Version int64  `json:"key_version,omitempty"`
	Inner   *struct {
		KeyId string `json:"key_id"`
	} `json:"inner,omitempty"`
	List []struct {
		KeyId string `json:"key_id"`
	} `json:"list,omitempty"`
	Raw []byte `json:"raw,omitempty"`
}

// The encoding/json fallback must name fields by their codec tag, like
// go-codec's codecs, so peers using codec tags and json tags interoperate.
func TestStdJSONCodecUsesCodecTags(t *testing.T) {
	c := stdJSONCodec{}
	src := &stdJSONCodecSide{
		KeyId:   "k",
		Version: 1 << 53,
		Secret:  "s",
		Inner:   &stdJSONInner{KeyId: "in"},
		List:    []stdJSONInner{{KeyId: "l0"}},
		ByName:  map[string]string{"a": "b"},
		Raw:     []byte{1, 2},
	}
	b, err := c.Marshal(src)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var wire map[string]any
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	for _, k := range []string{"key_id", "key_version", "inner", "list", "by_name", "raw"} {
		if _, ok := wire[k]; !ok {
			t.Errorf("payload %s lacks wire key %q", b, k)
		}
	}
	if _, ok := wire["Secret"]; ok {
		t.Errorf("payload %s carries the codec:\"-\" field", b)
	}

	peer := &stdJSONJSONSide{}
	var dst any = peer
	if err := c.Unmarshal(b, &dst); err != nil {
		t.Fatalf("Unmarshal into json-tagged peer: %v", err)
	}
	if peer.KeyId != "k" || peer.Version != 1<<53 || peer.Inner == nil || peer.Inner.KeyId != "in" ||
		len(peer.List) != 1 || peer.List[0].KeyId != "l0" || !bytes.Equal(peer.Raw, []byte{1, 2}) {
		t.Fatalf("json-tagged peer = %+v", peer)
	}

	back, err := c.Marshal(peer)
	if err != nil {
		t.Fatalf("Marshal peer: %v", err)
	}
	got := &stdJSONCodecSide{}
	dst = got
	if err := c.Unmarshal(back, &dst); err != nil {
		t.Fatalf("Unmarshal into codec-tagged side: %v", err)
	}
	if got.KeyId != "k" || got.Version != 1<<53 || got.Inner == nil || got.Inner.KeyId != "in" ||
		len(got.List) != 1 || got.List[0].KeyId != "l0" || got.Secret != "" || !bytes.Equal(got.Raw, []byte{1, 2}) {
		t.Fatalf("codec-tagged side = %+v", got)
	}
}

// Through the package API the fallback still round-trips when it is the
// active codec.
func TestStdJSONCodecViaPayloadAPI(t *testing.T) {
	old := protocolCodec
	protocolCodec = stdJSONCodec{}
	defer func() { protocolCodec = old }()

	b, err := EncodePayload(&stdJSONInner{KeyId: "x"})
	if err != nil {
		t.Fatalf("EncodePayload: %v", err)
	}
	var got stdJSONInner
	if err := DecodePayload(b, &got); err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if got.KeyId != "x" {
		t.Fatalf("KeyId = %q, want x", got.KeyId)
	}
}
