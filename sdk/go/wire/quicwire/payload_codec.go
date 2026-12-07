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
	"io"
	"reflect"
	"strings"

	"github.com/jeremyhahn/go-codec"
	"github.com/jeremyhahn/go-codec/pkg/factory"
)

// newPayloadCodec returns the payload codec for codecType, falling back to
// JSON when codecType is not compiled in.
//
// go-codec compiles every codec, JSON included, only under its build tag
// (codec_msgpack, codec_json, ...); without the tag factory.New refuses it.
// The JSON fallback therefore used to yield nil in a build without
// codec_json (a plain `go test`), and every payload encode failed with "no
// codec available for encoding". JSON needs nothing beyond the standard
// library, so when go-codec's JSON is compiled out the fallback is
// encoding/json: the fallback the protocol promises is always there.
func newPayloadCodec(codecType codec.Type) codec.Codec[any] {
	if c, err := factory.New[any](codecType); err == nil {
		return c
	}
	if c, err := factory.New[any](codec.JSON); err == nil {
		return c
	}
	return stdJSONCodec{}
}

// stdJSONCodec is the encoding/json payload codec used when go-codec's JSON
// codec is not compiled in.
//
// Wire field names come from the `codec` struct tag, as with go-codec's
// codecs, and fall back to the encoding/json name (json tag, else the Go
// field name). encoding/json only knows the json tag, so the codec renames
// object keys between the two, guided by the Go type on each side.
type stdJSONCodec struct{}

func (c stdJSONCodec) Encode(w io.Writer, data any) error {
	b, err := c.Marshal(data)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func (c stdJSONCodec) Decode(r io.Reader, data *any) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	return c.Unmarshal(b, data)
}

func (stdJSONCodec) Marshal(data any) ([]byte, error) {
	b, err := json.Marshal(data)
	if err != nil || data == nil {
		return b, err
	}
	t := reflect.TypeOf(data)
	if !hasWireNames(t, map[reflect.Type]bool{}) {
		return b, nil
	}
	tree, err := decodeTree(b)
	if err != nil {
		return nil, err
	}
	return json.Marshal(renameKeys(tree, t, true))
}

func (stdJSONCodec) Unmarshal(data []byte, v *any) error {
	if v == nil || *v == nil {
		return json.Unmarshal(data, v)
	}
	t := reflect.TypeOf(*v)
	if !hasWireNames(t, map[reflect.Type]bool{}) {
		return json.Unmarshal(data, *v)
	}
	tree, err := decodeTree(data)
	if err != nil {
		return err
	}
	b, err := json.Marshal(renameKeys(tree, t, false))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, *v)
}

// decodeTree decodes JSON into a generic tree, keeping numbers exact.
func decodeTree(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return nil, err
	}
	return tree, nil
}

var (
	jsonMarshalerType   = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
)

// customJSON reports whether t encodes itself, so its keys are not renamed.
func customJSON(t reflect.Type) bool {
	return t.Implements(jsonMarshalerType) || reflect.PointerTo(t).Implements(jsonUnmarshalerType)
}

// wireField is one struct field as encoding/json names it (jsonName) and as
// the wire names it (wireName; "" when the codec tag is "-").
type wireField struct {
	jsonName string
	wireName string
	typ      reflect.Type
}

// wireFields lists t's JSON-visible fields, flattening untagged embedded
// structs the way encoding/json does.
func wireFields(t reflect.Type) []wireField {
	var out []wireField
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		jsonTag, hasJSON := f.Tag.Lookup("json")
		jsonName, _, _ := strings.Cut(jsonTag, ",")
		if jsonName == "-" && jsonTag == "-" {
			continue
		}
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if f.Anonymous && !hasJSON && ft.Kind() == reflect.Struct {
			out = append(out, wireFields(ft)...)
			continue
		}
		if !f.IsExported() {
			continue
		}
		if jsonName == "" {
			jsonName = f.Name
		}
		wireName := jsonName
		if codecTag, ok := f.Tag.Lookup("codec"); ok {
			if name, _, _ := strings.Cut(codecTag, ","); name == "-" {
				wireName = ""
			} else if name != "" {
				wireName = name
			}
		}
		out = append(out, wireField{jsonName: jsonName, wireName: wireName, typ: f.Type})
	}
	return out
}

// hasWireNames reports whether any struct reachable from t names a field
// differently on the wire than encoding/json does.
func hasWireNames(t reflect.Type, seen map[reflect.Type]bool) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if seen[t] || customJSON(t) {
		return false
	}
	seen[t] = true
	switch t.Kind() {
	case reflect.Struct:
		for _, f := range wireFields(t) {
			if f.wireName != f.jsonName || hasWireNames(f.typ, seen) {
				return true
			}
		}
	case reflect.Slice, reflect.Array, reflect.Map:
		return hasWireNames(t.Elem(), seen)
	}
	return false
}

// renameKeys rewrites the object keys of tree, a generic JSON value of Go
// type t, from encoding/json names to wire names (toWire) or back.
func renameKeys(tree any, t reflect.Type, toWire bool) any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if customJSON(t) {
		return tree
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := tree.(map[string]any)
		if !ok {
			return tree
		}
		out := make(map[string]any, len(m))
		for _, f := range wireFields(t) {
			from, to := f.jsonName, f.wireName
			if !toWire {
				from, to = f.wireName, f.jsonName
			}
			if from == "" {
				continue
			}
			v, ok := m[from]
			if !ok {
				continue
			}
			delete(m, from)
			if to != "" {
				out[to] = renameKeys(v, f.typ, toWire)
			}
		}
		for k, v := range m {
			if _, taken := out[k]; !taken {
				out[k] = v
			}
		}
		return out
	case reflect.Slice, reflect.Array:
		a, ok := tree.([]any)
		if !ok {
			return tree
		}
		for i := range a {
			a[i] = renameKeys(a[i], t.Elem(), toWire)
		}
		return a
	case reflect.Map:
		m, ok := tree.(map[string]any)
		if !ok {
			return tree
		}
		for k, v := range m {
			m[k] = renameKeys(v, t.Elem(), toWire)
		}
		return m
	}
	return tree
}
