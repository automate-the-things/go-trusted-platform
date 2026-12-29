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
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// timestampName is the message protojson reads only as an RFC 3339 string.
var timestampName = (*timestamppb.Timestamp)(nil).ProtoReflect().Descriptor().FullName()

// decodeProtoBody decodes a JSON body into msg with protojson. Some of the
// node's routes write a message with encoding/json, which gives a timestamp as
// {"seconds":..,"nanos":..}; a body protojson refuses is read again with those
// timestamps in the form protojson takes. If that does not help, the first
// error is returned.
func decodeProtoBody(data []byte, msg proto.Message) error {
	opts := protojson.UnmarshalOptions{DiscardUnknown: true}
	err := opts.Unmarshal(data, msg)
	if err == nil {
		return nil
	}
	body := map[string]any{}
	if decodeObject(data, &body) != nil || !rewriteStructTimes(body, msg.ProtoReflect().Descriptor()) {
		return err
	}
	rewritten, marshalErr := json.Marshal(body)
	if marshalErr != nil || opts.Unmarshal(rewritten, msg) != nil {
		return err
	}
	return nil
}

// rewriteStructTimes puts every {"seconds","nanos"} timestamp of body, a JSON
// object of message desc, into RFC 3339 form. It reports whether it changed one.
func rewriteStructTimes(body map[string]any, desc protoreflect.MessageDescriptor) bool {
	changed := false
	for name, value := range body {
		field := desc.Fields().ByJSONName(name)
		if field == nil {
			field = desc.Fields().ByTextName(name)
		}
		if field == nil {
			continue
		}
		if field.IsMap() {
			field = field.MapValue()
			entries, ok := value.(map[string]any)
			if !ok || field.Message() == nil {
				continue
			}
			for key, entry := range entries {
				if next, did := rewriteStructTime(entry, field.Message()); did {
					entries[key] = next
					changed = true
				}
			}
			continue
		}
		if field.Message() == nil {
			continue
		}
		if items, ok := value.([]any); ok {
			for i, item := range items {
				if next, did := rewriteStructTime(item, field.Message()); did {
					items[i] = next
					changed = true
				}
			}
			continue
		}
		if next, did := rewriteStructTime(value, field.Message()); did {
			body[name] = next
			changed = true
		}
	}
	return changed
}

// rewriteStructTime rewrites one value of message type desc and reports
// whether it changed.
func rewriteStructTime(value any, desc protoreflect.MessageDescriptor) (any, bool) {
	object, ok := value.(map[string]any)
	if !ok {
		return value, false
	}
	if desc.FullName() != timestampName {
		return object, rewriteStructTimes(object, desc)
	}
	stamp, ok := readStructTime(object)
	if !ok {
		return value, false
	}
	return stamp.AsTime().Format(time.RFC3339Nano), true
}

// readStructTime reads the form encoding/json gives a timestamp: "seconds" and
// "nanos", each a whole number and left out when zero. Any other key or value,
// and a time that no protobuf timestamp can hold, is refused, so a malformed
// value stays in the body for protojson to report.
func readStructTime(object map[string]any) (*timestamppb.Timestamp, bool) {
	parts := map[string]int64{}
	for name, value := range object {
		number, ok := value.(json.Number)
		if !ok || (name != "seconds" && name != "nanos") {
			return nil, false
		}
		part, err := number.Int64()
		if err != nil || part == 0 {
			return nil, false
		}
		parts[name] = part
	}
	if nanos := parts["nanos"]; nanos < 0 || nanos >= int64(time.Second) {
		return nil, false
	}
	stamp := &timestamppb.Timestamp{Seconds: parts["seconds"], Nanos: int32(parts["nanos"])}
	return stamp, stamp.IsValid()
}
