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

// Package requesttext checks the text of a request before it is written as
// JSON.
package requesttext

import (
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// ErrNotUTF8 is a text field that JSON cannot carry unchanged.
type ErrNotUTF8 struct {
	// Field is the path of the field in the request message.
	Field string
}

// Error implements the error interface.
func (e ErrNotUTF8) Error() string {
	return e.Field + " is not valid UTF-8"
}

// Check returns ErrNotUTF8 for the first string field of msg, in the order of
// its descriptor, that is not valid UTF-8. It reads nested messages, lists,
// and the keys and values of maps. encoding/json replaces the invalid bytes of
// a string by U+FFFD without an error, and the server would read another text
// than the caller gave. Bytes fields travel as base64 and are not checked.
func Check(msg proto.Message) error {
	return checkMessage(msg.ProtoReflect(), "")
}

func checkMessage(msg protoreflect.Message, prefix string) error {
	fields := msg.Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		if !msg.Has(fd) {
			continue
		}
		if err := checkField(fd, msg.Get(fd), prefix+string(fd.Name())); err != nil {
			return err
		}
	}
	return nil
}

func checkField(fd protoreflect.FieldDescriptor, value protoreflect.Value, path string) error {
	switch {
	case fd.IsMap():
		var err error
		value.Map().Range(func(key protoreflect.MapKey, entry protoreflect.Value) bool {
			if err = checkValue(fd.MapKey(), key.Value(), path); err == nil {
				err = checkValue(fd.MapValue(), entry, path)
			}
			return err == nil
		})
		return err
	case fd.IsList():
		list := value.List()
		for i := range list.Len() {
			if err := checkValue(fd, list.Get(i), path); err != nil {
				return err
			}
		}
		return nil
	default:
		return checkValue(fd, value, path)
	}
}

func checkValue(fd protoreflect.FieldDescriptor, value protoreflect.Value, path string) error {
	switch fd.Kind() {
	case protoreflect.StringKind:
		if !utf8.ValidString(value.String()) {
			return ErrNotUTF8{Field: path}
		}
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return checkMessage(value.Message(), path+".")
	}
	return nil
}
