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

package publicnames

import (
	"encoding"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// The struct tags the configuration decoders read.
const (
	TagMapstructure = "mapstructure"
	TagYAML         = "yaml"
)

// secretDefault stands for the default of a secret setting, whose value
// never enters a file.
const secretDefault = "(set, not shown)"

var (
	textUnmarshalerType = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
	durationType        = reflect.TypeOf(time.Duration(0))
)

// ConfigKeys lists the settings the decoder of tag reads into config, a
// struct or a pointer to one, below prefix (empty for the top level).
//
// A key is written as the file spells it, its levels joined with dots; []
// stands for the elements of a list and <key> for the names of a map. The
// values config holds are the defaults: a caller passes what the program
// starts from before it reads the file. A zero value is no default.
func ConfigKeys(tag, prefix string, config any) []Entry {
	w := &keyWalker{tag: tag}
	v := reflect.ValueOf(config)
	w.walk(v.Type(), v, prefix, false)
	return w.entries
}

type keyWalker struct {
	tag     string
	entries []Entry
	// open holds the structs being walked, which ends a type that holds
	// itself.
	open []reflect.Type
}

func (w *keyWalker) add(key, typ string, v reflect.Value, secret bool) {
	e := Entry{Name: key, Type: typ}
	if secret {
		e.Type = "secret " + typ
	}
	if v.IsValid() && !v.IsZero() {
		switch {
		case secret || secretName(key):
			e.Default = secretDefault
		case v.Kind() == reflect.String:
			e.Default = strconv.Quote(v.String())
		default:
			e.Default = strings.ReplaceAll(fmt.Sprint(v), "\n", " ")
		}
	}
	w.entries = append(w.entries, e)
}

// walk lists the keys of a value of type t under key; v is invalid when no
// default reaches it.
func (w *keyWalker) walk(t reflect.Type, v reflect.Value, key string, secret bool) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
		if v.IsValid() {
			v = v.Elem()
		}
	}
	if typ, ok := scalar(t); ok {
		w.add(key, typ, v, secret || isSecretType(t))
		return
	}
	switch t.Kind() {
	case reflect.Struct:
		for _, seen := range w.open {
			if seen == t {
				w.add(key, "object (repeats "+t.Name()+")", reflect.Value{}, secret)
				return
			}
		}
		w.open = append(w.open, t)
		w.fields(t, v, key, secret)
		w.open = w.open[:len(w.open)-1]
	case reflect.Slice, reflect.Array:
		elem := t.Elem()
		for elem.Kind() == reflect.Pointer {
			elem = elem.Elem()
		}
		if typ, ok := scalar(elem); ok {
			w.add(key, "list of "+typ, v, secret || isSecretType(elem))
			return
		}
		var first reflect.Value
		if v.IsValid() && v.Len() > 0 {
			first = reflect.Indirect(v.Index(0))
		}
		w.walk(elem, first, key+"[]", secret)
	case reflect.Map:
		elem := t.Elem()
		for elem.Kind() == reflect.Pointer {
			elem = elem.Elem()
		}
		if typ, ok := scalar(elem); ok {
			w.add(key, "map of "+typ, v, secret || isSecretType(elem))
			return
		}
		w.walk(elem, reflect.Value{}, key+".<key>", secret)
	}
	// A channel, a function or an interface with methods cannot be set
	// from a file, so it is no setting.
}

func (w *keyWalker) fields(t reflect.Type, v reflect.Value, prefix string, secret bool) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get(w.tag), ",")
		if name == "-" || (!f.IsExported() && !f.Anonymous) {
			continue
		}
		var fv reflect.Value
		if v.IsValid() {
			fv = v.Field(i)
		}
		if hasOption(opts, "squash") || hasOption(opts, "inline") || hasOption(opts, "remain") {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
				if fv.IsValid() {
					fv = fv.Elem()
				}
			}
			if ft.Kind() == reflect.Struct {
				w.fields(ft, fv, prefix, secret)
			} else {
				w.add(join(prefix, "<key>"), "any", reflect.Value{}, secret)
			}
			continue
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		w.walk(f.Type, fv, join(prefix, name), secret || f.Tag.Get("secret") == "true")
	}
}

// scalar names the type of a setting that is one value. The width of a
// number is left out: it is no part of what a file may say.
func scalar(t reflect.Type) (string, bool) {
	switch {
	case isSecretType(t):
		return "string", true
	case t == durationType:
		return "duration", true
	case t.Implements(textUnmarshalerType), reflect.PointerTo(t).Implements(textUnmarshalerType):
		return "text", true
	}
	switch t.Kind() {
	case reflect.String:
		return "string", true
	case reflect.Bool:
		return "bool", true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return "int", true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "uint", true
	case reflect.Float32, reflect.Float64:
		return "float", true
	case reflect.Interface:
		return "any", t.NumMethod() == 0
	}
	return "", false
}

// isSecretType reports whether t is the SDK's secret value.
func isSecretType(t reflect.Type) bool {
	return t.Name() == "SecretValue" && strings.HasSuffix(t.PkgPath(), "/sdk/go/secret")
}

// secretName reports whether a key's own name says that it holds a secret,
// for a type of another module that carries no tag.
func secretName(key string) bool {
	last := strings.ToLower(key[strings.LastIndex(key, ".")+1:])
	for _, word := range []string{"password", "passphrase", "secret", "token", "pin"} {
		if strings.HasSuffix(last, word) {
			return true
		}
	}
	return false
}

func hasOption(opts, want string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == want {
			return true
		}
	}
	return false
}

func join(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}
