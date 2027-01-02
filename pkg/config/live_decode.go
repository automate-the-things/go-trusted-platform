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

package config

import (
	"fmt"
	"reflect"
	"strings"
	"sync"

	"github.com/spf13/viper"
)

// fieldSettings is the settings Viper holds for one field of a target.
type fieldSettings struct {
	// path is the struct field indices that lead to the field.
	path   []int
	values map[string]interface{}
}

// savedFields holds, for the running target, what a reload or an update
// changed first. configFileMu guards it.
var savedFields struct {
	target interface{}
	// byPath is the value every field had before its first setting was decoded
	// into it: the zero Value when its section was nil.
	byPath map[string]reflect.Value
	// nilSections is the path of every section that was nil before one of its
	// settings came. An entry lives as long as the section has any setting.
	nilSections map[string][]int
}

// liveMu is held for writing while settings are decoded into the running target.
// It is taken with configFileMu held, never the other way round.
var liveMu sync.RWMutex

// ReadLive runs read while no reload, section update or rollback writes the
// live settings. A goroutine that runs beside the daemon's API reads them only
// here. read copies what the caller needs and returns: a copy shares no list,
// map or section with the live settings. It must not call this package.
func ReadLive(read func()) {
	liveMu.RLock()
	defer liveMu.RUnlock()
	read()
}

// targetStruct returns the struct target points at, or the zero Value when
// target is not a pointer to one.
func targetStruct(target interface{}) reflect.Value {
	v := reflect.ValueOf(target)
	if v.Kind() != reflect.Ptr || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return reflect.Value{}
	}
	return v.Elem()
}

// settingsByField groups Viper's settings by the field of target they decode
// into. The caller holds configFileMu.
func settingsByField(target interface{}) map[string]fieldSettings {
	root := targetStruct(target)
	if !root.IsValid() {
		return nil
	}
	out := map[string]fieldSettings{}
	for _, key := range viper.AllKeys() {
		value := viper.Get(key)
		if value == nil {
			continue
		}
		path := fieldOf(root.Type(), strings.Split(key, "."))
		if path == nil {
			continue
		}
		id := fmt.Sprint(path)
		fs, ok := out[id]
		if !ok {
			fs = fieldSettings{path: path, values: map[string]interface{}{}}
			out[id] = fs
		}
		fs.values[key] = value
	}
	return out
}

// fieldOf returns the field of rt that the key with these segments decodes
// into: the last one reached before the key ends or a field is not a struct.
// It is nil when rt has no such field.
func fieldOf(rt reflect.Type, segments []string) []int {
	var path []int
	for _, segment := range segments {
		for rt.Kind() == reflect.Ptr {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct {
			return path
		}
		step := matchField(rt, segment)
		if step == nil {
			return nil
		}
		path = append(path, step...)
		for _, i := range step {
			for rt.Kind() == reflect.Ptr {
				rt = rt.Elem()
			}
			rt = rt.Field(i).Type
		}
	}
	return path
}

// matchField finds the field of struct type rt that mapstructure decodes name
// into. The result has more than one index for a field of a squashed struct.
func matchField(rt reflect.Type, name string) []int {
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		tag, options, _ := strings.Cut(f.Tag.Get("mapstructure"), ",")
		if tag == "-" {
			continue
		}
		if strings.Contains(options, "squash") {
			inner := f.Type
			for inner.Kind() == reflect.Ptr {
				inner = inner.Elem()
			}
			if inner.Kind() == reflect.Struct {
				if rest := matchField(inner, name); rest != nil {
					return append([]int{i}, rest...)
				}
			}
			continue
		}
		if !f.IsExported() {
			continue
		}
		if tag == "" {
			tag = f.Name
		}
		if strings.EqualFold(tag, name) {
			return []int{i}
		}
	}
	return nil
}

// liveField follows path from root. When a pointer on the way is nil, it
// returns the number of indices that lead to that pointer instead.
func liveField(root reflect.Value, path []int) (field reflect.Value, nilPrefix int) {
	v := root
	for i, index := range path {
		for v.Kind() == reflect.Ptr {
			if v.IsNil() {
				return reflect.Value{}, i
			}
			v = v.Elem()
		}
		v = v.Field(index)
	}
	return v, 0
}

// decodeLive decodes Viper's settings into target. A plain decode leaves a
// field alone when its setting is gone, so a value that a rollback or a reload
// dropped would stay in force. decodeLive therefore gives such a field the
// value it had before its first setting was decoded, or the zero value when
// the setting was there from the start. A section that was nil becomes nil
// again with the last of its settings. A list or map whose setting changed is
// decoded afresh, because a decode merges into the old elements.
//
// before is settingsByField(target) from before Viper's settings changed. The
// caller holds configFileMu. Readers in ReadLive see the target as it was or as
// it is after the decode.
func decodeLive(target interface{}, before map[string]fieldSettings) error {
	liveMu.Lock()
	defer liveMu.Unlock()
	root := targetStruct(target)
	if !root.IsValid() {
		return unmarshalWithHooks(target)
	}
	if savedFields.target != target {
		savedFields.target = target
		savedFields.byPath = map[string]reflect.Value{}
		savedFields.nilSections = map[string][]int{}
	}
	after := settingsByField(target)
	for id, now := range after {
		old, had := before[id]
		field, nilPrefix := liveField(root, now.path)
		if !had {
			savedFields.byPath[id] = cloneField(field)
			recordNilSections(root.Type(), now.path, nilPrefix)
		}
		if !field.IsValid() || (had && reflect.DeepEqual(old.values, now.values)) {
			continue
		}
		switch field.Kind() {
		case reflect.Slice, reflect.Interface:
			field.SetZero()
		case reflect.Map:
			if saved := savedFields.byPath[id]; saved.IsValid() {
				field.Set(cloneField(saved))
			} else {
				field.SetZero()
			}
		}
	}
	for id, old := range before {
		if _, still := after[id]; !still {
			resetField(root, old.path, savedFields.byPath[id])
			delete(savedFields.byPath, id)
		}
	}
	for id, path := range savedFields.nilSections {
		if anyUnder(after, path) {
			continue
		}
		if section, nilPrefix := liveField(root, path); nilPrefix == 0 {
			section.SetZero()
		}
		delete(savedFields.nilSections, id)
	}
	return unmarshalWithHooks(target)
}

// recordNilSections records each section on the way to the field at path that
// did not exist: the pointer at the first nilPrefix indices of path was nil,
// and with it every pointer below. A nilPrefix of zero means that none was.
func recordNilSections(rt reflect.Type, path []int, nilPrefix int) {
	if nilPrefix == 0 {
		return
	}
	for i, index := range path[:len(path)-1] {
		for rt.Kind() == reflect.Ptr {
			rt = rt.Elem()
		}
		rt = rt.Field(index).Type
		if section := path[:i+1]; len(section) >= nilPrefix && rt.Kind() == reflect.Ptr {
			savedFields.nilSections[fmt.Sprint(section)] = section
		}
	}
}

// resetField gives the field at path its saved value, or the zero value when
// none was saved.
func resetField(root reflect.Value, path []int, saved reflect.Value) {
	field, nilPrefix := liveField(root, path)
	if nilPrefix > 0 {
		return
	}
	if saved.IsValid() {
		field.Set(saved)
		return
	}
	field.SetZero()
}

// anyUnder reports whether a field of settings lies under prefix.
func anyUnder(settings map[string]fieldSettings, prefix []int) bool {
	for _, fs := range settings {
		if len(fs.path) > len(prefix) && reflect.DeepEqual(fs.path[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

// cloneField copies v, so that a later decode into the field does not change
// the copy. Only a map is written in place: a list is decoded into a new one.
func cloneField(v reflect.Value) reflect.Value {
	if !v.IsValid() {
		return v
	}
	out := reflect.New(v.Type()).Elem()
	out.Set(v)
	if v.Kind() == reflect.Map && !v.IsNil() {
		out.Set(reflect.MakeMapWithSize(v.Type(), v.Len()))
		for it := v.MapRange(); it.Next(); {
			out.SetMapIndex(it.Key(), it.Value())
		}
	}
	return out
}
