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

package ovs

import (
	"encoding/json"
	"fmt"
)

// Bridge represents an OVS bridge
type Bridge struct {
	UUID          string
	Name          string
	DatapathType  string
	Ports         []string
	FailMode      string
	FlowProtocols []string
	Controller    []string
	ExternalIDs   map[string]string
	OtherConfig   map[string]string
	Status        map[string]string
	STP           bool
	RSTP          bool
	McastSnooping bool
	Netflow       string
	Sflow         string
	Ipfix         string
	FloodVLANs    []int64
	AutoAttach    string
}

// Port represents an OVS port
type Port struct {
	UUID        string
	Name        string
	Interfaces  []string
	Tag         int64
	Trunks      []int64
	VLANMode    string
	QoS         string
	MAC         string
	BondMode    string
	BondUpDelay int64
	ExternalIDs map[string]string
	OtherConfig map[string]string
	Statistics  map[string]int64
}

// Interface represents an OVS interface
type Interface struct {
	UUID        string
	Name        string
	Type        string
	MAC         string
	MTU         int64
	OFPort      int32 // OpenFlow port number (ofport in OVSDB)
	AdminState  string
	LinkState   string
	Duplex      string
	Speed       int64
	Statistics  map[string]int64
	ExternalIDs map[string]string
	OtherConfig map[string]string
}

// Flow represents an OpenFlow rule
type Flow struct {
	Table       int
	Priority    int
	Match       string
	Actions     string
	IdleAge     int
	HardAge     int
	Cookie      string
	Duration    int
	PacketCount int64
	ByteCount   int64
}

// FlowMod represents a flow modification operation
type FlowMod struct {
	Table       int
	Priority    int
	Match       string
	Actions     string
	Cookie      string
	IdleTimeout int
	HardTimeout int
}

// PortState represents the operational state of a port
type PortState string

const (
	// PortStateUp indicates the port is up
	PortStateUp PortState = "up"

	// PortStateDown indicates the port is down
	PortStateDown PortState = "down"
)

// UUID represents an OVSDB UUID
type UUID struct {
	UUID string `json:"uuid"`
}

// NamedUUID represents an OVSDB named-uuid
type NamedUUID struct {
	NamedUUID string `json:"named-uuid"`
}

// Set represents an OVSDB set
type Set struct {
	Set []interface{}
}

// MarshalJSON implements json.Marshaler for Set
// OVSDB expects ["set", [...]] format
func (s Set) MarshalJSON() ([]byte, error) {
	return json.Marshal([]interface{}{"set", s.Set})
}

// Map represents an OVSDB map
type Map struct {
	Map [][]interface{}
}

// MarshalJSON implements json.Marshaler for Map
// OVSDB expects ["map", [[k1,v1], [k2,v2], ...]] format
func (m Map) MarshalJSON() ([]byte, error) {
	return json.Marshal([]interface{}{"map", m.Map})
}

// OVSDBValue represents a value in OVSDB format
type OVSDBValue interface{}

// MarshalSet marshals a slice into an OVSDB set
func MarshalSet(values []interface{}) OVSDBValue {
	if len(values) == 0 {
		return Set{Set: []interface{}{}}
	}
	if len(values) == 1 {
		return values[0]
	}
	return Set{Set: values}
}

// MarshalMap marshals a map into an OVSDB map
func MarshalMap(m map[string]string) OVSDBValue {
	if len(m) == 0 {
		return Map{Map: [][]interface{}{}}
	}
	pairs := make([][]interface{}, 0, len(m))
	for k, v := range m {
		pairs = append(pairs, []interface{}{k, v})
	}
	return Map{Map: pairs}
}

// UnmarshalSet unmarshals an OVSDB set (RFC 7047, section 5.1): the wire form
// ["set",[...]], or the bare element that stands for a set of one. It also
// takes a plain slice of elements and an object with a "set" member. A bare
// string is refused, because it cannot be told from a value that is no set.
func UnmarshalSet(value interface{}) ([]interface{}, error) {
	switch v := value.(type) {
	case []interface{}:
		if len(v) == 0 {
			return v, nil
		}
		switch v[0] {
		case "set":
			return unmarshalWireSet(v)
		case "uuid", "named-uuid":
			if isAtom(v) {
				return []interface{}{v}, nil
			}
			return nil, &MessageError{Msg: fmt.Sprintf("malformed OVSDB %v", v[0])}
		case "map":
			return nil, &MessageError{Msg: "cannot unmarshal set from an OVSDB map"}
		}
		return v, nil
	case map[string]interface{}:
		if set, ok := v["set"].([]interface{}); ok {
			return set, nil
		}
	case float64, json.Number, bool:
		return []interface{}{v}, nil
	}
	return nil, &MessageError{Msg: fmt.Sprintf("cannot unmarshal set from %T", value)}
}

// unmarshalWireSet returns the elements of ["set",[...]].
func unmarshalWireSet(v []interface{}) ([]interface{}, error) {
	if len(v) != 2 {
		return nil, &MessageError{Msg: fmt.Sprintf("malformed OVSDB set: %d members, want 2", len(v))}
	}
	elements, ok := v[1].([]interface{})
	if !ok {
		return nil, &MessageError{Msg: fmt.Sprintf("malformed OVSDB set: elements are %T, want an array", v[1])}
	}
	for i, element := range elements {
		if !isAtom(element) {
			return nil, &MessageError{Msg: fmt.Sprintf("malformed OVSDB set: element %d is no atom", i)}
		}
	}
	return elements, nil
}

// isAtom reports whether a decoded JSON value is an OVSDB <atom>: a string, a
// number, a boolean, ["uuid",string] or ["named-uuid",string].
func isAtom(value interface{}) bool {
	switch v := value.(type) {
	case string, float64, json.Number, bool:
		return true
	case []interface{}:
		if len(v) != 2 || (v[0] != "uuid" && v[0] != "named-uuid") {
			return false
		}
		_, ok := v[1].(string)
		return ok
	}
	return false
}

// UnmarshalMap unmarshals an OVSDB map of strings from its wire form
// ["map",[[k,v],...]] (RFC 7047, section 5.1). A malformed map, a key or value
// that is no string, and a value that is no map are errors. An object with a
// "map" member is taken too; its pairs that are not two strings are left out,
// and an object without that member, like a bare string, is an empty map.
func UnmarshalMap(value interface{}) (map[string]string, error) {
	result := make(map[string]string)

	switch v := value.(type) {
	case []interface{}:
		return unmarshalWireMap(v)
	case map[string]interface{}:
		pairs, ok := v["map"].([]interface{})
		if !ok {
			return result, nil
		}
		for _, pair := range pairs {
			if key, val, ok := stringPair(pair); ok {
				result[key] = val
			}
		}
		return result, nil
	case string:
		return result, nil
	}

	return nil, &MessageError{Msg: fmt.Sprintf("cannot unmarshal map from %T", value)}
}

// unmarshalWireMap returns the entries of ["map",[[k,v],...]].
func unmarshalWireMap(v []interface{}) (map[string]string, error) {
	if len(v) != 2 || v[0] != "map" {
		return nil, &MessageError{Msg: "cannot unmarshal map from an array that is no OVSDB map"}
	}
	pairs, ok := v[1].([]interface{})
	if !ok {
		return nil, &MessageError{Msg: fmt.Sprintf("malformed OVSDB map: pairs are %T, want an array", v[1])}
	}
	result := make(map[string]string, len(pairs))
	for i, pair := range pairs {
		key, val, ok := stringPair(pair)
		if !ok {
			return nil, &MessageError{Msg: fmt.Sprintf("malformed OVSDB map: pair %d is not two strings", i)}
		}
		if _, dup := result[key]; dup {
			return nil, &MessageError{Msg: fmt.Sprintf("malformed OVSDB map: key %q is given twice", key)}
		}
		result[key] = val
	}
	return result, nil
}

// stringPair returns the members of a pair of two strings.
func stringPair(pair interface{}) (key, val string, ok bool) {
	p, isArray := pair.([]interface{})
	if !isArray || len(p) != 2 {
		return "", "", false
	}
	key, keyOK := p[0].(string)
	val, valOK := p[1].(string)
	return key, val, keyOK && valOK
}

// UnmarshalUUID extracts a UUID from an OVSDB value
func UnmarshalUUID(value interface{}) (string, error) {
	switch v := value.(type) {
	case string:
		return v, nil
	case []interface{}:
		if len(v) == 2 && v[0] == "uuid" {
			if uuid, ok := v[1].(string); ok {
				return uuid, nil
			}
		}
	case map[string]interface{}:
		if uuid, ok := v["uuid"].(string); ok {
			return uuid, nil
		}
	}
	return "", ErrInvalidUUID
}

// MarshalJSON implements json.Marshaler for UUID
func (u UUID) MarshalJSON() ([]byte, error) {
	return json.Marshal([]string{"uuid", u.UUID})
}

// UnmarshalJSON implements json.Unmarshaler for UUID
func (u *UUID) UnmarshalJSON(data []byte) error {
	// Try to unmarshal as array first ["uuid", "actual-uuid"]
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		if len(arr) == 2 && arr[0] == "uuid" {
			u.UUID = arr[1]
			return nil
		}
	}

	// Try to unmarshal as simple object {"uuid": "actual-uuid"}
	type plainUUID UUID
	var plain plainUUID
	if err := json.Unmarshal(data, &plain); err == nil {
		*u = UUID(plain)
		return nil
	}

	return ErrInvalidUUID
}

// MarshalJSON implements json.Marshaler for NamedUUID
func (n NamedUUID) MarshalJSON() ([]byte, error) {
	return json.Marshal([]string{"named-uuid", n.NamedUUID})
}
