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

package uefi

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
)

// LoadOptionActive is LOAD_OPTION_ACTIVE: the boot manager may start the entry.
const LoadOptionActive uint32 = 0x00000001

// MaxLoadOptionSize bounds a load option this package encodes or decodes. The
// device path list alone can state 64 KiB, so the bound is twice that.
const MaxLoadOptionSize = 128 * 1024

// Device path node types and subtypes (UEFI specification, section 10.3).
const (
	devicePathTypeMedia uint8 = 0x04
	devicePathTypeEnd   uint8 = 0x7F

	devicePathMediaHardDrive uint8 = 0x01
	devicePathMediaFilePath  uint8 = 0x04
	devicePathEndEntire      uint8 = 0xFF

	// devicePathHeaderSize is Type(1) + SubType(1) + Length(2).
	devicePathHeaderSize = 4
	// loadOptionHeaderSize is Attributes(4) + FilePathListLength(2).
	loadOptionHeaderSize = 6

	// hardDriveDataSize is a hard drive node without its header:
	// PartitionNumber(4) + PartitionStart(8) + PartitionSize(8) +
	// PartitionSignature(16) + PartitionFormat(1) + SignatureType(1).
	hardDriveDataSize      = 38
	hardDriveFormatGPT     = 0x02
	hardDriveSignatureGUID = 0x02
)

// LoadOptionError reports a load option that cannot be encoded or decoded. It
// matches ErrInvalidFormat.
type LoadOptionError struct {
	// Field is the part of the load option that is wrong.
	Field string
	// Reason says what is wrong with it.
	Reason string
}

// Error implements the error interface.
func (e *LoadOptionError) Error() string {
	return "uefi: invalid load option: " + e.Field + ": " + e.Reason
}

// Unwrap returns ErrInvalidFormat.
func (e *LoadOptionError) Unwrap() error { return ErrInvalidFormat }

// DevicePathNode is one node of a device path. Data excludes the node's header.
type DevicePathNode struct {
	Type    uint8
	SubType uint8
	Data    []byte
}

// DevicePath is one device path, without the node that ends it.
type DevicePath []DevicePathNode

// LoadOption is an EFI_LOAD_OPTION, the content of a Boot#### variable.
type LoadOption struct {
	Attributes  uint32
	Description string
	// FilePaths holds the device paths. The first one names the image.
	FilePaths []DevicePath
	// OptionalData is handed to the image as its load options.
	OptionalData []byte
}

// HardDrive names a GPT partition in a device path.
type HardDrive struct {
	// Number is the partition's index in the table, from 1.
	Number uint32
	// Start and Size are in logical blocks of the disk.
	Start uint64
	Size  uint64
	// GUID is the unique GUID of the partition.
	GUID GUID
}

// Node encodes the partition as a hard drive media device path node.
func (h HardDrive) Node() DevicePathNode {
	data := make([]byte, 0, hardDriveDataSize)
	data = binary.LittleEndian.AppendUint32(data, h.Number)
	data = binary.LittleEndian.AppendUint64(data, h.Start)
	data = binary.LittleEndian.AppendUint64(data, h.Size)
	data = append(data, h.GUID.Bytes()...)
	data = append(data, hardDriveFormatGPT, hardDriveSignatureGUID)
	return DevicePathNode{Type: devicePathTypeMedia, SubType: devicePathMediaHardDrive, Data: data}
}

// HardDrive decodes a hard drive node. It reports false for any other node and
// for a partition that is not named by a GPT GUID.
func (n DevicePathNode) HardDrive() (HardDrive, bool) {
	if n.Type != devicePathTypeMedia || n.SubType != devicePathMediaHardDrive || len(n.Data) != hardDriveDataSize {
		return HardDrive{}, false
	}
	if n.Data[36] != hardDriveFormatGPT || n.Data[37] != hardDriveSignatureGUID {
		return HardDrive{}, false
	}
	guid, err := GUIDFromBytes(n.Data[20:36])
	if err != nil {
		return HardDrive{}, false
	}
	return HardDrive{
		Number: binary.LittleEndian.Uint32(n.Data[0:4]),
		Start:  binary.LittleEndian.Uint64(n.Data[4:12]),
		Size:   binary.LittleEndian.Uint64(n.Data[12:20]),
		GUID:   guid,
	}, true
}

// NewFilePathNode encodes a path on a file system as a file path node. Slashes
// become the backslashes the firmware uses, and the path starts at the root.
func NewFilePathNode(path string) DevicePathNode {
	path = `\` + strings.TrimLeft(strings.ReplaceAll(path, "/", `\`), `\`)
	return DevicePathNode{Type: devicePathTypeMedia, SubType: devicePathMediaFilePath, Data: encodeUTF16LE(path)}
}

// FilePath decodes a file path node. It reports false for any other node.
func (n DevicePathNode) FilePath() (string, bool) {
	if n.Type != devicePathTypeMedia || n.SubType != devicePathMediaFilePath {
		return "", false
	}
	return decodeUTF16LE(n.Data), true
}

// Bytes encodes the load option as the data of a Boot#### variable.
func (o *LoadOption) Bytes() ([]byte, error) {
	if strings.ContainsRune(o.Description, 0) {
		return nil, &LoadOptionError{Field: "description", Reason: "contains a null character"}
	}
	if len(o.FilePaths) == 0 {
		return nil, &LoadOptionError{Field: "device path", Reason: "missing"}
	}
	var paths []byte
	for _, path := range o.FilePaths {
		encoded, err := path.bytes()
		if err != nil {
			return nil, err
		}
		paths = append(paths, encoded...)
	}
	if len(paths) > math.MaxUint16 {
		return nil, &LoadOptionError{Field: "device path", Reason: "longer than its length field can state"}
	}

	out := binary.LittleEndian.AppendUint32(nil, o.Attributes)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(paths))) // #nosec G115 -- bounded above
	out = append(out, encodeUTF16LE(o.Description)...)
	out = append(out, paths...)
	out = append(out, o.OptionalData...)
	if len(out) > MaxLoadOptionSize {
		return nil, &LoadOptionError{Field: "size", Reason: "too large"}
	}
	return out, nil
}

// bytes encodes the device path and the node that ends it.
func (p DevicePath) bytes() ([]byte, error) {
	var out []byte
	for _, node := range p {
		if node.isEnd() {
			return nil, &LoadOptionError{Field: "device path", Reason: "contains an end node"}
		}
		length := devicePathHeaderSize + len(node.Data)
		if length > math.MaxUint16 {
			return nil, &LoadOptionError{Field: "device path node", Reason: "longer than its length field can state"}
		}
		out = append(out, node.Type, node.SubType)
		out = binary.LittleEndian.AppendUint16(out, uint16(length)) // #nosec G115 -- bounded above
		out = append(out, node.Data...)
	}
	return append(out, devicePathTypeEnd, devicePathEndEntire, devicePathHeaderSize, 0), nil
}

// isEnd reports whether the node ends the whole device path.
func (n DevicePathNode) isEnd() bool {
	return n.Type == devicePathTypeEnd && n.SubType == devicePathEndEntire
}

// ParseLoadOption decodes the data of a Boot#### variable. The result shares no
// memory with data.
func ParseLoadOption(data []byte) (*LoadOption, error) {
	if len(data) > MaxLoadOptionSize {
		return nil, &LoadOptionError{Field: "size", Reason: "too large"}
	}
	if len(data) < loadOptionHeaderSize {
		return nil, &LoadOptionError{Field: "header", Reason: "truncated"}
	}
	option := &LoadOption{Attributes: binary.LittleEndian.Uint32(data[0:4])}
	pathsLength := int(binary.LittleEndian.Uint16(data[4:6]))

	rest := data[loadOptionHeaderSize:]
	end := utf16TerminatorOffset(rest)
	if end < 0 {
		return nil, &LoadOptionError{Field: "description", Reason: "not terminated"}
	}
	option.Description = decodeUTF16LE(rest[:end])
	rest = rest[end+2:]

	if pathsLength > len(rest) {
		return nil, &LoadOptionError{Field: "device path", Reason: "truncated"}
	}
	paths, err := parseDevicePaths(rest[:pathsLength])
	if err != nil {
		return nil, err
	}
	option.FilePaths = paths
	option.OptionalData = bytes.Clone(rest[pathsLength:])
	return option, nil
}

// utf16TerminatorOffset returns the offset of the first null UTF-16 code unit
// in data, or -1.
func utf16TerminatorOffset(data []byte) int {
	for i := 0; i+1 < len(data); i += 2 {
		if data[i] == 0 && data[i+1] == 0 {
			return i
		}
	}
	return -1
}

// parseDevicePaths decodes a packed list of device paths, each ended by its own
// end node.
func parseDevicePaths(data []byte) ([]DevicePath, error) {
	if len(data) == 0 {
		return nil, &LoadOptionError{Field: "device path", Reason: "missing"}
	}
	var paths []DevicePath
	path := DevicePath{}
	ended := false
	for len(data) > 0 {
		if len(data) < devicePathHeaderSize {
			return nil, &LoadOptionError{Field: "device path node", Reason: "truncated"}
		}
		length := int(binary.LittleEndian.Uint16(data[2:4]))
		if length < devicePathHeaderSize {
			return nil, &LoadOptionError{Field: "device path node", Reason: "shorter than its header"}
		}
		if length > len(data) {
			return nil, &LoadOptionError{Field: "device path node", Reason: "truncated"}
		}
		node := DevicePathNode{Type: data[0], SubType: data[1], Data: bytes.Clone(data[devicePathHeaderSize:length])}
		data = data[length:]
		ended = node.isEnd()
		if !ended {
			path = append(path, node)
			continue
		}
		if len(node.Data) != 0 {
			return nil, &LoadOptionError{Field: "device path", Reason: "end node carries data"}
		}
		paths = append(paths, path)
		path = DevicePath{}
	}
	if !ended {
		return nil, &LoadOptionError{Field: "device path", Reason: "not ended"}
	}
	return paths, nil
}
