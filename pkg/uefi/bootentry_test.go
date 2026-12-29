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
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func bootEntryOption() *LoadOption {
	return &LoadOption{
		Attributes:  LoadOptionActive,
		Description: "Tp",
		FilePaths: []DevicePath{{
			HardDrive{
				Number: 1, Start: 2048, Size: 4096,
				GUID: MustParseGUID("00112233-4455-6677-8899-AABBCCDDEEFF"),
			}.Node(),
			NewFilePathNode("EFI/a.efi"),
		}},
	}
}

// bootEntryBytes is bootEntryOption written out by hand from the UEFI
// specification, so an error made alike in both directions still shows.
const bootEntryBytes = "01000000" + "4800" + // attributes, length of the device path
	"540070000000" + // "Tp"
	"04012a00" + "01000000" + "0008000000000000" + "0010000000000000" +
	"33221100554477668899aabbccddeeff" + "0202" +
	"04041a00" + "5c004500460049005c0061002e006500660069000000" + // \EFI\a.efi
	"7fff0400"

func TestLoadOption_RoundTrip(t *testing.T) {
	t.Run("the bytes of the specification", func(t *testing.T) {
		data, err := bootEntryOption().Bytes()
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(data); got != bootEntryBytes {
			t.Fatalf("encoded\n got %s\nwant %s", got, bootEntryBytes)
		}
	})

	withData := bootEntryOption()
	withData.OptionalData = []byte{0, 1, 2}
	twoPaths := bootEntryOption()
	twoPaths.Description = "Trusted Platform ü"
	twoPaths.FilePaths = append(twoPaths.FilePaths, DevicePath{{Type: 1, SubType: 1, Data: []byte{9, 8}}})
	for name, option := range map[string]*LoadOption{
		"one path": bootEntryOption(), "optional data": withData, "two paths": twoPaths,
	} {
		t.Run(name, func(t *testing.T) {
			data, err := option.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseLoadOption(data)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.OptionalData) == 0 {
				got.OptionalData = nil
			}
			if !reflect.DeepEqual(got, option) {
				t.Fatalf("decoded %+v, want %+v", got, option)
			}
		})
	}

	t.Run("the nodes name the partition and the file", func(t *testing.T) {
		path := bootEntryOption().FilePaths[0]
		drive, ok := path[0].HardDrive()
		if !ok || drive.Node().Type != path[0].Type || drive.Number != 1 || drive.Start != 2048 || drive.Size != 4096 ||
			drive.GUID.String() != "00112233-4455-6677-8899-AABBCCDDEEFF" {
			t.Fatalf("hard drive node decoded as %+v, %v", drive, ok)
		}
		if file, ok := path[1].FilePath(); !ok || file != `\EFI\a.efi` {
			t.Fatalf("file path node decoded as %q, %v", file, ok)
		}
		if _, ok := path[1].HardDrive(); ok {
			t.Fatal("a file path node decoded as a hard drive")
		}
		if _, ok := path[0].FilePath(); ok {
			t.Fatal("a hard drive node decoded as a file path")
		}
	})
}

func wantLoadOptionError(t *testing.T, err error) {
	t.Helper()
	var typed *LoadOptionError
	if !errors.As(err, &typed) || !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("error %v, want a LoadOptionError that matches ErrInvalidFormat", err)
	}
}

func TestParseLoadOption_HostileInput(t *testing.T) {
	whole, err := hex.DecodeString(bootEntryBytes)
	if err != nil {
		t.Fatal(err)
	}
	// The option carries no optional data, so every shorter prefix is cut
	// inside a field.
	for n := range whole {
		_, err := ParseLoadOption(whole[:n])
		wantLoadOptionError(t, err)
	}

	head := "01000000"
	for name, in := range map[string]string{
		"description not terminated":       head + "0400" + "5400",
		"no device path":                   head + "0000" + "0000",
		"path length beyond the data":      head + "ffff" + "0000" + "7fff0400",
		"node shorter than its header":     head + "0400" + "0000" + "04040300",
		"node of length zero":              head + "0400" + "0000" + "04040000",
		"node beyond the path":             head + "0800" + "0000" + "0404ffff" + "7fff0400",
		"path without an end":              head + "0400" + "0000" + "04040400",
		"bytes after the end of the path":  head + "0600" + "0000" + "7fff0400" + "0404",
		"end node with data":               head + "0500" + "0000" + "7fff050000",
		"second path without an end":       head + "0800" + "0000" + "7fff0400" + "04040400",
		"path cut inside the end node":     head + "0300" + "0000" + "7fff0400",
		"description of an odd byte count": head + "0400" + "540000",
	} {
		t.Run(name, func(t *testing.T) {
			data, err := hex.DecodeString(in)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ParseLoadOption(data)
			wantLoadOptionError(t, err)
		})
	}

	t.Run("oversized", func(t *testing.T) {
		_, err := ParseLoadOption(append(whole, make([]byte, MaxLoadOptionSize)...))
		wantLoadOptionError(t, err)
	})
}

func TestLoadOption_BytesRefusesWhatItCannotState(t *testing.T) {
	big := make([]byte, 40000)
	for name, change := range map[string]func(*LoadOption){
		"null in the description": func(o *LoadOption) { o.Description = "a\x00b" },
		"no device path":          func(o *LoadOption) { o.FilePaths = nil },
		"end node inside a path": func(o *LoadOption) {
			o.FilePaths[0] = append(o.FilePaths[0], DevicePathNode{Type: 0x7F, SubType: 0xFF})
		},
		"node too long": func(o *LoadOption) { o.FilePaths[0][0].Data = make([]byte, 65532) },
		"paths too long": func(o *LoadOption) {
			o.FilePaths = []DevicePath{{{Type: 1, Data: big}}, {{Type: 1, Data: big}}}
		},
		"option too large": func(o *LoadOption) { o.Description = strings.Repeat("a", MaxLoadOptionSize/2) },
	} {
		t.Run(name, func(t *testing.T) {
			option := bootEntryOption()
			change(option)
			_, err := option.Bytes()
			wantLoadOptionError(t, err)
		})
	}
}

func FuzzParseLoadOption(f *testing.F) {
	whole, err := hex.DecodeString(bootEntryBytes)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(whole)
	f.Add(append(whole, 1, 2, 3))
	f.Add([]byte{1, 0, 0, 0, 4, 0, 0, 0, 0x7f, 0xff, 4, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		option, err := ParseLoadOption(data)
		if err != nil {
			wantLoadOptionError(t, err)
			return
		}
		for _, path := range option.FilePaths {
			for _, node := range path {
				node.HardDrive()
				node.FilePath()
			}
		}
		encoded, err := option.Bytes()
		if err != nil {
			t.Fatalf("a decoded option does not encode: %v", err)
		}
		again, err := ParseLoadOption(encoded)
		if err != nil || !reflect.DeepEqual(again, option) {
			t.Fatalf("decoded again as %+v (%v), want %+v", again, err, option)
		}
	})
}
