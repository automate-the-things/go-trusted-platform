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

//go:build kubernetes

package csi

import (
	"errors"
	"testing"

	csipb "github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func mountCapability(mode csipb.VolumeCapability_AccessMode_Mode) *csipb.VolumeCapability {
	return &csipb.VolumeCapability{
		AccessType: &csipb.VolumeCapability_Mount{Mount: &csipb.VolumeCapability_MountVolume{}},
		AccessMode: &csipb.VolumeCapability_AccessMode{Mode: mode},
	}
}

// requireRefusal checks that err is want and reaches a gRPC caller as
// InvalidArgument.
func requireRefusal(t *testing.T, name string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: error = %v, want %v", name, err, want)
	}
	if code := status.Code(err); code != codes.InvalidArgument {
		t.Errorf("%s: code = %s, want InvalidArgument", name, code)
	}
}

// Of every mode CSI defines, a volume has those of a single node. A mode CSI
// does not define and a missing one are refused too.
func TestValidateCapability_RefusesSharedWriters(t *testing.T) {
	singleNode := map[csipb.VolumeCapability_AccessMode_Mode]bool{
		csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER:        true,
		csipb.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY:   true,
		csipb.VolumeCapability_AccessMode_SINGLE_NODE_SINGLE_WRITER: true,
		csipb.VolumeCapability_AccessMode_SINGLE_NODE_MULTI_WRITER:  true,
	}
	for number, name := range csipb.VolumeCapability_AccessMode_Mode_name {
		mode := csipb.VolumeCapability_AccessMode_Mode(number)
		err := ValidateCapability(mountCapability(mode))
		if singleNode[mode] {
			if err != nil {
				t.Errorf("%s: %v, want it accepted", name, err)
			}
			continue
		}
		requireRefusal(t, name, err, ErrAccessModeNotSupported)
	}

	noMode := mountCapability(0)
	noMode.AccessMode = nil
	for name, capability := range map[string]*csipb.VolumeCapability{
		"undefined mode":   mountCapability(1000),
		"no mode":          noMode,
		"empty capability": {},
		"no capability":    nil,
	} {
		requireRefusal(t, name, ValidateCapability(capability), ErrAccessModeNotSupported)
	}
}

func TestValidateCapability_RefusesRawBlock(t *testing.T) {
	block := mountCapability(csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER)
	block.AccessType = &csipb.VolumeCapability_Block{Block: &csipb.VolumeCapability_BlockVolume{}}
	requireRefusal(t, "block", ValidateCapability(block), ErrBlockModeNotSupported)

	noType := mountCapability(csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER)
	noType.AccessType = nil
	requireRefusal(t, "no access type", ValidateCapability(noType), ErrBlockModeNotSupported)
}

func TestValidateSource_RefusesSnapshotAndClone(t *testing.T) {
	for name, source := range map[string]*csipb.VolumeContentSource{
		"snapshot": {Type: &csipb.VolumeContentSource_Snapshot{
			Snapshot: &csipb.VolumeContentSource_SnapshotSource{SnapshotId: "snapshot-1"},
		}},
		"clone": {Type: &csipb.VolumeContentSource_Volume{
			Volume: &csipb.VolumeContentSource_VolumeSource{VolumeId: "volume-1"},
		}},
		"source without a type": {},
	} {
		requireRefusal(t, name, ValidateSource(source), ErrSourceNotSupported)
	}
	if err := ValidateSource(nil); err != nil {
		t.Errorf("no source: %v, want it accepted", err)
	}
}
