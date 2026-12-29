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
	"fmt"
	"slices"

	csipb "github.com/container-storage-interface/spec/lib/go/csi"
)

// volumeAccessModes are the access modes of a volume: those of a single node.
// A mode that is not listed is refused, also one a later CSI version adds.
var volumeAccessModes = []csipb.VolumeCapability_AccessMode_Mode{
	csipb.VolumeCapability_AccessMode_SINGLE_NODE_WRITER,
	csipb.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY,
	csipb.VolumeCapability_AccessMode_SINGLE_NODE_SINGLE_WRITER,
	csipb.VolumeCapability_AccessMode_SINGLE_NODE_MULTI_WRITER,
}

// ValidateCapability refuses a capability a volume does not have: an access
// mode of more than one node with ErrAccessModeNotSupported, and an access
// type other than a mount with ErrBlockModeNotSupported. A mode or a type that
// is missing is refused with the same error.
func ValidateCapability(capability *csipb.VolumeCapability) error {
	if mode := capability.GetAccessMode().GetMode(); !slices.Contains(volumeAccessModes, mode) {
		return fmt.Errorf("%w: access mode %s", ErrAccessModeNotSupported, mode)
	}
	if capability.GetMount() == nil {
		return ErrBlockModeNotSupported
	}
	return nil
}

// ValidateSource refuses a volume that is to start with content, whatever the
// source is, with ErrSourceNotSupported. An empty volume has no source.
func ValidateSource(source *csipb.VolumeContentSource) error {
	if source != nil {
		return ErrSourceNotSupported
	}
	return nil
}
