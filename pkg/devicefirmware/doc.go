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

// Package devicefirmware lists the firmware revisions of the devices of a
// node: its management controller and each device the controller answers for.
//
// A device is listed once, with every firmware it runs. A firmware that could
// not be read stays in the list with the reason, because a device that is
// left out looks like a device that is not there. A list whose controller did
// not name all of its devices is marked as partial, and a device missing from
// it does not count as removed.
//
// The devices on the PCI bus of a node are asked and recorded by go-quicbaas;
// this package has no reading of the bus.
package devicefirmware
