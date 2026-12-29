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

// Package nbdtest builds NBD export volumes for tests, byte by byte, as
// parted and mkfs.vfat lay out a diskless-nbd node's metadata area: a
// protective MBR, a GPT whose partition 1 starts at 1 MiB, and a FAT32 file
// system in it with long names. It writes the formats independently of the
// reader in package nbd, so a test of one checks the other.
//
// Like package nbd, it is built only with the nbd build tag; this file is
// untagged so the package exists in a build without it.
package nbdtest
