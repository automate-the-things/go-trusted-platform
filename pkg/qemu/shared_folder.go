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

package qemu

import (
	"os"
	"regexp"
	"slices"
	"strings"
)

// No guest gets a folder of its host. This file holds every name QEMU has for
// such a folder, and it is the only one that may (pkg/arch checks it). Read
// the lists again at each new release of QEMU.
var (
	// sharedFolderFlags are the options that share a folder by themselves.
	sharedFolderFlags = []string{"virtfs", "virtfs_synth", "fsdev"}

	// sharedFolderDrivers are the device and block drivers, each with every
	// name that continues it after a dash (the bus it sits on). The two
	// generic vhost-user devices take the kind of device as a number.
	sharedFolderDrivers = []string{
		"virtio-9p", "vhost-user-fs", "vhost-user-device", "vhost-user-test-device", "usb-mtp", "vvfat",
	}

	// sharedFolderNetKeys are the keys of user networking that serve a folder.
	sharedFolderNetKeys = []string{"smb", "tftp"}

	// sharedFolderDisk starts the name of a disk that QEMU makes of a folder.
	sharedFolderDisk = "fat:"

	sharedFolderPattern = regexp.MustCompile(
		`(?:^|[,=:"{\s])(?:` + strings.Join(sharedFolderDrivers, "|") + `)(?:$|[-,"}\s])` +
			`|(?:^|[,{\s])"?(?:` + strings.Join(sharedFolderNetKeys, "|") + `)"?\s*[=:]` +
			`|(?:^|[=:"\s])` + sharedFolderDisk)
)

// refuseSharedFolders returns ErrSharedFolderRefused when a finished QEMU
// command line shares a folder of the host. It reads every argument whole, so
// a device named in a later key of another option is found too.
func refuseSharedFolders(args []string) error {
	for _, arg := range args {
		flag := strings.HasPrefix(arg, "-") && slices.Contains(sharedFolderFlags, strings.TrimLeft(arg, "-"))
		if flag || sharedFolderPattern.MatchString(arg) {
			return &SentinelCauseError{Sentinel: ErrSharedFolderRefused, Cause: &MessageError{Msg: arg}}
		}
	}
	return nil
}

// CheckDiskPath returns ErrSharedFolderRefused when path names a folder and
// not a disk image. A path that does not exist is no folder.
func CheckDiskPath(path string) error {
	folder := strings.HasPrefix(path, sharedFolderDisk)
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		folder = true
	}
	if folder {
		return &SentinelCauseError{Sentinel: ErrSharedFolderRefused, Cause: &MessageError{Msg: path + " is a folder, not a disk image"}}
	}
	return nil
}
