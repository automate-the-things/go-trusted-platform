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

// Package tpmdetect tells a hardware TPM from a software TPM. The initrd and
// the first boot use it before a TPM is open.
package tpmdetect

import (
	"os"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// defaultSwtpmStateDir is the directory in which swtpm keeps its state and its
// socket.
const defaultSwtpmStateDir = "/var/lib/swtpm"

// TPMType represents the type of TPM device
type TPMType int

const (
	// HardwareTPM represents a physical TPM device
	HardwareTPM TPMType = iota

	// SoftwareTPM represents a software TPM (swtpm)
	SoftwareTPM
)

func (t TPMType) String() string {
	switch t {
	case HardwareTPM:
		return "hardware"
	case SoftwareTPM:
		return "software"
	default:
		return "unknown"
	}
}

// Host is how a detector sees the host. A nil field means the real host.
type Host struct {
	// Path gives the place of a fixed host path.
	Path func(path string) string

	// IsSocket and IsDevice report the file type of a path.
	IsSocket func(path string) bool
	IsDevice func(path string) bool
}

// TPMDetector provides TPM type detection functionality
type TPMDetector struct {
	logger *logging.Logger
	host   Host
}

// New creates a TPM detector for host.
func New(logger *logging.Logger, host Host) *TPMDetector {
	if host.Path == nil {
		host.Path = func(path string) string { return path }
	}
	if host.IsSocket == nil {
		host.IsSocket = IsSocket
	}
	if host.IsDevice == nil {
		host.IsDevice = IsDevice
	}
	return &TPMDetector{logger: logger, host: host}
}

// DetectTPMType detects whether the system has a hardware or software TPM
// Detection logic:
// 1. Check for swtpm Unix domain socket at /var/lib/swtpm/swtpm.sock
// 2. Check for hardware TPM at /dev/tpmrm0
// 3. Check for hardware TPM at /dev/tpm0
// 4. Return error if no TPM found
//
// If an swtpm socket exists, this indicates an in-guest virtual TPM where
// PCR values are not stable across boots, so PCR sealing should be disabled.
func (d *TPMDetector) DetectTPMType() (TPMType, string, error) {
	// Check for swtpm socket first - this indicates software TPM
	// If the socket exists, it means swtpm is already running (in-guest vTPM)
	swtpmSocket := d.host.Path(defaultSwtpmStateDir + "/swtpm.sock")
	if d.host.IsSocket(swtpmSocket) {
		d.logger.Info("Detected software TPM (swtpm) - already running")
		d.logger.Info("In-guest swtpm detected - PCR sealing should be disabled")
		return SoftwareTPM, swtpmSocket, nil
	}

	// Check for hardware TPM resource manager device
	if d.host.IsDevice("/dev/tpmrm0") {
		d.logger.Info("Detected hardware TPM (tpmrm0)")
		return HardwareTPM, "/dev/tpmrm0", nil
	}

	// Check for hardware TPM device (no resource manager)
	if d.host.IsDevice("/dev/tpm0") {
		d.logger.Info("Detected hardware TPM (tpm0)")
		return HardwareTPM, "/dev/tpm0", nil
	}

	return 0, "", &common.MessageError{Msg: "no TPM device found"}
}

// DetectOrStartTPM detects the TPM and, when there is none, prepares the state
// directory for swtpm. It does not start swtpm: the caller does, with its
// state in the directory and its server socket at the returned path.
// Returns:
// - TPMType: hardware or software
// - device path or socket path
// - boolean indicating that the caller has to start (and later stop) swtpm
// - error if detection or preparation failed
func (d *TPMDetector) DetectOrStartTPM(swtpmStateDir string) (TPMType, string, bool, error) {
	// First try to detect existing TPM
	tpmType, device, err := d.DetectTPMType()
	if err == nil {
		// TPM already available
		return tpmType, device, false, nil
	}

	// No TPM found, try to start swtpm
	d.logger.Info("No TPM device found, attempting to start swtpm")

	if swtpmStateDir == "" {
		swtpmStateDir = d.host.Path(defaultSwtpmStateDir)
	}

	// Ensure state directory exists
	if err := os.MkdirAll(swtpmStateDir, 0755); err != nil {
		return 0, "", false, &common.WrappedError{Msg: "failed to create swtpm state directory", Err: err}
	}

	// Check if swtpm is installed
	if !d.commandExists("swtpm") {
		return 0, "", false, &common.MessageError{Msg: "no TPM device available and swtpm not installed"}
	}

	d.logger.Info("Starting software TPM (swtpm)...")

	// Clean up any stale sockets and lock files
	swtpmSocket := swtpmStateDir + "/swtpm.sock"
	for _, stale := range []string{
		swtpmSocket,
		swtpmSocket + ".ctrl",
		swtpmStateDir + "/.lock",
		swtpmStateDir + "/tpm2-00.permall.lock",
	} {
		os.Remove(stale)
	}

	return SoftwareTPM, swtpmSocket, true, nil
}

// commandExists checks if a command is in one of the system directories.
func (d *TPMDetector) commandExists(cmd string) bool {
	for _, dir := range []string{"/usr/bin/", "/usr/sbin/", "/sbin/"} {
		if _, err := os.Stat(d.host.Path(dir + cmd)); err == nil {
			return true
		}
	}
	return false
}

// IsSocket checks if the given path is a Unix domain socket
func IsSocket(path string) bool {
	return fileModeIs(path, os.ModeSocket)
}

// IsDevice checks if the given path is a device file
func IsDevice(path string) bool {
	return fileModeIs(path, os.ModeDevice)
}

// fileModeIs reports whether path exists and has the mode bit set.
func fileModeIs(path string, bit os.FileMode) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode()&bit != 0
}
