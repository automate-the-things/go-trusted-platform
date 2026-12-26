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

//go:build integration

package luks

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	daemonpkg "github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app/backends"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers/surface"
)

// Environment variable names for service endpoints.
const (
	EnvPlatformGRPCEndpoint = "PLATFORM_GRPC_ENDPOINT"
	EnvPlatformRESTEndpoint = "PLATFORM_REST_ENDPOINT"
	EnvPlatformQUICEndpoint = "PLATFORM_QUIC_ENDPOINT"
	EnvPlatformMCPEndpoint  = "PLATFORM_MCP_ENDPOINT"
	EnvPlatformUnixSocket   = "PLATFORM_UNIX_SOCKET"
	EnvPlatformCTL          = "PLATFORMCTL_PATH"
)

// ServiceEndpoints collects per-transport endpoint strings.
type ServiceEndpoints struct {
	PlatformGRPC string
	PlatformREST string
	PlatformQUIC string
	PlatformMCP  string
	PlatformUnix string
	PlatformCTL  string
}

// GetServiceEndpoints returns the default devcontainer endpoints.
func GetServiceEndpoints() *ServiceEndpoints {
	return &ServiceEndpoints{
		PlatformGRPC: "localhost:10443",
		PlatformREST: "http://localhost:8443",
		PlatformQUIC: "localhost:9444",
		PlatformMCP:  "localhost:9445",
		PlatformUnix: "/run/platformd.sock",
		PlatformCTL:  "platformctl",
	}
}

// isHardwareRefusal reports whether err is one of the LUKS backend's typed
// refusals of a FIDO2 or TPM enrolment on a host without the hardware. No
// other error is accepted from those enrolments.
func isHardwareRefusal(err error) bool {
	return surface.IsDeclaredRefusal(err,
		backends.ErrLUKSFIDO2NotWired,
		backends.ErrLUKSTPMNotWired,
		backends.ErrLUKSHardwareUnavailable,
	)
}

// isPINRefusal reports whether err is the daemon's refusal of a PIN-required
// FIDO2 enrolment (#934).
func isPINRefusal(err error) bool {
	return surface.IsDeclaredRefusal(err, daemonpkg.ErrLUKSFIDO2PINUnsupported)
}

// IsRoot returns true when the test is running as uid 0.
func IsRoot() bool { return os.Geteuid() == 0 }

// LoopDevice represents a loopback-backed LUKS2 volume created for a test.
// Tear it down with Cleanup when the test is finished.
type LoopDevice struct {
	// BackingFile is the sparse file backing the loop device.
	BackingFile string
	// DevicePath is the /dev/loopN path the kernel assigned.
	DevicePath string
	// InitialPassphrase is the first passphrase enrolled on the volume.
	InitialPassphrase string
}

// loopMajor is the block device major number of the kernel's loop driver.
const loopMajor = 7

// ensureFreeLoopNode creates the /dev node of the next free loop device when
// it is missing. A container's /dev lists only the loop devices that existed
// when it started, while the kernel can hand out a newer one.
func ensureFreeLoopNode() error {
	ctl, err := os.OpenFile("/dev/loop-control", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open loop control: %w", err)
	}
	defer ctl.Close()
	free, err := unix.IoctlRetInt(int(ctl.Fd()), unix.LOOP_CTL_GET_FREE)
	if err != nil {
		return fmt.Errorf("find a free loop device: %w", err)
	}
	node := "/dev/loop" + strconv.Itoa(free)
	err = unix.Mknod(node, unix.S_IFBLK|0o600, int(unix.Mkdev(loopMajor, uint32(free))))
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("create %s: %w", node, err)
	}
	return nil
}

// attachLoop attaches backing to a free loop device and returns its path. It
// retries because another process can take the free device first.
func attachLoop(ctx context.Context, backing string) (string, error) {
	const attempts = 5
	var lastErr error
	for range attempts {
		if err := ensureFreeLoopNode(); err != nil {
			return "", err
		}
		var stdout, stderr bytes.Buffer
		losetup := exec.CommandContext(ctx, "losetup", "--find", "--show", backing)
		losetup.Stdout = &stdout
		losetup.Stderr = &stderr
		if err := losetup.Run(); err != nil {
			lastErr = fmt.Errorf("losetup: %w: %s", err, stderr.String())
			continue
		}
		device := strings.TrimSpace(stdout.String())
		if device == "" {
			return "", fmt.Errorf("losetup returned empty device path")
		}
		return device, nil
	}
	return "", lastErr
}

// NewLoopDevice creates a 32 MiB sparse file (a LUKS2 header reserves the
// first 16 MiB), attaches it to a loop device,
// and formats it as LUKS2 via "cryptsetup luksFormat". Returns the device
// path plus the initial passphrase that was enrolled.
//
// Requires root.
func NewLoopDevice(ctx context.Context) (*LoopDevice, error) {
	if !IsRoot() {
		return nil, fmt.Errorf("NewLoopDevice requires root")
	}

	f, err := os.CreateTemp("", "platformd-luks-loop-*.img")
	if err != nil {
		return nil, fmt.Errorf("create backing file: %w", err)
	}
	backing := f.Name()
	if err := f.Truncate(32 * 1024 * 1024); err != nil {
		f.Close()
		os.Remove(backing)
		return nil, fmt.Errorf("truncate backing file: %w", err)
	}
	f.Close()

	device, err := attachLoop(ctx, backing)
	if err != nil {
		os.Remove(backing)
		return nil, err
	}

	passBytes := make([]byte, 16)
	if _, err := rand.Read(passBytes); err != nil {
		_ = exec.Command("losetup", "-d", device).Run()
		os.Remove(backing)
		return nil, fmt.Errorf("random passphrase: %w", err)
	}
	passphrase := fmt.Sprintf("%x", passBytes)

	// cryptsetup luksFormat expects the passphrase on stdin. Use --batch-mode
	// + --force-password to skip the interactive confirmation + warnings.
	format := exec.CommandContext(ctx, "cryptsetup", "luksFormat", "--batch-mode",
		"--force-password", "--pbkdf", "argon2id", "--iter-time", "100",
		"--type", "luks2", device)
	format.Stdin = strings.NewReader(passphrase)
	var ferr bytes.Buffer
	format.Stderr = &ferr
	if err := format.Run(); err != nil {
		_ = exec.Command("losetup", "-d", device).Run()
		os.Remove(backing)
		return nil, fmt.Errorf("cryptsetup luksFormat %s: %w: %s", device, err, ferr.String())
	}

	return &LoopDevice{
		BackingFile:       backing,
		DevicePath:        device,
		InitialPassphrase: passphrase,
	}, nil
}

// TestPassphrase reports whether passphrase opens keyslot slot, asking
// cryptsetup rather than platformd so the answer does not depend on the code
// under test. It maps nothing.
func (d *LoopDevice) TestPassphrase(ctx context.Context, slot int32, passphrase string) error {
	cmd := exec.CommandContext(ctx, "cryptsetup", "open", "--test-passphrase", "--batch-mode",
		"--type", "luks2", "--key-slot", strconv.Itoa(int(slot)), "--key-file", "-", d.DevicePath)
	cmd.Stdin = strings.NewReader(passphrase)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("cryptsetup open --test-passphrase slot %d: %w: %s", slot, err, out)
	}
	return nil
}

// Cleanup detaches the loop device and removes the backing file. Safe to
// call on a zero-value LoopDevice.
func (d *LoopDevice) Cleanup(ctx context.Context) {
	if d == nil {
		return
	}
	if d.DevicePath != "" {
		_ = exec.CommandContext(ctx, "losetup", "-d", d.DevicePath).Run()
	}
	if d.BackingFile != "" {
		os.Remove(d.BackingFile)
	}
}
