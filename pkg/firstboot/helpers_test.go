package firstboot

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/partition"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

func testLogger() *logging.Logger {
	return logging.NewLogger(slog.LevelDebug, nil)
}

// errSeam is the failure the seam fakes return when a test asks them to fail.
var errSeam = errors.New("seam failure")

// swap points a package seam at v for the duration of the test.
func swap[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// useHostRoot roots every fixed host path under a fresh temporary directory.
func useHostRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	swap(t, &hostRoot, root)
	return root
}

// writeHostFile writes data at the host path p under hostRoot.
func writeHostFile(t *testing.T, p string, data []byte) {
	t.Helper()
	full := hostPath(p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

// hostFileExists reports whether the host path p exists under hostRoot.
func hostFileExists(p string) bool {
	_, err := os.Stat(hostPath(p))
	return err == nil
}

// fakeCommands records every command the seams run and fails the ones whose
// joined command line starts with a prefix in fail.
type fakeCommands struct {
	calls  []string
	fail   []string
	output map[string]string
}

func (f *fakeCommands) run(name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, line)
	out := []byte(f.output[line])
	for _, prefix := range f.fail {
		if strings.HasPrefix(line, prefix) {
			return out, errSeam
		}
	}
	return out, nil
}

func (f *fakeCommands) ran(prefix string) bool {
	for _, call := range f.calls {
		if strings.HasPrefix(call, prefix) {
			return true
		}
	}
	return false
}

// useCommands installs a fakeCommands on both command seams.
func useCommands(t *testing.T, fail ...string) *fakeCommands {
	t.Helper()
	f := &fakeCommands{fail: fail, output: map[string]string{}}
	swap(t, &hostCommand, commandRunner(f.run))
	swap(t, &hostCommandStdout, commandRunner(f.run))
	return f
}

// fakeLUKS records the LUKS operations and fails the ones named in fail.
type fakeLUKS struct {
	fail     map[string]bool
	locked   []string
	detached []string
	unlocked []string
	killed   []string
	wiped    []luks2.WipeOptions
	isLUKS   bool
}

func (f *fakeLUKS) err(op string) error {
	if f.fail[op] {
		return errSeam
	}
	return nil
}

// useLUKS installs a fakeLUKS on every LUKS seam.
func useLUKS(t *testing.T, fail ...string) *fakeLUKS {
	t.Helper()
	f := &fakeLUKS{fail: map[string]bool{}}
	for _, op := range fail {
		f.fail[op] = true
	}
	swap(t, &luksIsLUKS, func(dev string) (bool, error) { return f.isLUKS, f.err("isluks") })
	swap(t, &luksKillSlot, func(dev string, key []byte, slot int) error {
		f.killed = append(f.killed, dev)
		return f.err("killslot")
	})
	swap(t, &luksSetupLoopDevice, func(path string) (string, error) {
		if err := f.err("setuploop"); err != nil {
			return "", err
		}
		return "/dev/loop7", nil
	})
	swap(t, &luksDetachLoopDevice, func(dev string) error {
		f.detached = append(f.detached, dev)
		return f.err("detach")
	})
	swap(t, &luksUnlock, func(dev string, pass []byte, name string) error {
		f.unlocked = append(f.unlocked, name)
		return f.err("unlock")
	})
	swap(t, &luksLock, func(name string) error {
		f.locked = append(f.locked, name)
		return f.err("lock")
	})
	swap(t, &luksGetMappedDevicePath, func(name string) (string, error) {
		if err := f.err("mapped"); err != nil {
			return "", err
		}
		return "/dev/mapper/" + name, nil
	})
	swap(t, &luksWipe, func(opts luks2.WipeOptions) error {
		f.wiped = append(f.wiped, opts)
		return f.err("wipe")
	})
	return f
}

// installerFiles is the content the fake mount places in the installer.
type installerFiles map[string][]byte

// useMounts installs mount seams. Mounting the installer writes files into
// the target directory; mounts and unmounts are recorded.
func useMounts(t *testing.T, files installerFiles, mountErr error) *[]string {
	t.Helper()
	var calls []string
	swap(t, &hostMount, func(source, target, fstype string, flags uintptr, data string) error {
		calls = append(calls, "mount "+target)
		if mountErr != nil {
			return mountErr
		}
		for name, data := range files {
			full := filepath.Join(target, name)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(full, data, 0o600); err != nil {
				return err
			}
		}
		return nil
	})
	swap(t, &hostUnmount, func(target string, flags int) error {
		calls = append(calls, "umount "+target)
		return nil
	})
	return &calls
}

func luksKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// fakeHandler is the part of luks.Handler Unlock uses: IsOpen and Open. The
// embedded interface is nil, so any other call panics.
type fakeHandler struct {
	luks.Handler
	open    bool
	openErr error
	opened  []string
}

func (f *fakeHandler) IsOpen(_ context.Context, _ string) bool { return f.open }

func (f *fakeHandler) Open(_ context.Context, devicePath, mappingName string, _ []byte, _ *luks.OpenOptions) error {
	f.opened = append(f.opened, devicePath+" "+mappingName)
	return f.openErr
}

// newStrategy builds a FirstbootSealStrategy over an executor whose root
// device is /dev/sda2. A nil tpm leaves the executor without a TPM.
func newStrategy(tpm xkmssdk.TrustedPlatformModule, h luks.Handler) *FirstbootSealStrategy {
	e := &Executor{logger: testLogger(), config: &Config{LuksDevice: "/dev/sda2"}}
	if tpm != nil {
		e.tpm = tpm
	}
	return NewFirstbootSealStrategy(e, h, testLogger())
}

// installerConfigPath is the installer config inside the mounted installer.
const installerConfigPath = strategyInstallerMountPoint + "/etc/trusted-platform/config.yaml"

// writeInstallerConfig writes the installer config the strategy reads.
func writeInstallerConfig(t *testing.T, yaml string) {
	t.Helper()
	writeHostFile(t, installerConfigPath, []byte(yaml))
}

// useESP makes the ESP lookup return dev and err. It returns the root device
// the lookup was asked about.
func useESP(t *testing.T, dev string, err error) *string {
	t.Helper()
	var rootDevice string
	swap(t, &findESP, func(root string, _ ...partition.Option) (string, error) {
		rootDevice = root
		return dev, err
	})
	return &rootDevice
}

// mountEFIDir makes the ESP read as already mounted.
func mountEFIDir(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll(hostPath(strategyEFIMountPoint+"/EFI"), 0o755); err != nil {
		t.Fatalf("mkdir EFI: %v", err)
	}
}

func readHostFile(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(hostPath(p))
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return string(data)
}

func requireWrapped(t *testing.T, err error, msg string) *WrappedError {
	t.Helper()
	var wrapped *WrappedError
	if !errors.As(err, &wrapped) {
		t.Fatalf("err = %v (%T), want *WrappedError", err, err)
	}
	if !strings.HasPrefix(wrapped.Msg, msg) {
		t.Fatalf("WrappedError.Msg = %q, want prefix %q", wrapped.Msg, msg)
	}
	return wrapped
}

func requireMessage(t *testing.T, err error, msg string) {
	t.Helper()
	var msgErr *MessageError
	if !errors.As(err, &msgErr) {
		t.Fatalf("err = %v (%T), want *MessageError", err, err)
	}
	if !strings.Contains(msgErr.Msg, msg) {
		t.Fatalf("MessageError.Msg = %q, want it to contain %q", msgErr.Msg, msg)
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
