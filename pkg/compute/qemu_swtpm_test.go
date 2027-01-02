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

package compute

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/jeremyhahn/go-trusted-platform/pkg/swtpm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The unit tests never run swtpm, swtpm_setup or qemu-img. fakeHost stands
// in for all three; the real binaries are exercised by
// test/integration/vtpm/qemu_test.go.

var (
	errFakeEmulator = &MessageError{Msg: "fake swtpm failure"}
	errFakeDisk     = &MessageError{Msg: "fake qemu-img failure"}
)

// fakeEmulatorPID is the PID a running fakeEmulator reports.
const fakeEmulatorPID = 4242

// fakeEmulator is an in-memory swtpm. Initialize writes the state file the
// real swtpm_setup writes, so IsInitialized answers from the state directory
// exactly as swtpm does.
type fakeEmulator struct {
	config   *swtpm.Config
	initErr  error
	initRuns atomic.Int32
	running  atomic.Bool

	// runSocket, when set, is where Start moves the socket, as the real
	// swtpm does for a socket path past the Unix limit.
	runSocket string
}

func (f *fakeEmulator) stateFile() string {
	return filepath.Join(f.config.StateDir, "tpm2-00.permall")
}

func (f *fakeEmulator) Initialize(ctx context.Context) error {
	f.initRuns.Add(1)
	if f.initErr != nil {
		return f.initErr
	}
	return os.WriteFile(f.stateFile(), []byte("fake tpm state"), 0600)
}

func (f *fakeEmulator) IsInitialized() bool {
	_, err := os.Stat(f.stateFile())
	return err == nil
}

func (f *fakeEmulator) Start(ctx context.Context) error {
	if !f.running.CompareAndSwap(false, true) {
		return swtpm.ErrAlreadyRunning
	}
	if f.runSocket != "" {
		f.config.SocketPath = f.runSocket
	}
	return nil
}

func (f *fakeEmulator) WaitForSocket(timeout time.Duration) error {
	if !f.running.Load() {
		return swtpm.ErrSocketNotReady
	}
	return nil
}

func (f *fakeEmulator) Stop() error {
	f.running.Store(false)
	return nil
}

func (f *fakeEmulator) IsRunning() bool { return f.running.Load() }

func (f *fakeEmulator) PID() int {
	if f.running.Load() {
		return fakeEmulatorPID
	}
	return 0
}

func (f *fakeEmulator) SocketPath() string { return f.config.SocketPath }

func (f *fakeEmulator) StateDir() string { return f.config.StateDir }

// fakeHost replaces the orchestrator's swtpm and qemu-img seams and records
// every emulator it opens.
type fakeHost struct {
	emulatorErr error
	initErr     error
	diskErr     error

	mu        sync.Mutex
	emulators []*fakeEmulator
}

func (h *fakeHost) emulatorFor(config *swtpm.Config) (tpmEmulator, error) {
	if h.emulatorErr != nil {
		return nil, h.emulatorErr
	}
	emulator := &fakeEmulator{config: config, initErr: h.initErr}
	h.mu.Lock()
	h.emulators = append(h.emulators, emulator)
	h.mu.Unlock()
	return emulator, nil
}

func (h *fakeHost) createDisk(vm *qemu.VM) error {
	if h.diskErr != nil {
		return h.diskErr
	}
	return os.WriteFile(vm.GetConfig().DiskPath, []byte("fake disk"), 0600)
}

func (h *fakeHost) opened() []*fakeEmulator {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]*fakeEmulator(nil), h.emulators...)
}

// newFakeHostOrchestrator is NewQEMUOrchestrator with every host dependency
// faked: swtpm and qemu-img are in memory, the UEFI firmware is placeholder
// files, the OVSDB socket is a path nothing listens on, and the vTPM generator
// holds an empty bundle per profile.
func newFakeHostOrchestrator(t *testing.T, config *OrchestratorConfig, logger *logging.Logger) (*QEMUOrchestrator, error) {
	t.Helper()
	orch, _, err := newFakeHostOrchestratorWith(t, config, logger, &fakeHost{})
	return orch, err
}

// newFakeHostOrchestratorWith is newFakeHostOrchestrator with a caller-owned
// fakeHost.
func newFakeHostOrchestratorWith(t *testing.T, config *OrchestratorConfig, logger *logging.Logger, host *fakeHost) (*QEMUOrchestrator, *fakeHost, error) {
	t.Helper()
	if config != nil {
		hostDir := t.TempDir()
		config.OVSSocketPath = filepath.Join(hostDir, "ovsdb.sock")
		config.OVMFCode = writePlaceholder(t, hostDir, "OVMF_CODE.fd")
		config.OVMFCodeSecure = writePlaceholder(t, hostDir, "OVMF_CODE.secboot.fd")
		config.OVMFVars = writePlaceholder(t, hostDir, "OVMF_VARS.fd")
	}
	orch, err := NewQEMUOrchestrator(config, logger)
	if err != nil {
		return nil, nil, err
	}
	orch.emulatorFor = host.emulatorFor
	orch.createDisk = host.createDisk
	orch.SetVTPMGenerator(&profileGenerator{baseDir: t.TempDir()})
	return orch, host, nil
}

// writePlaceholder writes a stand-in file Create only checks for and returns
// its path.
func writePlaceholder(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte("placeholder"), 0600))
	return path
}

// newSWTPMTestOrchestrator returns a fake-host orchestrator rooted in a temp
// work directory, closed when the test ends.
func newSWTPMTestOrchestrator(t *testing.T, host *fakeHost) *QEMUOrchestrator {
	t.Helper()
	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = shortSocketDir(t)
	config.Debug = true
	orch, _, err := newFakeHostOrchestratorWith(t, config, logging.DefaultLogger(), host)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, orch.Close()) })
	return orch
}

func TestQEMUOrchestrator_HostSeamDefaults(t *testing.T) {
	config := DefaultOrchestratorConfig(ComputeTypeVM)
	config.WorkDir = t.TempDir()
	config.OVSSocketPath = filepath.Join(shortSocketDir(t), "ovsdb.sock")
	orch, err := NewQEMUOrchestrator(config, logging.DefaultLogger())
	require.NoError(t, err)
	defer orch.Close()

	assert.Equal(t, reflect.ValueOf((*qemu.VM).CreateDisk).Pointer(), reflect.ValueOf(orch.createDisk).Pointer())
	require.NotNil(t, orch.emulatorFor)
}

func TestQEMUOrchestrator_DefaultEmulatorMissingSWTPM(t *testing.T) {
	// An empty PATH holds no swtpm, so the default emulator cannot open one.
	t.Setenv("PATH", t.TempDir())
	orch := newSWTPMTestOrchestrator(t, &fakeHost{})

	tpm, err := orch.defaultEmulator(&swtpm.Config{StateDir: t.TempDir()})

	assert.ErrorIs(t, err, swtpm.ErrSWTPMNotInstalled)
	assert.Nil(t, tpm, "a failed open must return a nil interface, not a typed nil")
}

func TestQEMUOrchestrator_SWTPM_DeleteStopsRunningSWTPM(t *testing.T) {
	orch := newSWTPMTestOrchestrator(t, &fakeHost{})
	ctx := context.Background()
	instance, err := orch.Create(ctx, &entities.DeviceProfile{ID: 1, Name: "test-vm-lifecycle"})
	require.NoError(t, err)
	tpm := orch.instances[instance.ID].swtpm
	require.NoError(t, tpm.Start(ctx))
	require.True(t, tpm.IsRunning())

	require.NoError(t, orch.Delete(ctx, instance.ID))

	assert.False(t, tpm.IsRunning())
	assert.Equal(t, 0, tpm.PID())
}

func TestQEMUOrchestrator_SWTPM_MultipleInstances(t *testing.T) {
	host := &fakeHost{}
	orch := newSWTPMTestOrchestrator(t, host)
	orch.config.MaxInstances = 5
	ctx := context.Background()

	socketPaths := make(map[string]bool)
	instances := make([]*Instance, 3)
	for i := range instances {
		instance, err := orch.Create(ctx, &entities.DeviceProfile{ID: uint64(i + 1), Name: "test-vm-" + string(rune('a'+i))})
		require.NoError(t, err)
		instances[i] = instance

		socketPath := instance.Metadata["tpm_socket"]
		assert.False(t, socketPaths[socketPath], "socket path must be unique per instance")
		socketPaths[socketPath] = true
		assert.Equal(t, filepath.Dir(socketPath), orch.instances[instance.ID].swtpm.StateDir())
	}
	assert.Len(t, host.opened(), 3)

	for _, instance := range instances {
		require.NoError(t, orch.Delete(ctx, instance.ID))
	}
	assert.Empty(t, orch.instances)
}

func TestQEMUOrchestrator_SWTPM_CleanupOnError(t *testing.T) {
	ctx := context.Background()
	profile := &entities.DeviceProfile{ID: 1, Name: "test-vm-error"}

	t.Run("work directory cannot be created", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "not-a-dir")
		require.NoError(t, os.WriteFile(parent, nil, 0600))
		config := DefaultOrchestratorConfig(ComputeTypeVM)
		config.WorkDir = filepath.Join(parent, "compute")

		_, err := newFakeHostOrchestrator(t, config, logging.DefaultLogger())

		assert.ErrorContains(t, err, "failed to create work directory")
	})

	t.Run("swtpm fails", func(t *testing.T) {
		orch := newSWTPMTestOrchestrator(t, &fakeHost{initErr: errFakeEmulator})

		_, err := orch.Create(ctx, profile)

		assert.ErrorIs(t, err, errFakeEmulator)
		assert.Empty(t, orch.instances)
	})

	t.Run("disk creation fails", func(t *testing.T) {
		orch := newSWTPMTestOrchestrator(t, &fakeHost{diskErr: errFakeDisk})

		_, err := orch.Create(ctx, profile)

		assert.ErrorIs(t, err, errFakeDisk)
		assert.ErrorContains(t, err, "failed to create VM disk")
		assert.Empty(t, orch.instances)
	})
}

// profileGenerator is a vtpm.Generator with one uninitialized bundle per
// profile ID, laid out under baseDir as the vTPM service lays bundles out.
type profileGenerator struct {
	vtpm.Generator
	baseDir string
}

func (g *profileGenerator) GetByProfile(ctx context.Context, profileID uint64) (*vtpm.VTPMInstance, error) {
	id := fmt.Sprintf("bundle-%d", profileID)
	bundleDir := filepath.Join(g.baseDir, id)
	stateDir := filepath.Join(bundleDir, "tpm")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return nil, err
	}
	return &vtpm.VTPMInstance{ID: id, StoragePath: bundleDir, SocketPath: filepath.Join(stateDir, "swtpm.sock")}, nil
}

// fakeHostTenant is the tenant of every call profileGenerator serves.
const fakeHostTenant = "fake-host-tenant"

func (g *profileGenerator) CallerTenant(context.Context) (string, error) {
	return fakeHostTenant, nil
}

func (g *profileGenerator) Delete(_ context.Context, id string) error {
	return os.RemoveAll(filepath.Join(g.baseDir, id))
}

// A machine keeps the bundle recorded when it was created: start, reboot, stop
// and delete never ask the vTPM generator for another one. This machine
// records no bundle to compare with, so its start asks the generator nothing;
// TestStart_RefusesAnotherBundle has one that does.
func TestMachine_KeepsTheBundleOfItsCreate(t *testing.T) {
	ctx := context.Background()
	orch, _, id, _ := newStartableMachine(t, VMSpec{})
	inst := orch.instances[id]
	created := inst.swtpm
	bundleID := inst.instance.Metadata["vtpm_bundle_id"]
	require.NotEmpty(t, bundleID)
	// A generator with no implementation: any call to it panics.
	orch.SetVTPMGenerator(struct{ vtpm.Generator }{})

	startMachine(t, orch, id)
	require.NoError(t, Reboot(ctx, orch, id))
	assert.Same(t, created, orch.instances[id].swtpm)
	assert.Equal(t, bundleID, orch.instances[id].instance.Metadata["vtpm_bundle_id"])
	require.NoError(t, orch.Stop(ctx, id))

	require.NoError(t, orch.Delete(ctx, id))
	assert.DirExists(t, created.StateDir(), "the bundle outlives the machine")
}

// bundleGenerator is a vtpm.Generator holding one profile's bundle. Only
// GetByProfile is implemented; Create calls nothing else when the bundle
// exists.
type bundleGenerator struct {
	vtpm.Generator
	bundle *vtpm.VTPMInstance
}

func (g *bundleGenerator) GetByProfile(ctx context.Context, profileID uint64) (*vtpm.VTPMInstance, error) {
	return g.bundle, nil
}

// bundleStore is a vtpm.VTPMService that keeps bundles by ID in a directory.
// Only what the generator calls for a create and a delete is implemented.
type bundleStore struct {
	vtpm.VTPMService
	dir     string
	bundles map[string]*vtpm.Bundle
	created int
}

func (s *bundleStore) ListBundles(context.Context, *vtpm.ListOptions) ([]*vtpm.Bundle, error) {
	return nil, nil
}

func (s *bundleStore) CreateBundle(_ context.Context, opts *vtpm.CreateBundleOptions) (*vtpm.Bundle, error) {
	s.created++
	id := fmt.Sprintf("%s-%d", opts.Hostname, s.created)
	if err := os.MkdirAll(filepath.Join(s.GetBundlePath(id), "tpm"), 0700); err != nil {
		return nil, err
	}
	s.bundles[id] = &vtpm.Bundle{
		ID: id, Manifest: &vtpm.Manifest{ID: id, DeviceProfileID: opts.DeviceProfileID},
		Runtime: vtpm.BundleRuntime{
			Binding:    vtpm.BundleBinding{BundleID: id},
			BundlePath: s.GetBundlePath(id), SocketPath: s.GetTPMSocketPath(id), NVRAMPath: s.GetNVRAMPath(id),
		},
	}
	return s.bundles[id], nil
}

func (s *bundleStore) GetBundle(_ context.Context, id string) (*vtpm.Bundle, error) {
	if bundle, ok := s.bundles[id]; ok {
		return bundle, nil
	}
	return nil, vtpm.ErrBundleNotFound{ID: id}
}

func (s *bundleStore) DeleteBundle(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(s.bundles, id)
	return os.RemoveAll(s.GetBundlePath(id))
}

func (s *bundleStore) GetBundlePath(id string) string { return filepath.Join(s.dir, id) }

func (s *bundleStore) GetTPMSocketPath(id string) string {
	return filepath.Join(s.GetBundlePath(id), "swtpm.sock")
}

func (s *bundleStore) GetNVRAMPath(id string) string {
	return filepath.Join(s.GetBundlePath(id), "nvram.fd")
}

func (s *bundleStore) IsRunning(string) bool { return false }

// newBundleStoreOrchestrator returns a fake-host orchestrator whose vTPM
// generator is the real one over an in-memory store.
func newBundleStoreOrchestrator(t *testing.T, host *fakeHost) (*QEMUOrchestrator, *bundleStore) {
	t.Helper()
	store := &bundleStore{dir: shortSocketDir(t), bundles: map[string]*vtpm.Bundle{}}
	generator, err := vtpm.NewGenerator(&vtpm.VTPMConfig{StoragePath: t.TempDir()}, store, logging.DefaultLogger())
	require.NoError(t, err)
	orch := newSWTPMTestOrchestrator(t, host)
	orch.SetVTPMGenerator(generator)
	return orch, store
}

func TestCreate_WithoutAProfileEachMachineHasItsOwnBundle(t *testing.T) {
	orch, store := newBundleStoreOrchestrator(t, &fakeHost{})
	ctx := vtpm.ContextWithTenant(context.Background(), "tenant-a")

	first, err := orch.Create(ctx, &entities.DeviceProfile{Name: "vm"})
	require.NoError(t, err)
	second, err := orch.Create(ctx, &entities.DeviceProfile{Name: "vm"})
	require.NoError(t, err)

	assert.NotEqual(t, first.Metadata["vtpm_bundle_id"], second.Metadata["vtpm_bundle_id"])
	assert.NotEqual(t, first.Metadata["tpm_socket"], second.Metadata["tpm_socket"])
	assert.Len(t, store.bundles, 2)
}

func TestCreate_OneProfileKeepsOneBundle(t *testing.T) {
	orch, store := newBundleStoreOrchestrator(t, &fakeHost{})
	ctx := vtpm.ContextWithTenant(context.Background(), "tenant-a")

	first, err := orch.Create(ctx, &entities.DeviceProfile{ID: 7, Name: "vm"})
	require.NoError(t, err)
	second, err := orch.Create(ctx, &entities.DeviceProfile{ID: 7, Name: "vm"})
	require.NoError(t, err)

	assert.Equal(t, first.Metadata["vtpm_bundle_id"], second.Metadata["vtpm_bundle_id"])
	assert.Len(t, store.bundles, 1)
}

// A refused create leaves no bundle behind that no machine and no profile
// names. The bundle of a profile stays for the next create.
func TestCreate_RefusedLeavesNoUnnamedBundle(t *testing.T) {
	for name, host := range map[string]*fakeHost{
		"swtpm cannot be opened":     {emulatorErr: errFakeEmulator},
		"swtpm_setup fails":          {initErr: errFakeEmulator},
		"the disk cannot be created": {diskErr: errFakeDisk},
	} {
		t.Run(name, func(t *testing.T) {
			orch, store := newBundleStoreOrchestrator(t, host)
			ctx := vtpm.ContextWithTenant(context.Background(), "tenant-a")

			_, err := orch.Create(ctx, &entities.DeviceProfile{Name: "vm"})
			require.Error(t, err)
			assert.Equal(t, 1, store.created)
			assert.Empty(t, store.bundles)

			_, err = orch.Create(ctx, &entities.DeviceProfile{ID: 7, Name: "vm"})
			require.Error(t, err)
			assert.Len(t, store.bundles, 1)
		})
	}
}

func TestQEMUOrchestrator_SWTPM_Bundle(t *testing.T) {
	ctx := context.Background()
	bundleDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(bundleDir, "tpm"), 0700))
	bundle := &vtpm.VTPMInstance{
		ID:          "bundle-1",
		StoragePath: bundleDir,
		SocketPath:  filepath.Join(bundleDir, "swtpm.sock"),
	}

	t.Run("VM boots against the profile bundle", func(t *testing.T) {
		host := &fakeHost{}
		orch := newSWTPMTestOrchestrator(t, host)
		orch.SetVTPMGenerator(&bundleGenerator{bundle: bundle})

		instance, err := orch.Create(ctx, &entities.DeviceProfile{ID: 7, Name: "bundled"})
		require.NoError(t, err)

		assert.Equal(t, bundle.SocketPath, instance.Metadata["tpm_socket"])
		assert.Equal(t, bundle.ID, instance.Metadata["vtpm_bundle_id"])
		emulators := host.opened()
		require.Len(t, emulators, 1)
		assert.Equal(t, filepath.Join(bundleDir, "tpm"), emulators[0].config.StateDir)
		assert.Equal(t, bundle.SocketPath, emulators[0].config.SocketPath)
		assert.True(t, emulators[0].IsInitialized())
		assert.Equal(t, int32(1), emulators[0].initRuns.Load())
		assert.Equal(t, []string{"sha256"}, emulators[0].config.PCRBanks)
		assert.True(t, emulators[0].config.QEMUMode)
		assert.True(t, emulators[0].config.Debug)
		assert.True(t, instance.Config.TPMEnabled)
		assert.FileExists(t, instance.Config.DiskPath)

		qemuInst := orch.instances[instance.ID]
		require.NotNil(t, qemuInst)
		assert.Same(t, emulators[0], qemuInst.swtpm)
		assert.False(t, qemuInst.swtpm.IsRunning())
		assert.Equal(t, bundle.SocketPath, qemuInst.vm.GetConfig().TPMSocket)

		second, err := orch.Create(ctx, &entities.DeviceProfile{ID: 7, Name: "bundled"})
		require.NoError(t, err)
		emulators = host.opened()
		require.Len(t, emulators, 2)
		assert.Equal(t, int32(0), emulators[1].initRuns.Load(), "existing TPM state must be reused, not re-initialized")

		for _, id := range []string{instance.ID, second.ID} {
			require.NoError(t, orch.Delete(ctx, id))
		}
		assert.NoDirExists(t, instance.Config.WorkDir)
		assert.Empty(t, orch.instances)
	})

	t.Run("bundle swtpm cannot be opened", func(t *testing.T) {
		orch := newSWTPMTestOrchestrator(t, &fakeHost{emulatorErr: errFakeEmulator})
		orch.SetVTPMGenerator(&bundleGenerator{bundle: bundle})

		_, err := orch.Create(ctx, &entities.DeviceProfile{ID: 7, Name: "bundled"})

		assert.ErrorIs(t, err, errFakeEmulator)
		assert.ErrorContains(t, err, "failed to open swtpm for bundle")
		assert.Empty(t, orch.instances)
	})

	t.Run("bundle swtpm_setup fails", func(t *testing.T) {
		emptyDir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(emptyDir, "tpm"), 0700))
		orch := newSWTPMTestOrchestrator(t, &fakeHost{initErr: errFakeEmulator})
		orch.SetVTPMGenerator(&bundleGenerator{bundle: &vtpm.VTPMInstance{
			ID:          "bundle-2",
			StoragePath: emptyDir,
			SocketPath:  filepath.Join(emptyDir, "swtpm.sock"),
		}})

		_, err := orch.Create(ctx, &entities.DeviceProfile{ID: 8, Name: "bundled"})

		assert.ErrorIs(t, err, errFakeEmulator)
		assert.ErrorContains(t, err, "failed to initialize swtpm for bundle")
	})
}

var errCov964Start = &MessageError{Msg: "fake swtpm start failure"}

var errCov964Stop = &MessageError{Msg: "fake swtpm stop failure"}

// cov964Emulator is an in-memory swtpm whose Start and Stop results are set
// by the test. It counts Stop calls so a test can assert cleanup ran.
type cov964Emulator struct {
	startErr  error
	stopErr   error
	running   bool
	stopCalls int
	socket    string
}

func (e *cov964Emulator) Initialize(ctx context.Context) error { return nil }

func (e *cov964Emulator) IsInitialized() bool { return true }

func (e *cov964Emulator) Start(ctx context.Context) error {
	if e.startErr != nil {
		return e.startErr
	}
	e.running = true
	return nil
}

func (e *cov964Emulator) WaitForSocket(timeout time.Duration) error { return nil }

func (e *cov964Emulator) Stop() error {
	e.stopCalls++
	if e.stopErr != nil {
		return e.stopErr
	}
	e.running = false
	return nil
}

func (e *cov964Emulator) IsRunning() bool { return e.running }

func (e *cov964Emulator) PID() int { return fakeEmulatorPID }

func (e *cov964Emulator) SocketPath() string { return e.socket }

func (e *cov964Emulator) StateDir() string { return filepath.Dir(e.socket) }

func TestCov964_StartSWTPMFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("swtpm does not start", func(t *testing.T) {
		orch, qi := cov964Created(t)
		emulator := &cov964Emulator{startErr: errCov964Start}
		qi.swtpm = emulator

		err := orch.Start(ctx, qi.instance.ID)

		assert.ErrorIs(t, err, errCov964Start)
		cov964WrappedMsg(t, err, "failed to start swtpm")
		assert.Equal(t, StateError, qi.instance.State)
		state, stateErr := orch.lifecycle.GetState(qi.instance.ID)
		require.NoError(t, stateErr)
		assert.Equal(t, StateError, state)
		assert.Zero(t, emulator.stopCalls)
	})

	t.Run("start refused outside the stopped state", func(t *testing.T) {
		orch, qi := cov964Created(t)
		require.NoError(t, orch.lifecycle.SetState(qi.instance.ID, StateError))

		err := orch.Start(ctx, qi.instance.ID)

		assert.ErrorIs(t, err, ErrInvalidState)
	})
}

func TestCov964_SWTPMStopFailure(t *testing.T) {
	t.Run("Delete is refused until swtpm stops", func(t *testing.T) {
		orch, qi := cov964Created(t)
		emulator := &cov964Emulator{running: true, stopErr: errCov964Stop}
		qi.swtpm = emulator
		workDir := qi.instance.Config.WorkDir

		err := orch.Delete(context.Background(), qi.instance.ID)

		assert.ErrorIs(t, err, errCov964Stop)
		cov964WrappedMsg(t, err, "failed to stop swtpm")
		assert.Equal(t, 1, emulator.stopCalls)
		assert.Contains(t, orch.instances, qi.instance.ID)
		assert.DirExists(t, workDir)

		emulator.stopErr = nil
		require.NoError(t, orch.Delete(context.Background(), qi.instance.ID))

		assert.Equal(t, 2, emulator.stopCalls)
		assert.NotContains(t, orch.instances, qi.instance.ID)
		assert.NoDirExists(t, workDir)
	})

	t.Run("Close", func(t *testing.T) {
		orch, qi := cov964Created(t)
		emulator := &cov964Emulator{running: true, stopErr: errCov964Stop}
		qi.swtpm = emulator

		require.NoError(t, orch.Close())

		assert.Equal(t, 1, emulator.stopCalls)
	})

	t.Run("Close leaves a stopped swtpm alone", func(t *testing.T) {
		orch, qi := cov964Created(t)
		emulator := &cov964Emulator{}
		qi.swtpm = emulator

		require.NoError(t, orch.Close())

		assert.Zero(t, emulator.stopCalls)
	})
}
