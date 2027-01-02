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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/vm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

// diskBundles is the real vTPM service on a directory of the test. Only the
// create is replaced: it imports a package, which needs no swtpm_setup.
type diskBundles struct {
	*vtpm.Service
	config *vtpm.Config
	t      *testing.T
}

func newDiskBundles(t *testing.T) *diskBundles {
	t.Helper()
	config := &vtpm.Config{BaseDir: shortSocketDir(t)}
	service, err := vtpm.NewService(config, nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, service.Close()) })
	return &diskBundles{Service: service, config: config, t: t}
}

func (b *diskBundles) CreateBundle(ctx context.Context, opts *vtpm.CreateBundleOptions) (*vtpm.Bundle, error) {
	tenant, err := (&vtpm.GeneratorService{}).CallerTenant(ctx)
	if err != nil {
		return nil, err
	}
	return b.ImportBundle(ctx, b.packageOf(tenant, opts.Hostname, opts.DeviceProfileID))
}

// packageOf returns the package of a bundle that belongs to the tenant.
func (b *diskBundles) packageOf(tenant, id string, profileID uint64) io.Reader {
	b.t.Helper()
	config := &vtpm.Config{BaseDir: b.t.TempDir()}
	source, err := vtpm.NewService(config, nil, nil)
	require.NoError(b.t, err)
	require.NoError(b.t, os.MkdirAll(filepath.Join(config.BundlePath(id), "tpm"), 0700))
	manifest, err := json.Marshal(&vtpm.Manifest{
		Version: vtpm.ManifestVersion, ID: id, TenantID: tenant, Mode: vtpm.BundleModePreAssigned,
		DeviceProfileID: profileID, EKAlgorithm: vtpm.EKAlgorithmRSA, CreatedAt: time.Now(), Checksums: map[string]string{},
	})
	require.NoError(b.t, err)
	require.NoError(b.t, os.WriteFile(filepath.Join(config.BundlePath(id), "manifest.json"), manifest, 0600))
	require.NoError(b.t, os.WriteFile(filepath.Join(config.BundlePath(id), "tpm", "tpm2-00.permall"), []byte("state"), 0600))
	var archive bytes.Buffer
	require.NoError(b.t, source.ExportBundle(vtpm.ContextWithTenant(context.Background(), tenant), id, &archive))
	return &archive
}

// replace deletes the bundle of tenant-a and imports one with its ID.
func (b *diskBundles) replace(id, tenant string) {
	b.t.Helper()
	require.NoError(b.t, b.DeleteBundle(vmCaller("tenant-a"), id))
	_, err := b.ImportBundle(vmCaller(tenant), b.packageOf(tenant, id, 0))
	require.NoError(b.t, err)
}

// socketEmulator calls onSocket when the path of its socket is asked for.
type socketEmulator struct {
	*fakeEmulator
	onSocket func()
}

func (e *socketEmulator) SocketPath() string {
	e.onSocket()
	return e.fakeEmulator.SocketPath()
}

func vmCaller(tenant string) context.Context {
	return vtpm.ContextWithTenant(context.Background(), tenant)
}

// boundMachines is an orchestrator over diskBundles. It counts the emulator
// sockets that are opened.
type boundMachines struct {
	*QEMUOrchestrator
	bundles *diskBundles
	opened  []string
	onOpen  func()
}

func newBoundMachines(t *testing.T) *boundMachines {
	t.Helper()
	m := &boundMachines{QEMUOrchestrator: newSWTPMTestOrchestrator(t, &fakeHost{}), bundles: newDiskBundles(t)}
	generator, err := vtpm.NewGenerator(nil, m.bundles, logging.DefaultLogger())
	require.NoError(t, err)
	m.SetVTPMGenerator(generator)
	device := newFakeVTPMDevice(t)
	m.vtpmDeviceFor = func(socket string) (vm.VTPMDevice, error) {
		m.opened = append(m.opened, socket)
		if m.onOpen != nil {
			m.onOpen()
		}
		return device, nil
	}
	return m
}

// running creates a machine of the tenant and records it as running.
func (m *boundMachines) running(t *testing.T, tenant, name string, spec VMSpec) *Instance {
	t.Helper()
	machine, err := m.CreateWithSpec(vmCaller(tenant), &entities.DeviceProfile{Name: name}, spec)
	require.NoError(t, err)
	m.run(t, machine.ID)
	return machine
}

func (m *boundMachines) run(t *testing.T, id string) {
	t.Helper()
	require.NoError(t, m.lifecycle.SetState(id, StateStarting))
	require.NoError(t, m.lifecycle.SetState(id, StateRunning))
	t.Cleanup(func() {
		assert.NoError(t, m.lifecycle.SetState(id, StateStopping))
		assert.NoError(t, m.lifecycle.SetState(id, StateStopped))
	})
}

// attestVerbs are both verbs for one machine.
func (m *boundMachines) attestVerbs(id string) map[string]func(ctx context.Context) error {
	return map[string]func(ctx context.Context) error{
		"attest": func(ctx context.Context) error {
			_, err := m.AttestVM(ctx, id, []byte("nonce"), nil)
			return err
		},
		"verify": func(ctx context.Context) error {
			_, err := m.VerifyVMAttestation(ctx, id, &VMAttestationEvidence{
				Quote: []byte("quote"), Signature: []byte("signature"), Nonce: []byte("nonce"),
			})
			return err
		},
	}
}

// The bundle of a running machine is deleted and its ID is imported again. The
// machine is not the later bundle's: its importer gets the answer for a machine
// that does not exist, and no socket is opened.
func TestAttest_ALaterBundleWithTheIDIsNotTheMachines(t *testing.T) {
	for _, importer := range []string{"tenant-b", "tenant-a"} {
		t.Run("imported by "+importer, func(t *testing.T) {
			m := newBoundMachines(t)
			machine := m.running(t, "tenant-a", "vm", VMSpec{})
			verbs := m.attestVerbs(machine.ID)
			for name, verb := range verbs {
				require.NoError(t, verb(vmCaller("tenant-a")), name)
				assert.Equal(t, ErrInstanceNotFound, verb(vmCaller("tenant-b")), name)
			}
			require.Len(t, m.opened, 2)

			m.bundles.replace(machine.Metadata["vtpm_bundle_id"], importer)
			for name, verb := range verbs {
				assert.Equal(t, ErrInstanceNotFound, verb(vmCaller("tenant-a")), name)
				assert.Equal(t, ErrInstanceNotFound, verb(vmCaller("tenant-b")), name)
			}
			assert.Len(t, m.opened, 2, "a refused call opens no socket")
		})
	}
}

// A delete waits until the quote or the verification has ended, and the
// bundle is free afterwards.
func TestAttest_HoldsTheBundleUntilItEnds(t *testing.T) {
	m := newBoundMachines(t)
	machine := m.running(t, "tenant-a", "vm", VMSpec{})
	bundle := machine.Metadata["vtpm_bundle_id"]
	m.onOpen = func() {
		waiting, cancel := context.WithCancel(vmCaller("tenant-a"))
		defer cancel()
		assert.ErrorIs(t, m.bundles.DeleteBundle(endsOnWait{waiting, cancel}, bundle), context.Canceled)
	}
	for name, verb := range m.attestVerbs(machine.ID) {
		require.NoError(t, verb(vmCaller("tenant-a")), name)
	}
	require.Len(t, m.opened, 2)
	assert.NoError(t, m.bundles.DeleteBundle(vmCaller("tenant-a"), bundle))
}

// endsOnWait is a context that ends at the moment a call waits on it.
type endsOnWait struct {
	context.Context
	cancel context.CancelFunc
}

func (c endsOnWait) Done() <-chan struct{} {
	c.cancel()
	return c.Context.Done()
}

// The tenant of a machine is recorded at its create, and the metadata every
// caller reads does not name it.
func TestCreate_RecordsTheTenantAndTheBundle(t *testing.T) {
	m := newBoundMachines(t)
	machine, err := m.CreateWithSpec(vmCaller("tenant-a"), &entities.DeviceProfile{Name: "vm"}, VMSpec{})
	require.NoError(t, err)
	binding := m.instances[machine.ID].binding
	assert.Equal(t, "tenant-a", binding.TenantID)
	assert.Equal(t, machine.Metadata["vtpm_bundle_id"], binding.BundleID)
	assert.NotEmpty(t, binding.Generation)
	for key, value := range machine.Metadata {
		assert.NotContains(t, value, binding.Generation, key)
		assert.NotContains(t, value, "tenant-a", key)
	}
}

// The bundle on disk is replaced between a stop and the next start. The
// machine does not start on the later bundle, whoever imported it, and nothing
// is opened for it.
func TestStart_RefusesAnotherBundle(t *testing.T) {
	ctx := context.Background()
	for _, importer := range []string{"tenant-a", "tenant-b"} {
		t.Run("imported by "+importer, func(t *testing.T) {
			m := newBoundMachines(t)
			_, host, id, _ := newStartableMachineOn(t, vmCaller("tenant-a"), m.QEMUOrchestrator, VMSpec{Interfaces: []InterfaceRequest{{}}})
			assert.Empty(t, host.log)
			startMachine(t, m.QEMUOrchestrator, id)
			require.NoError(t, m.Stop(ctx, id))
			startMachine(t, m.QEMUOrchestrator, id)
			require.NoError(t, m.Stop(ctx, id))

			m.bundles.replace(m.instances[id].binding.BundleID, importer)
			host.log = nil
			assert.ErrorIs(t, m.Start(ctx, id), ErrVTPMBundleChanged)
			assert.Empty(t, host.log, "a refused start opens no port")
			assert.False(t, m.instances[id].swtpm.IsRunning())
			state, err := m.lifecycle.GetState(id)
			require.NoError(t, err)
			assert.Equal(t, StateStopped, state)
		})
	}
}

// A bundle that cannot be read refuses the start, and the machine starts once
// the bundle is readable again.
// assertReserved asserts that the owner's delete of the bundle does not go
// through at the moment.
func (b *diskBundles) assertReserved(id string) {
	b.t.Helper()
	waiting, cancel := context.WithCancel(vmCaller("tenant-a"))
	defer cancel()
	assert.ErrorIs(b.t, b.DeleteBundle(endsOnWait{waiting, cancel}, id), context.Canceled)
}

// A machine keeps its bundle from the start until its emulator has ended and
// the TPM state is written back, also when that takes a repeated clean-up. A
// later bundle with the ID keeps its own state.
func TestStart_ReservesTheBundleUntilTheStateIsWrittenBack(t *testing.T) {
	ctx := context.Background()
	for name, cleanUp := range map[string]func(*boundMachines, string) error{
		"delete": func(m *boundMachines, id string) error { return m.Delete(ctx, id) },
		"close":  func(m *boundMachines, _ string) error { return m.QEMUOrchestrator.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			m := newBoundMachines(t)
			_, _, id, _ := newStartableMachineOn(t, vmCaller("tenant-a"), m.QEMUOrchestrator, VMSpec{})
			inst := m.instances[id]
			tpm := &runDirEmulator{fakeEmulator: inst.swtpm.(*fakeEmulator)}
			inst.swtpm = tpm
			bundle := inst.binding.BundleID

			startMachine(t, m.QEMUOrchestrator, id)
			m.bundles.assertReserved(bundle)

			tpm.copyErr = errStateDiskFull
			require.NoError(t, m.Stop(ctx, id))
			m.bundles.assertReserved(bundle)
			require.ErrorIs(t, m.Start(ctx, id), errStateDiskFull)
			m.bundles.assertReserved(bundle)

			// A start after the repair runs on the same bundle.
			tpm.copyErr = nil
			startMachine(t, m.QEMUOrchestrator, id)
			m.bundles.assertReserved(bundle)
			tpm.copyErr = errStateDiskFull
			require.NoError(t, m.Stop(ctx, id))
			m.bundles.assertReserved(bundle)

			tpm.copyErr = nil
			require.NoError(t, cleanUp(m, id))
			m.bundles.replace(bundle, "tenant-b")
			require.NoError(t, inst.stopEmulator())
			state, err := os.ReadFile(tpm.stateFile())
			require.NoError(t, err)
			assert.Equal(t, "state", string(state))
		})
	}
}

// A start that fails after its emulator ran keeps the bundle only while the
// state of that run is not written back.
func TestStart_FailedStartReservesTheBundleUntilItIsCleanedUp(t *testing.T) {
	ctx := context.Background()
	for name, copyErr := range map[string]error{"written back": nil, "not written back": errStateDiskFull} {
		t.Run(name, func(t *testing.T) {
			m := newBoundMachines(t)
			_, _, id, _ := newStartableMachineOn(t, vmCaller("tenant-a"), m.QEMUOrchestrator, VMSpec{})
			inst := m.instances[id]
			tpm := &runDirEmulator{fakeEmulator: inst.swtpm.(*fakeEmulator), copyErr: copyErr}
			inst.swtpm = tpm
			m.config.QEMUBinary = filepath.Join(t.TempDir(), "absent")
			inst.vm.GetConfig().QEMUBinary = m.config.QEMUBinary

			require.Error(t, m.Start(ctx, id))

			if copyErr != nil {
				m.bundles.assertReserved(inst.binding.BundleID)
				tpm.copyErr = nil
				require.NoError(t, m.Delete(ctx, id))
			}
			assert.NoError(t, m.bundles.DeleteBundle(vmCaller("tenant-a"), inst.binding.BundleID))
		})
	}
}

func TestStart_UnreadableBundleCanBeRepeated(t *testing.T) {
	ctx := context.Background()
	m := newBoundMachines(t)
	_, _, id, _ := newStartableMachineOn(t, vmCaller("tenant-a"), m.QEMUOrchestrator, VMSpec{})
	manifest := filepath.Join(m.bundles.config.BundlePath(m.instances[id].binding.BundleID), "manifest.json")
	good, err := os.ReadFile(manifest)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(manifest, good[:len(good)/2], 0600))
	assert.ErrorIs(t, m.Start(ctx, id), ErrVTPMBundleUnreadable)
	assert.False(t, m.instances[id].swtpm.IsRunning())

	require.NoError(t, os.WriteFile(manifest, good, 0600))
	startMachine(t, m.QEMUOrchestrator, id)
	require.NoError(t, m.Stop(ctx, id))
}

// A machine that records no tenant keeps its start.
func TestStart_MachineWithoutARecordedTenant(t *testing.T) {
	m := newBoundMachines(t)
	_, _, id, _ := newStartableMachineOn(t, vmCaller("tenant-a"), m.QEMUOrchestrator, VMSpec{})
	m.instances[id].binding = vtpm.BundleBinding{}
	startMachine(t, m.QEMUOrchestrator, id)
	require.NoError(t, m.Stop(context.Background(), id))
}

// A start writes the socket of the machine while an attestation asks for it.
// The attestation reads the machine after the start and opens the socket of
// that run.
func TestAttest_BesideAStart(t *testing.T) {
	m := newBoundMachines(t)
	_, _, id, _ := newStartableMachineOn(t, vmCaller("tenant-a"), m.QEMUOrchestrator, VMSpec{})
	runSocket := filepath.Join(t.TempDir(), "run.sock")
	emulator, ok := m.instances[id].swtpm.(*fakeEmulator)
	require.True(t, ok)
	emulator.runSocket = runSocket

	// The request begins while the start holds the machine, just before the
	// start records the socket.
	attested := make(chan error, 1)
	m.instances[id].swtpm = &socketEmulator{fakeEmulator: emulator, onSocket: sync.OnceFunc(func() {
		go func() {
			_, err := m.AttestVM(vmCaller("tenant-a"), id, []byte("nonce"), nil)
			attested <- err
		}()
	})}
	startMachine(t, m.QEMUOrchestrator, id)
	require.NoError(t, <-attested)
	assert.Equal(t, []string{runSocket}, m.opened)
	require.NoError(t, m.Stop(context.Background(), id))
}

// A machine that records no tenant is attested for nobody.
func TestAttest_MachineWithoutARecordedTenant(t *testing.T) {
	m := newBoundMachines(t)
	machine := m.running(t, "tenant-a", "vm", VMSpec{})
	m.instances[machine.ID].binding = vtpm.BundleBinding{}
	for name, verb := range m.attestVerbs(machine.ID) {
		for _, tenant := range []string{"tenant-a", "tenant-b", ""} {
			assert.Equal(t, ErrInstanceNotFound, verb(vmCaller(tenant)), "%s by %q", name, tenant)
		}
	}
	assert.Empty(t, m.opened)
}

// A machine without a TPM does not exist for another tenant, and its owner is
// told that it has no vTPM.
func TestAttest_MachineWithoutATPM(t *testing.T) {
	m := newBoundMachines(t)
	machine := m.running(t, "tenant-a", "vm", VMSpec{DisableTPM: true})
	for name, verb := range m.attestVerbs(machine.ID) {
		assert.ErrorIs(t, verb(vmCaller("tenant-a")), ErrVTPMNotAvailable, name)
		for _, tenant := range []string{"tenant-b", ""} {
			assert.Equal(t, ErrInstanceNotFound, verb(vmCaller(tenant)), "%s by %q", name, tenant)
		}
	}
	assert.Empty(t, m.opened)
}

// Without a generator nobody can name the tenant that created a machine, so a
// machine that exists is answered like one that does not.
func TestAttest_MachineCreatedWithoutAGenerator(t *testing.T) {
	m := newBoundMachines(t)
	m.vtpmGenerator = nil
	machine := m.running(t, "tenant-a", "vm", VMSpec{DisableTPM: true})
	for _, tenant := range []string{"tenant-a", "tenant-b", ""} {
		for name, verb := range m.attestVerbs(machine.ID) {
			assert.Equal(t, ErrInstanceNotFound, verb(vmCaller(tenant)), "%s by %q", name, tenant)
		}
		for name, verb := range m.attestVerbs("absent") {
			assert.Equal(t, ErrInstanceNotFound, verb(vmCaller(tenant)), "%s by %q", name, tenant)
		}
	}
	assert.Empty(t, m.opened)
}
