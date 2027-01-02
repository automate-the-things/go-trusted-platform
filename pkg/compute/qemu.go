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
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/vm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/swtpm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
)

// QEMUOrchestrator implements the Orchestrator interface for QEMU virtual machines.
//
// Lock order: an instance's lock (qemuInstance.mu) comes before mu. A caller
// that holds an instance's lock can take mu; no caller takes an instance's
// lock while it holds mu. To work on several instances, copy the list under
// mu, release it, then lock each instance.
type QEMUOrchestrator struct {
	config         *OrchestratorConfig
	logger         *logging.Logger
	lifecycle      *LifecycleManager
	ovsClient      *ovs.Client
	mu             sync.RWMutex
	instances      map[string]*qemuInstance
	instanceToPort map[string]string // Maps instance ID to primary port name for activation lookup

	// tpmProvider caches go-xkms TPM connections to per-instance swtpm
	// sockets for VM attestation.
	tpmProvider *vtpm.TPMProvider

	// vtpmGenerator is the profile-aware vTPM facade. When set (via
	// SetVTPMGenerator at factory time) VM TPM provisioning is routed through
	// it so each VM boots against a profile-bound, CA-issued-EK bundle. Set
	// once before the orchestrator handles requests.
	vtpmGenerator vtpm.Generator

	// snapshotOpsFor produces the QMP snapshot operations for an instance.
	// Overridable seam for tests; defaults to defaultSnapshotOps.
	snapshotOpsFor func(ctx context.Context, inst *qemuInstance) (vmSnapshotOps, error)

	// vtpmDeviceFor produces the vTPM attestor device for a swtpm socket.
	// Overridable seam for tests; defaults to defaultVTPMDevice.
	vtpmDeviceFor func(socketPath string) (vm.VTPMDevice, error)

	// emulatorFor opens the swtpm a VM boots against.
	// Overridable seam for tests; defaults to defaultEmulator.
	emulatorFor func(config *swtpm.Config) (tpmEmulator, error)

	// createDisk creates a VM's disk image.
	// Overridable seam for tests; defaults to (*qemu.VM).CreateDisk.
	createDisk func(vm *qemu.VM) error

	// gpuAttestor collects assigned GPUs' attestation reports; nil means
	// a PCIGPUAttestor over gpuSysfsRoot.
	gpuAttestor GPUAttestor

	// launchRegister records units' launch measurements (the GPU
	// inventory). Defaults to the orchestrator's in-memory register.
	launchRegister launchRegisterBackend

	// gpuSysfsRoot is where GPU inventories are read from. Empty means
	// /sys. Overridable seam for tests.
	gpuSysfsRoot string

	// readGPUROM reads a GPU's option ROM. Nil means through sysfs.
	// Overridable seam for tests.
	readGPUROM func(path string) ([]byte, error)

	// openGPUConfig opens a GPU's configuration space for its DOE mailbox.
	// Nil means through sysfs. Overridable seam for tests.
	openGPUConfig func(path string) (pciConfigSpace, error)

	// netMonitorFor returns a running VM's monitor for interface management.
	// Overridable seam for tests; defaults to defaultNetMonitorFor.
	netMonitorFor func(ctx context.Context, inst *qemuInstance) (netMonitorOps, error)

	// openPort puts an interface's closed port on the bridge.
	// Overridable seam for tests; defaults to defaultOpenPort.
	openPort func(ctx context.Context, instanceID string, nic InstanceInterface) (interfacePort, error)
}

// tpmEmulator is the software TPM a VM boots against; *swtpm.SWTPM
// implements it.
type tpmEmulator interface {
	Initialize(ctx context.Context) error
	IsInitialized() bool
	Start(ctx context.Context) error
	WaitForSocket(timeout time.Duration) error
	Stop() error
	IsRunning() bool
	PID() int
	SocketPath() string
	StateDir() string
}

// qemuInstance holds the VM instance and its metadata
type qemuInstance struct {
	vm           *qemu.VM
	instance     *Instance
	ovsNetwork   *qemu.OVSNetwork
	swtpm        tpmEmulator
	swtpmStarted bool // started and not cleaned up since; under mu
	// binding is the tenant that created the machine and the vTPM bundle it
	// was created with. It is set before the machine is published and never
	// changes. A machine without a recorded tenant is attested for nobody.
	binding vtpm.BundleBinding
	// endHold gives the bundle of binding back. It is set while the machine
	// keeps that bundle in place: from a start until its emulator is cleaned
	// up. Under mu.
	endHold           func()
	mu                sync.Mutex
	run               *qemuRun
	networkAttached   bool
	primaryPortName   string
	primaryBridgeName string
	logs              serialLog

	// ports are the host ports of the running machine's interfaces beside
	// the management interface.
	ports interfacePorts

	// migrations counts the moves to another host in progress.
	migrations int
}

// stopEmulator stops the machine's swtpm, if it has one, and cleans up after
// it. QEMU ends its swtpm when it quits, so an emulator that no longer runs is
// stopped too: Stop copies its state back and lets it start again. An emulator
// that was never started is left alone, and one with nothing to stop is no error.
// The bundle is given back once its newest state is in it, so a failed call
// keeps it for the next one. The caller holds mu.
func (i *qemuInstance) stopEmulator() error {
	if i.swtpm != nil && (i.swtpmStarted || i.swtpm.IsRunning()) {
		if err := i.swtpm.Stop(); err != nil && !errors.Is(err, swtpm.ErrNotRunning) {
			return err
		}
		i.swtpmStarted = false
	}
	if i.endHold != nil {
		i.endHold()
		i.endHold = nil
	}
	return nil
}

// qemuRun is one start of a VM: the cancel of that run's lifecycle context
// and a channel closed once its wait goroutine has recorded the exit. A
// stop captures the run it stops under the instance lock, so a start that
// replaces the instance's run while the stop waits for the guest is neither
// cancelled nor waited on by that stop.
type qemuRun struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// NewQEMUOrchestrator creates a new QEMU orchestrator
func NewQEMUOrchestrator(config *OrchestratorConfig, logger *logging.Logger) (*QEMUOrchestrator, error) {
	if config == nil {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidConfiguration, Cause: &MessageError{Msg: "config is required"}}
	}

	if logger == nil {
		logger = logging.DefaultLogger()
	}

	// Validate configuration
	if err := config.Validate(); err != nil {
		return nil, err
	}

	if config.Type != ComputeTypeVM {
		return nil, &SentinelCauseError{Sentinel: ErrInvalidConfiguration, Cause: &MessageError{Msg: "QEMU orchestrator requires VM compute type"}}
	}

	// Create work directory
	if err := os.MkdirAll(config.WorkDir, 0755); err != nil {
		return nil, &WrappedError{Msg: "failed to create work directory", Err: err}
	}

	// Create OVS client
	ovsClient, err := ovs.NewClient(config.OVSSocketPath)
	if err != nil {
		logger.Warnf("Failed to create OVS client: %v (OVS networking will be unavailable)", err)
	}

	o := &QEMUOrchestrator{
		config:         config,
		logger:         logger,
		lifecycle:      NewLifecycleManager(),
		ovsClient:      ovsClient,
		instances:      make(map[string]*qemuInstance),
		instanceToPort: make(map[string]string),
		tpmProvider:    vtpm.NewTPMProvider(logger),
		launchRegister: newMemoryLaunchRegister(),
	}
	o.snapshotOpsFor = o.defaultSnapshotOps
	o.vtpmDeviceFor = o.defaultVTPMDevice
	o.emulatorFor = o.defaultEmulator
	o.createDisk = (*qemu.VM).CreateDisk
	o.netMonitorFor = defaultNetMonitorFor
	o.openPort = o.defaultOpenPort

	// Connect to OVS if available
	if o.ovsClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := o.ovsClient.Connect(ctx); err != nil {
			logger.Warnf("Failed to connect to OVS: %v (OVS networking will be unavailable)", err)
			o.ovsClient = nil
		}
	}

	return o, nil
}

// qemuBase returns the qemu.Config fields every local VM shares: the guest
// architecture, the QEMU binary, the UEFI firmware booted from pflash, and the
// qcow2 disk and qcow2 NVRAM the snapshot and migration paths need on every
// architecture (savevm refuses a VM with a raw writable pflash). Callers fill
// in the per-instance fields.
func (c *OrchestratorConfig) qemuBase() *qemu.Config {
	return &qemu.Config{
		Arch:           c.Arch,
		QEMUBinary:     c.QEMUBinary,
		DiskFormat:     qemu.DiskFormatQCOW2,
		Debug:          c.Debug,
		OVMFCode:       c.OVMFCode,
		OVMFCodeSecure: c.OVMFCodeSecure,
		OVMFVars:       c.OVMFVars,
		NVRAMFormat:    qemu.DiskFormatQCOW2,
		SerialConsole:  false,
		NoGraphic:      true,
		BootOrder:      "c",
		BridgeName:     c.NetworkBridge,
		RaiseLink:      c.raiseLink,
	}
}

// generateInstanceID generates a unique instance ID
func generateInstanceID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// SetVTPMGenerator injects the profile-aware vTPM facade used to source a VM's
// swtpm from a profile-bound, CA-issued-EK bundle. It is called once by the
// compute provider factory before the orchestrator serves any request.
func (o *QEMUOrchestrator) SetVTPMGenerator(gen vtpm.Generator) {
	o.vtpmGenerator = gen
}

// requireVTPMGenerator returns ErrVTPMIdentityRequired when no vTPM generator
// is wired, whatever the profile carries: no VM boots with an anonymous swtpm.
func (o *QEMUOrchestrator) requireVTPMGenerator(profile *entities.DeviceProfile) error {
	if o.vtpmGenerator != nil {
		return nil
	}
	return &SentinelCauseError{
		Sentinel: ErrVTPMIdentityRequired,
		Cause:    &MessageError{Msg: fmt.Sprintf("device profile %d (%s)", profile.ID, profile.Name)},
	}
}

// provisionVTPM sources the VM's swtpm through the vTPM Generator facade,
// returning the swtpm handle, its socket path, and the binding that names the
// bundle.
//
// With a generator wired it resolves an existing profile-bound bundle
// (prestaged via `platformctl vtpm create` / config-delivery EK prestaging)
// or mints one for the profile (CA-issued EK when a CA is configured, plus
// Secure Boot enrollment when requested). CreateWithSpec has already refused
// a TPM VM without a generator (requireVTPMGenerator). A profile without an ID
// has no bundle to resolve, so each such VM gets a bundle of its own.
func (o *QEMUOrchestrator) provisionVTPM(ctx context.Context, profile *entities.DeviceProfile, cfg *InstanceConfig) (tpmEmulator, string, vtpm.BundleBinding, error) {
	inst, err := o.vtpmGenerator.GetByProfile(ctx, profile.ID)
	if err != nil {
		if _, ok := err.(vtpm.ErrProfileNotAssociated); !ok {
			return nil, "", vtpm.BundleBinding{}, &WrappedError{Msg: "failed to look up vTPM bundle for profile", Err: err}
		}
		inst, err = o.vtpmGenerator.GenerateForProfile(ctx, profile, &vtpm.GenerateOptions{
			Hostname:          profile.Name,
			SecureBootEnabled: cfg.SecureBoot,
		})
		if err != nil {
			if _, ok := err.(vtpm.ErrVTPMAlreadyExists); ok {
				inst, err = o.vtpmGenerator.GetByProfile(ctx, profile.ID)
			}
			if err != nil {
				return nil, "", vtpm.BundleBinding{}, &WrappedError{Msg: "failed to generate vTPM bundle for profile", Err: err}
			}
		}
	}

	tpm, err := o.swtpmForBundle(ctx, inst)
	if err != nil {
		o.removeUnnamedBundle(ctx, profile, inst.ID)
		return nil, "", vtpm.BundleBinding{}, err
	}
	binding := inst.Binding
	binding.BundleID = inst.ID
	return tpm, inst.SocketPath, binding, nil
}

// removeUnnamedBundle removes the bundle of a create that failed when the
// create named no device profile: nothing would ever find that bundle again.
// The bundle of a profile stays for the next create. The removal goes on when
// the caller's context has ended.
func (o *QEMUOrchestrator) removeUnnamedBundle(ctx context.Context, profile *entities.DeviceProfile, bundleID string) {
	if profile.ID != 0 || bundleID == "" {
		return
	}
	if err := o.vtpmGenerator.Delete(context.WithoutCancel(ctx), bundleID); err != nil {
		o.logger.Warnf("failed to remove the vTPM bundle %s of a refused instance: %v", bundleID, err)
	}
}

// swtpmForBundle opens an swtpm bound to an existing bundle's TPM state dir and
// socket. The bundle state is already initialized (EK cert injected at bundle
// creation), so re-initialization is skipped.
func (o *QEMUOrchestrator) swtpmForBundle(ctx context.Context, inst *vtpm.VTPMInstance) (tpmEmulator, error) {
	swtpmConfig := &swtpm.Config{
		StateDir:   filepath.Join(inst.StoragePath, "tpm"),
		SocketPath: inst.SocketPath,
		PCRBanks:   []string{"sha256"},
		LogLevel:   20,
		Debug:      o.config.Debug,
		QEMUMode:   true,
	}
	tpm, err := o.emulatorFor(swtpmConfig)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to open swtpm for bundle", Err: err}
	}
	if !tpm.IsInitialized() {
		o.logger.Infof("Initializing TPM state for bundle %s", inst.ID)
		if err := tpm.Initialize(ctx); err != nil {
			return nil, &WrappedError{Msg: "failed to initialize swtpm for bundle", Err: err}
		}
	}
	return tpm, nil
}

// defaultEmulator opens the host swtpm. It returns a nil interface, never a
// typed nil, when swtpm cannot be opened.
func (o *QEMUOrchestrator) defaultEmulator(config *swtpm.Config) (tpmEmulator, error) {
	tpm, err := swtpm.NewSWTPM(config, o.logger)
	if err != nil {
		return nil, err
	}
	return tpm, nil
}

// Create creates a new VM instance from a device profile
func (o *QEMUOrchestrator) Create(ctx context.Context, profile *entities.DeviceProfile) (*Instance, error) {
	return o.CreateWithSpec(ctx, profile, VMSpec{})
}

// CreateWithSpec creates a VM from profile with spec applied over the
// orchestrator's defaults. A spec it cannot honour is refused with
// ErrInvalidVMSpec before anything is created.
func (o *QEMUOrchestrator) CreateWithSpec(ctx context.Context, profile *entities.DeviceProfile, spec VMSpec) (*Instance, error) {
	if profile == nil {
		return nil, ErrInvalidProfile
	}
	if err := o.checkVMSpec(spec); err != nil {
		return nil, err
	}

	interfaces, err := newInterfaces(spec.Interfaces)
	if err != nil {
		return nil, err
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	// Check instance limit
	if len(o.instances) >= o.config.MaxInstances {
		return nil, ErrResourceExhausted
	}

	// Refuse a TPM VM without a vTPM generator before anything is allocated:
	// the caller gets no instance ID, so it could not delete what a later
	// refusal leaves behind.
	if !spec.DisableTPM {
		if err := o.requireVTPMGenerator(profile); err != nil {
			return nil, err
		}
	}

	// Generate unique instance ID
	instanceID := generateInstanceID()

	// Check if already exists
	if _, exists := o.instances[instanceID]; exists {
		return nil, ErrInstanceAlreadyExists
	}

	// Assign the GPUs the spec asks for: inventory each, refuse one another
	// unit holds, and collect its report for the manifest. Only these GPUs
	// are passed through; no other host GPU is visible to the unit. This
	// runs before the unit has a lifecycle entry or a work directory, so a
	// refused assignment leaves nothing behind.
	gpus, err := o.assignGPUs(ctx, spec.GPUs)
	if err != nil {
		return nil, err
	}

	// Measure the GPU inventory into the unit's launch register before
	// anything is provisioned for the unit: a unit whose GPUs are not
	// measured is not created, and a refused measurement leaves no
	// lifecycle entry, work directory, vTPM state or disk behind. A
	// provisioning step that fails after it releases the record again.
	created := false
	if len(gpus) > 0 {
		event, err := gpuInventoryEvent(gpus)
		if err == nil {
			err = o.launchRegister.Extend(ctx, instanceID, event)
		}
		if err != nil {
			_ = o.launchRegister.Release(ctx, instanceID)
			return nil, &WrappedError{Msg: "failed to record the GPU inventory in the launch register", Err: err}
		}
		defer func() {
			if !created {
				_ = o.launchRegister.Release(ctx, instanceID)
			}
		}()
	}

	// Set initial state
	if err := o.lifecycle.SetState(instanceID, StateCreating); err != nil {
		return nil, err
	}

	instanceConfig := o.instanceConfig(instanceID, spec)
	if len(interfaces) > 0 {
		instanceConfig.Interfaces = interfaces
		instanceConfig.MACAddress = interfaces[0].MACAddress
	}

	// Create work directory
	if err := os.MkdirAll(instanceConfig.WorkDir, 0755); err != nil {
		o.lifecycle.SetState(instanceID, StateError)
		return nil, &WrappedError{Msg: "failed to create instance work directory", Err: err}
	}

	// Source the swtpm through the vTPM Generator facade so the VM boots
	// against a profile-bound bundle. Only WHERE the swtpm comes from changes
	// here; the socket/NVRAM plumbing that boots the VM below is unchanged.
	var tpm tpmEmulator
	var tpmSocket string
	var binding vtpm.BundleBinding
	if instanceConfig.TPMEnabled {
		var err error
		tpm, tpmSocket, binding, err = o.provisionVTPM(ctx, profile, instanceConfig)
		if err != nil {
			// The caller gets no instance ID to delete, so the work directory,
			// which is still empty, and the lifecycle entry go with the refusal.
			if rmErr := os.Remove(instanceConfig.WorkDir); rmErr != nil {
				o.logger.Warnf("failed to remove the work directory of refused instance %s: %v", instanceID, rmErr)
			}
			if delErr := o.lifecycle.DeleteInstance(instanceID); delErr != nil {
				o.logger.Warnf("failed to remove the lifecycle entry of refused instance %s: %v", instanceID, delErr)
			}
			return nil, err
		}
		defer func() {
			if !created {
				o.removeUnnamedBundle(ctx, profile, binding.BundleID)
			}
		}()
		o.logger.Infof("Provisioned vTPM for instance %s (socket: %s, bundle: %s)", instanceID, tpmSocket, binding.BundleID)
	} else if o.vtpmGenerator != nil {
		// A machine without a TPM has a tenant too. One that cannot be named
		// does not stop the create: the machine answers nobody's attestation.
		tenant, err := o.vtpmGenerator.CallerTenant(ctx)
		if err != nil {
			o.logger.Warnf("No tenant is recorded for instance %s: %v", instanceID, err)
		}
		binding.TenantID = tenant
	}

	// Create QEMU configuration
	qemuConfig := o.config.qemuBase()
	qemuConfig.DiskPath = instanceConfig.DiskPath
	qemuConfig.DiskSize = instanceConfig.DiskSize
	qemuConfig.Memory = instanceConfig.Memory
	qemuConfig.CPUs = instanceConfig.CPUs
	qemuConfig.WorkDir = instanceConfig.WorkDir
	qemuConfig.SecureBoot = instanceConfig.SecureBoot
	qemuConfig.EnableKVM = instanceConfig.EnableKVM
	qemuConfig.NetworkMode = instanceConfig.NetworkMode
	qemuConfig.MACAddress = instanceConfig.MACAddress
	qemuConfig.TPMSocket = tpmSocket
	qemuConfig.VFIODevices = vfioDevices(gpus)

	// Enable the serial transcript (GetVMLogs) and the interactive console
	// socket (AttachVMConsole multi-viewer broker). Paths match
	// serialLogPath()/consoleSocketPath() in the VM-ops capability code.
	qemuConfig.SerialLogFile = filepath.Join(instanceConfig.WorkDir, "serial.log")
	qemuConfig.ConsoleSocketPath = filepath.Join(instanceConfig.WorkDir, "console.sock")

	// Create VM
	vm, err := qemu.NewVM(qemuConfig, o.logger)
	if err != nil {
		o.lifecycle.SetState(instanceID, StateError)
		return nil, &WrappedError{Msg: "failed to create VM", Err: err}
	}

	// Create disk
	if err := o.createDisk(vm); err != nil {
		o.lifecycle.SetState(instanceID, StateError)
		return nil, &WrappedError{Msg: "failed to create VM disk", Err: err}
	}

	// Create instance metadata
	instance := &Instance{
		ID:                 instanceID,
		Name:               profile.Name,
		Type:               ComputeTypeVM,
		State:              StateCreating,
		Profile:            profile,
		Config:             instanceConfig,
		NetworkAttachments: []NetworkAttachment{},
		GPUs:               gpus,
		CreatedAt:          time.Now(),
		UpdatedAt:          time.Now(),
		Metadata:           make(map[string]string),
	}

	// Store TPM socket path in metadata
	if tpmSocket != "" {
		instance.Metadata["tpm_socket"] = tpmSocket
	}
	if binding.BundleID != "" {
		instance.Metadata["vtpm_bundle_id"] = binding.BundleID
	}

	// Store instance
	o.instances[instanceID] = &qemuInstance{
		vm:       vm,
		instance: instance,
		swtpm:    tpm,
		binding:  binding,
	}

	// Update state to stopped
	if err := o.lifecycle.SetState(instanceID, StateStopped); err != nil {
		delete(o.instances, instanceID)
		return nil, err
	}
	created = true
	instance.State = StateStopped
	instance.UpdatedAt = time.Now()

	o.logger.Infof("Created VM instance: %s (profile: %s)", instanceID, profile.Name)

	// The caller gets a copy: the stored instance is what GPU ownership
	// (assignGPUs) and Get read, and an edit to the result must
	// not reach it.
	return cloneInstance(instance), nil
}

// Start starts a stopped VM instance
func (o *QEMUOrchestrator) Start(ctx context.Context, instanceID string) error {
	if instanceID == "" {
		return ErrInvalidInstanceID
	}

	o.mu.RLock()
	qemuInst, exists := o.instances[instanceID]
	o.mu.RUnlock()

	if !exists {
		return ErrInstanceNotFound
	}

	qemuInst.mu.Lock()
	defer qemuInst.mu.Unlock()

	// Check current state
	currentState, err := o.lifecycle.GetState(instanceID)
	if err != nil {
		return err
	}

	if currentState == StateRunning {
		return ErrInstanceAlreadyRunning
	}

	if currentState != StateStopped {
		return &SentinelCauseError{Sentinel: ErrInvalidState, Cause: &MessageError{Msg: fmt.Sprintf("cannot start instance in state %s", currentState)}}
	}

	// The last run's TPM state may still have to be copied back. While that
	// fails the machine stays stopped and keeps its bundle, so the start can
	// be repeated.
	if err := qemuInst.stopEmulator(); err != nil {
		return &WrappedError{Msg: "failed to clean up after the last run of swtpm", Err: err}
	}

	// A machine runs only on the bundle it was created with, which stays in
	// place until the emulator of this run is cleaned up (stopEmulator). A
	// refused start opens nothing and leaves the machine stopped. A machine
	// that records no tenant cannot be compared: it starts, and is attested
	// for nobody.
	if binding := qemuInst.binding; binding.TenantID != "" && binding.BundleID != "" {
		release, err := o.holdBundle(ctx, binding)
		if err != nil {
			return err
		}
		qemuInst.endHold = release
		defer func() {
			// No emulator ran: there is nothing to clean up later.
			if !qemuInst.swtpmStarted {
				_ = qemuInst.stopEmulator()
			}
		}()
	}

	// Every interface has its port before QEMU opens it. A port that cannot
	// be opened leaves the machine stopped, so the start can be repeated.
	// A port the last run could not remove goes first.
	if err := o.interfacesExited(ctx, qemuInst); err != nil {
		return &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: err}
	}
	nics, ports, err := o.openPorts(ctx, instanceID, qemuInst.instance.Config.NetworkInterfaces())
	qemuInst.ports = ports
	if err != nil {
		return err
	}
	qemuInst.vm.GetConfig().Interfaces = nics
	launched := false
	defer func() {
		// Once QEMU runs, its exit removes the ports (recordExit).
		if !launched {
			_ = o.releasePorts(ctx, qemuInst.ports) // logged; the entry stays for the next call
		}
	}()

	// Update state to starting
	if err := o.lifecycle.SetState(instanceID, StateStarting); err != nil {
		return err
	}
	qemuInst.instance.State = StateStarting
	qemuInst.instance.UpdatedAt = time.Now()

	// Start swtpm if configured
	if qemuInst.swtpm != nil {
		o.logger.Infof("Starting swtpm for instance %s", instanceID)

		// Start swtpm daemon
		if err := qemuInst.swtpm.Start(ctx); err != nil {
			o.lifecycle.SetState(instanceID, StateError)
			qemuInst.instance.State = StateError
			qemuInst.instance.UpdatedAt = time.Now()
			return &WrappedError{Msg: "failed to start swtpm", Err: err}
		}
		qemuInst.swtpmStarted = true

		// Wait for socket to be ready
		if err := qemuInst.swtpm.WaitForSocket(5 * time.Second); err != nil {
			if stopErr := qemuInst.stopEmulator(); stopErr != nil {
				o.logger.Warnf("Failed to stop swtpm of instance %s whose socket was not ready: %v", instanceID, stopErr)
			}
			o.lifecycle.SetState(instanceID, StateError)
			qemuInst.instance.State = StateError
			qemuInst.instance.UpdatedAt = time.Now()
			return &WrappedError{Msg: "swtpm socket not ready", Err: err}
		}

		// swtpm runs a socket past the Unix path limit from a short temp
		// directory, so QEMU and attestation dial the socket it listens on,
		// not the one recorded at Create.
		socketPath := qemuInst.swtpm.SocketPath()
		qemuInst.vm.GetConfig().TPMSocket = socketPath
		qemuInst.instance.Metadata["tpm_socket"] = socketPath

		o.logger.Infof("swtpm started for instance %s (PID: %d, socket: %s)", instanceID, qemuInst.swtpm.PID(), socketPath)
	}

	// Determine boot mode
	bootMode := qemuInst.instance.Config.BootMode
	if bootMode == "" {
		bootMode = "boot"
	}

	// Create context for VM lifecycle
	vmCtx, cancel := context.WithCancel(context.Background())

	// Start VM, with its serial transcript followed from the first byte
	logPath := serialLogPath(qemuInst)
	err = qemuInst.logs.begin(logPath, o.warnVMLog(instanceID))
	if err == nil {
		err = qemuInst.vm.Start(vmCtx, bootMode)
	}
	if err != nil {
		cancel()
		if logErr := qemuInst.logs.finish(logPath); logErr != nil {
			o.warnVMLog(instanceID)(logErr)
		}
		// Cleanup swtpm on failure
		if stopErr := qemuInst.stopEmulator(); stopErr != nil {
			o.logger.Warnf("Failed to stop swtpm after VM start failure: %v", stopErr)
		}
		o.lifecycle.SetState(instanceID, StateError)
		qemuInst.instance.State = StateError
		qemuInst.instance.UpdatedAt = time.Now()
		return &WrappedError{Msg: "failed to start VM", Err: err}
	}

	launched = true

	// Watch QEMU from the moment it runs: an exit before its monitor is
	// ready is a start failure, an exit after it is recorded.
	exited := make(chan error, 1)
	run := &qemuRun{cancel: cancel, done: make(chan struct{})}
	qemuInst.run = run
	go func() {
		defer close(run.done)
		err := qemuInst.vm.Wait()
		exited <- err
		if err != nil {
			o.logger.Errorf("VM %s exited with error: %v", instanceID, err)
		}

		// Stop swtpm when VM exits
		qemuInst.mu.Lock()
		if err := qemuInst.stopEmulator(); err != nil {
			o.logger.Errorf("Failed to stop swtpm for instance %s: %v", instanceID, err)
		}
		qemuInst.mu.Unlock()

		// Last: a machine recorded as stopped can start again, and its swtpm
		// must be cleaned up by then.
		o.recordExit(instanceID, qemuInst)
	}()

	// The instance is running only once its ports are confirmed closed and its
	// QMP monitor answers, so suspend, resume and reboot work as soon as
	// Start returns.
	err = closePorts(ctx, qemuInst.ports)
	if err == nil {
		err = awaitMonitor(ctx, qemuInst.vm, exited, monitorReadyTimeout)
	}
	if err != nil {
		if qemuInst.vm.IsRunning() {
			if stopErr := qemuInst.vm.ForceStop(); stopErr != nil {
				o.logger.Warnf("Failed to stop VM %s after its start failed: %v", instanceID, stopErr)
			}
		}
		o.lifecycle.SetState(instanceID, StateError)
		qemuInst.instance.State = StateError
		qemuInst.instance.UpdatedAt = time.Now()
		return &WrappedError{Msg: "failed to start VM", Err: err}
	}

	o.takeLinksDown(ctx, instanceID, qemuInst)

	// Update instance with PID
	qemuInst.instance.PID = qemuInst.vm.GetPID()

	// Update state to running
	if err := o.lifecycle.SetState(instanceID, StateRunning); err != nil {
		// VM is running but state update failed - try to stop it
		qemuInst.vm.Stop()
		return err
	}
	qemuInst.instance.State = StateRunning
	qemuInst.instance.StartedAt = time.Now()
	qemuInst.instance.UpdatedAt = time.Now()

	o.logger.Infof("Started VM instance: %s (PID: %d)", instanceID, qemuInst.instance.PID)

	return nil
}

const (
	// monitorReadyTimeout bounds how long Start waits for a running QEMU
	// to accept its QMP monitor connection.
	monitorReadyTimeout = 30 * time.Second

	// monitorRetryInterval is the pause between refused monitor dials.
	monitorRetryInterval = 100 * time.Millisecond
)

// monitorConnector connects a VM's QMP monitor (*qemu.VM).
type monitorConnector interface {
	ConnectMonitor(ctx context.Context) error
}

// awaitMonitor connects the VM's QMP monitor, the "wait for QMP socket
// ready" step of the VM lifecycle (docs/compute/architecture.md). QEMU binds
// the -qmp socket before it initialises the accelerator, firmware and
// devices, so a dial can be refused while QEMU is still starting, and QEMU
// can exit after binding it (no KVM, missing firmware, a refused netdev),
// leaving a socket nobody listens on. A refused dial is retried until the
// timeout; QEMU's exit, received on exited with QEMU's reason, ends the wait
// as ErrVMExitedDuringStart.
func awaitMonitor(ctx context.Context, vm monitorConnector, exited <-chan error, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	retry := time.NewTicker(monitorRetryInterval)
	defer retry.Stop()

	for {
		attemptCtx, cancel := context.WithTimeout(ctx, monitorRetryInterval)
		err := vm.ConnectMonitor(attemptCtx)
		cancel()
		var connected qemu.ErrMonitorAlreadyConnected
		if err == nil || errors.As(err, &connected) {
			return nil
		}

		select {
		case exitErr := <-exited:
			if exitErr == nil {
				return ErrVMExitedDuringStart
			}
			return &SentinelCauseError{Sentinel: ErrVMExitedDuringStart, Cause: exitErr}
		case <-deadline.C:
			return &SentinelCauseError{Sentinel: ErrMonitorNotReady, Cause: err}
		case <-ctx.Done():
			return &WrappedError{Msg: "canceled waiting for the QMP monitor", Err: ctx.Err()}
		case <-retry.C:
		}
	}
}

// recordExit records that the QEMU process of instanceID has exited.
//
// The lifecycle reaches Stopped only from Stopping, so the exit is recorded
// as Stopped only when Stop asked for it. Every other state is kept and
// logged: an instance gone from the lifecycle was deleted or migrated away
// and is not recreated, Error and Deleting are terminal, and the lifecycle
// has no transition for a VM that exits on its own while running or
// suspended.
func (o *QEMUOrchestrator) recordExit(instanceID string, qemuInst *qemuInstance) {
	if err := qemuInst.logs.finish(serialLogPath(qemuInst)); err != nil {
		o.warnVMLog(instanceID)(err)
	}

	qemuInst.mu.Lock()
	defer qemuInst.mu.Unlock()

	// A failure is logged; the port stays recorded for a detach, the next
	// start or Delete.
	_ = o.interfacesExited(context.Background(), qemuInst)
	qemuInst.instance.PID = 0
	qemuInst.instance.UpdatedAt = time.Now()

	state, err := o.lifecycle.GetState(instanceID)
	if err != nil {
		o.logger.Warnf("VM %s exited after leaving the lifecycle: %v", instanceID, err)
		return
	}
	switch state {
	case StateStopping:
	case StateRunning, StateSuspended:
		// An exit nobody asked for passes through stopping so the lifecycle records it as stopped.
		if err := o.lifecycle.SetState(instanceID, StateStopping); err != nil {
			o.logger.Errorf("VM %s exited unasked but could not be marked stopping: %v", instanceID, err)
			return
		}
		o.logger.Warnf("VM %s exited while %s with no stop requested", instanceID, state)
	default:
		o.logger.Warnf("VM %s exited while %s; its state stays %s", instanceID, state, state)
		return
	}
	if err := o.lifecycle.SetState(instanceID, StateStopped); err != nil {
		o.logger.Errorf("VM %s exited but could not be marked stopped: %v", instanceID, err)
		return
	}
	qemuInst.instance.State = StateStopped
	o.logger.Infof("VM %s stopped", instanceID)
}

// Stop stops a running VM instance with the default StopOptions.
func (o *QEMUOrchestrator) Stop(ctx context.Context, instanceID string) error {
	return o.StopWithOptions(ctx, instanceID, StopOptions{})
}

// StopWithOptions stops a running or suspended VM. A forced stop kills the
// QEMU process; otherwise the guest gets opts.Timeout (or the QEMU default)
// to answer the ACPI power button before QEMU is terminated.
func (o *QEMUOrchestrator) StopWithOptions(ctx context.Context, instanceID string, opts StopOptions) error {
	if err := opts.Validate(); err != nil {
		return err
	}
	if instanceID == "" {
		return ErrInvalidInstanceID
	}

	o.mu.RLock()
	qemuInst, exists := o.instances[instanceID]
	o.mu.RUnlock()

	if !exists {
		return ErrInstanceNotFound
	}

	qemuInst.mu.Lock()

	// Check current state
	currentState, err := o.lifecycle.GetState(instanceID)
	if err != nil {
		qemuInst.mu.Unlock()
		return err
	}

	if currentState != StateRunning && currentState != StateSuspended {
		qemuInst.mu.Unlock()
		return ErrInstanceNotRunning
	}

	// A suspended guest cannot answer the ACPI power button, so continue it
	// first. If that fails, the stop below still falls back to SIGTERM. A
	// forced stop does not ask the guest, so it kills the paused process.
	if currentState == StateSuspended && !opts.Force {
		o.continueBeforeStop(ctx, qemuInst)
	}

	// Update state to stopping
	if err := o.lifecycle.SetState(instanceID, StateStopping); err != nil {
		qemuInst.mu.Unlock()
		return err
	}
	qemuInst.instance.State = StateStopping
	qemuInst.instance.UpdatedAt = time.Now()

	// The run this call stops. Once the lock is released below, its exit can
	// be recorded and a new start can replace the instance's run, so the
	// cancel and the wait at the end act on this run, never the current one.
	run := qemuInst.run

	// A graceful stop waits up to the guest's power-down window, so it runs
	// without the instance lock: holding it would block every get and list
	// behind this one VM's guest. StateStopping refuses every other verb
	// meanwhile, and the wait goroutine records the exit.
	qemuInst.mu.Unlock()
	stopErr := stopVMProcess(qemuInst, opts)
	qemuInst.mu.Lock()

	if stopErr != nil {
		// The guest may have exited during the stop, in which case the exit
		// is recorded and the VM is stopped after all.
		if state, err := o.lifecycle.GetState(instanceID); err != nil || state == StateStopping {
			o.lifecycle.SetState(instanceID, StateError)
			qemuInst.instance.State = StateError
			qemuInst.instance.UpdatedAt = time.Now()
			qemuInst.mu.Unlock()
			return &WrappedError{Msg: "failed to stop VM", Err: stopErr}
		}
	}

	// The wait goroutine takes the instance lock to record the exit, so the
	// lock is released before waiting for it.
	qemuInst.mu.Unlock()

	// Wait for the stopped run to exit (this also stops swtpm via its wait
	// goroutine).
	if run != nil {
		run.cancel()
		<-run.done
	}

	o.logger.Infof("Stopped VM instance: %s", instanceID)

	return nil
}

// Delete deletes a VM instance and cleans up resources
func (o *QEMUOrchestrator) Delete(ctx context.Context, instanceID string) error {
	if instanceID == "" {
		return ErrInvalidInstanceID
	}

	o.mu.RLock()
	qemuInst, exists := o.instances[instanceID]
	o.mu.RUnlock()
	if !exists {
		return ErrInstanceNotFound
	}

	qemuInst.mu.Lock()
	defer qemuInst.mu.Unlock()

	// Check current state
	currentState, err := o.lifecycle.GetState(instanceID)
	if err != nil {
		return err
	}

	// Stop if running or suspended
	if currentState == StateRunning || currentState == StateSuspended {
		qemuInst.mu.Unlock()
		err := o.Stop(ctx, instanceID)
		qemuInst.mu.Lock()
		if err != nil {
			return err
		}
		// Another delete can have finished while the lock was released.
		if currentState, err = o.lifecycle.GetState(instanceID); err != nil {
			return err
		}
	}

	// A guest that is still shutting down keeps its TPM.
	if !currentState.CanTransitionTo(StateDeleting) {
		return &SentinelCauseError{Sentinel: ErrInvalidState, Cause: &MessageError{Msg: fmt.Sprintf("cannot delete instance in state %s", currentState)}}
	}

	// Before anything is removed: the vTPM bundle outlives the machine, and the
	// newest TPM state may not be in it yet. While it cannot be copied there the
	// machine is kept, so the delete can be repeated.
	if err := qemuInst.stopEmulator(); err != nil {
		return &WrappedError{Msg: "failed to stop swtpm", Err: err}
	}

	// Update state to deleting
	if err := o.lifecycle.SetState(instanceID, StateDeleting); err != nil {
		return err
	}
	qemuInst.instance.State = StateDeleting
	qemuInst.instance.UpdatedAt = time.Now()

	// Remove port authentication if enabled
	if o.config.PortAuthEnabled && o.config.PolicyEngine != nil && qemuInst.primaryPortName != "" {
		authConfig := &PortAuthConfig{
			PortID:       qemuInst.primaryPortName,
			BridgeName:   qemuInst.primaryBridgeName,
			PolicyEngine: o.config.PolicyEngine,
		}
		if err := RemovePortAuth(authConfig); err != nil {
			o.logger.Warnf("Failed to remove port authentication for instance %s: %v", instanceID, err)
		}
	}

	// Cleanup OVS network if attached
	if qemuInst.ovsNetwork != nil {
		if err := qemuInst.ovsNetwork.Cleanup(ctx); err != nil {
			o.logger.Warnf("Failed to cleanup OVS network for instance %s: %v", instanceID, err)
		}
	}

	// Logged like the other steps: a failure does not keep the machine.
	_ = o.releasePorts(ctx, qemuInst.ports)

	// Remove work directory. The TPM state is in the profile's vTPM bundle, which is kept.
	if err := os.RemoveAll(qemuInst.instance.Config.WorkDir); err != nil {
		o.logger.Warnf("Failed to remove work directory for instance %s: %v", instanceID, err)
	}

	// Remove from lifecycle manager
	if err := o.lifecycle.DeleteInstance(instanceID); err != nil {
		o.logger.Warnf("Failed to remove instance from lifecycle manager: %v", err)
	}

	// Tear down any console broker fanning out this instance's serial socket.
	o.closeConsole(instanceID)

	// The launch record goes with the instance: LaunchRecord reads both
	// under this lock.
	o.mu.Lock()
	if err := o.launchRegister.Release(ctx, instanceID); err != nil {
		o.logger.Warnf("Failed to release the launch record of instance %s: %v", instanceID, err)
	}
	delete(o.instanceToPort, instanceID)
	delete(o.instances, instanceID)
	o.mu.Unlock()

	o.logger.Infof("Deleted VM instance: %s", instanceID)

	return nil
}

// List returns all VM instances, optionally filtered
func (o *QEMUOrchestrator) List(ctx context.Context, filter *InstanceFilter) ([]*Instance, error) {
	o.mu.RLock()
	instances := slices.Collect(maps.Values(o.instances))
	o.mu.RUnlock()

	result := make([]*Instance, 0, len(instances))

	for _, qemuInst := range instances {
		// Copy under the instance lock: disk and network operations change
		// the record once the lock is released.
		qemuInst.mu.Lock()
		instance := cloneInstance(qemuInst.instance)
		qemuInst.mu.Unlock()

		// Apply filter if provided
		if filter != nil && !filter.Matches(instance) {
			continue
		}

		result = append(result, instance)
	}

	return result, nil
}

// Get retrieves a specific VM instance by ID
func (o *QEMUOrchestrator) Get(ctx context.Context, instanceID string) (*Instance, error) {
	if instanceID == "" {
		return nil, ErrInvalidInstanceID
	}

	o.mu.RLock()
	qemuInst, exists := o.instances[instanceID]
	o.mu.RUnlock()

	if !exists {
		return nil, ErrInstanceNotFound
	}

	qemuInst.mu.Lock()
	defer qemuInst.mu.Unlock()

	return cloneInstance(qemuInst.instance), nil
}

// cloneInstance returns a deep copy of in that shares no slice, map or
// pointer with it, so a caller can read it after the instance lock is
// released while disk and network operations change the live record.
func cloneInstance(in *Instance) *Instance {
	if in == nil {
		return nil
	}
	out := *in
	out.Disks = slices.Clone(in.Disks)
	out.GPUs = cloneGPUs(in.GPUs)
	out.NetworkAttachments = slices.Clone(in.NetworkAttachments)
	out.Metadata = maps.Clone(in.Metadata)
	if in.Profile != nil {
		profile := *in.Profile
		out.Profile = &profile
	}
	if in.Config != nil {
		cfg := *in.Config
		cfg.AdditionalDisks = slices.Clone(in.Config.AdditionalDisks)
		cfg.GPUs = slices.Clone(in.Config.GPUs)
		cfg.Interfaces = cloneInterfaces(in.Config.Interfaces)
		cfg.Environment = maps.Clone(in.Config.Environment)
		cfg.Labels = maps.Clone(in.Config.Labels)
		cfg.Metadata = maps.Clone(in.Config.Metadata)
		out.Config = &cfg
	}
	return &out
}

// AttachNetwork attaches a VM instance to an OVS network port
// When port authentication is enabled, the port is set to provisioning state
func (o *QEMUOrchestrator) AttachNetwork(ctx context.Context, instanceID, portName string) error {
	if instanceID == "" {
		return ErrInvalidInstanceID
	}

	if portName == "" {
		return &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: &MessageError{Msg: "port name is required"}}
	}

	o.mu.RLock()
	qemuInst, exists := o.instances[instanceID]
	o.mu.RUnlock()

	if !exists {
		return ErrInstanceNotFound
	}

	if o.ovsClient == nil {
		return &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: &MessageError{Msg: "OVS client not available"}}
	}

	qemuInst.mu.Lock()
	defer qemuInst.mu.Unlock()

	// Check if already attached
	if qemuInst.networkAttached {
		return &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: &MessageError{Msg: "network already attached"}}
	}

	// Get or create OVS network
	vmConfig := qemuInst.vm.GetConfig()
	if vmConfig.OVS == nil {
		vmConfig.OVS = &qemu.OVSConfig{
			Enable:     true,
			BridgeName: o.config.NetworkBridge,
			SocketPath: o.config.OVSSocketPath,
			PortName:   portName,
		}
	}

	ovsNetwork, err := qemu.NewOVSNetwork(vmConfig, o.logger)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: err}
	}

	// Setup network (creates TAP and attaches to OVS)
	if err := ovsNetwork.Setup(ctx); err != nil {
		return &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: err}
	}

	// Update instance
	qemuInst.ovsNetwork = ovsNetwork
	qemuInst.networkAttached = true
	qemuInst.primaryPortName = portName
	qemuInst.primaryBridgeName = o.config.NetworkBridge

	// Add network attachment to instance metadata
	attachment := NetworkAttachment{
		PortName:   portName,
		BridgeName: o.config.NetworkBridge,
		AttachedAt: time.Now(),
	}
	qemuInst.instance.NetworkAttachments = append(qemuInst.instance.NetworkAttachments, attachment)
	qemuInst.instance.UpdatedAt = time.Now()

	// If port authentication is enabled, set port to provisioning state
	if o.config.PortAuthEnabled && o.config.PolicyEngine != nil {
		// Extract MAC address from instance config
		macAddr := qemuInst.instance.Config.MACAddress

		authConfig := &PortAuthConfig{
			PortID:       portName,
			BridgeName:   o.config.NetworkBridge,
			MACAddress:   macAddr,
			PolicyEngine: o.config.PolicyEngine,
		}

		if err := SetProvisioningState(authConfig); err != nil {
			// Cleanup on failure
			ovsNetwork.Cleanup(ctx)
			qemuInst.ovsNetwork = nil
			qemuInst.networkAttached = false
			qemuInst.primaryPortName = ""
			qemuInst.primaryBridgeName = ""
			return &SentinelCauseError{Sentinel: ErrNetworkAttachmentFailed, Cause: &MessageError{Msg: fmt.Sprintf("failed to set provisioning state: %v", err)}}
		}

		// Store instance-to-port mapping for activation lookup
		o.mu.Lock()
		o.instanceToPort[instanceID] = portName
		o.mu.Unlock()

		o.logger.Infof("Attached network port %s to instance %s with provisioning state", portName, instanceID)
	} else {
		o.logger.Infof("Attached network port %s to instance %s", portName, instanceID)
	}

	return nil
}

// DetachNetwork detaches a VM instance from an OVS network port
func (o *QEMUOrchestrator) DetachNetwork(ctx context.Context, instanceID, portName string) error {
	if instanceID == "" {
		return ErrInvalidInstanceID
	}

	if portName == "" {
		return &SentinelCauseError{Sentinel: ErrNetworkDetachmentFailed, Cause: &MessageError{Msg: "port name is required"}}
	}

	o.mu.RLock()
	qemuInst, exists := o.instances[instanceID]
	o.mu.RUnlock()

	if !exists {
		return ErrInstanceNotFound
	}

	qemuInst.mu.Lock()
	defer qemuInst.mu.Unlock()

	if !qemuInst.networkAttached {
		return &SentinelCauseError{Sentinel: ErrNetworkDetachmentFailed, Cause: &MessageError{Msg: "no network attached"}}
	}

	// Remove port authentication if enabled
	if o.config.PortAuthEnabled && o.config.PolicyEngine != nil {
		authConfig := &PortAuthConfig{
			PortID:       portName,
			BridgeName:   o.config.NetworkBridge,
			PolicyEngine: o.config.PolicyEngine,
		}
		if err := RemovePortAuth(authConfig); err != nil {
			o.logger.Warnf("Failed to remove port authentication: %v", err)
		}
	}

	// Cleanup OVS network
	if qemuInst.ovsNetwork != nil {
		if err := qemuInst.ovsNetwork.Cleanup(ctx); err != nil {
			return &SentinelCauseError{Sentinel: ErrNetworkDetachmentFailed, Cause: err}
		}
	}

	// Update instance
	qemuInst.ovsNetwork = nil
	qemuInst.networkAttached = false
	qemuInst.primaryPortName = ""
	qemuInst.primaryBridgeName = ""

	// Remove network attachment from instance metadata
	newAttachments := make([]NetworkAttachment, 0)
	for _, att := range qemuInst.instance.NetworkAttachments {
		if att.PortName != portName {
			newAttachments = append(newAttachments, att)
		}
	}
	qemuInst.instance.NetworkAttachments = newAttachments
	qemuInst.instance.UpdatedAt = time.Now()

	// Remove from instance-to-port mapping
	o.mu.Lock()
	delete(o.instanceToPort, instanceID)
	o.mu.Unlock()

	o.logger.Infof("Detached network port %s from instance %s", portName, instanceID)

	return nil
}

// ActivateInstance transitions an instance's network port from enrolled to authorized
// This applies the full production policy with tenant-specific VLAN and ACLs
func (o *QEMUOrchestrator) ActivateInstance(ctx context.Context, instanceID string, portPolicy *policy.PortPolicy) error {
	if instanceID == "" {
		return ErrInvalidInstanceID
	}

	if portPolicy == nil {
		return &MessageError{Msg: "port policy is required"}
	}

	// Check if port authentication is enabled
	if !o.config.PortAuthEnabled || o.config.PolicyEngine == nil {
		return &MessageError{Msg: "port authentication is not enabled"}
	}

	o.mu.RLock()
	qemuInst, exists := o.instances[instanceID]
	portName, hasMappedPort := o.instanceToPort[instanceID]
	o.mu.RUnlock()

	if !exists {
		return ErrInstanceNotFound
	}

	if !hasMappedPort || portName == "" {
		return &MessageError{Msg: fmt.Sprintf("no network port mapped for instance %s", instanceID)}
	}

	qemuInst.mu.Lock()
	defer qemuInst.mu.Unlock()

	if !qemuInst.networkAttached {
		return &MessageError{Msg: fmt.Sprintf("no network attached to instance %s", instanceID)}
	}

	// Create port auth configuration
	authConfig := &PortAuthConfig{
		PortID:       portName,
		BridgeName:   o.config.NetworkBridge,
		MACAddress:   qemuInst.instance.Config.MACAddress,
		PolicyEngine: o.config.PolicyEngine,
	}

	// Activate the port with the production policy
	if err := ActivatePort(authConfig, portPolicy); err != nil {
		return &WrappedError{Msg: "failed to activate instance network port", Err: err}
	}

	// Update instance metadata
	qemuInst.instance.Metadata["port_state"] = "authorized"
	qemuInst.instance.Metadata["vlan"] = fmt.Sprintf("%d", portPolicy.VLAN)
	qemuInst.instance.UpdatedAt = time.Now()

	o.logger.Infof("Activated instance %s on port %s with VLAN %d", instanceID, portName, portPolicy.VLAN)

	return nil
}

// Wait waits for a VM instance to exit
func (o *QEMUOrchestrator) Wait(ctx context.Context, instanceID string) error {
	if instanceID == "" {
		return ErrInvalidInstanceID
	}

	o.mu.RLock()
	qemuInst, exists := o.instances[instanceID]
	o.mu.RUnlock()

	if !exists {
		return ErrInstanceNotFound
	}

	// Wait for the current run, if the VM was ever started, to exit
	qemuInst.mu.Lock()
	run := qemuInst.run
	qemuInst.mu.Unlock()
	if run != nil {
		<-run.done
	}

	return nil
}

// GetState returns the current state of a VM instance
func (o *QEMUOrchestrator) GetState(ctx context.Context, instanceID string) (InstanceState, error) {
	if instanceID == "" {
		return StateUnknown, ErrInvalidInstanceID
	}

	return o.lifecycle.GetState(instanceID)
}

// closeStopGuest stops a running guest's QEMU gracefully (ACPI power
// button, then SIGTERM) while Close shuts the orchestrator down, and reports
// whether the guest was running. Tests swap it to observe the stop.
var closeStopGuest = func(vm *qemu.VM) (bool, error) {
	if vm == nil || !vm.IsRunning() {
		return false, nil
	}
	return true, vm.Stop()
}

// Close closes the orchestrator and releases resources
func (o *QEMUOrchestrator) Close() error {
	// Adopted (migrated-in) guests run under the receiver registry's
	// lifetime context: stop every guest gracefully first, then reap the
	// pending receivers and cancel that context.
	defer reapReceivers(o)

	// Reap migration receivers that were never finalized.
	o.closeReceivers()

	o.mu.RLock()
	instances := maps.Clone(o.instances)
	o.mu.RUnlock()

	// Stop all running instances
	for instanceID, qemuInst := range instances {
		o.closeConsole(instanceID)
		// An adopted migrated guest may carry no VM handle; it counts as not
		// running (closeStopGuest treats a nil VM as stopped).
		if stopped, err := closeStopGuest(qemuInst.vm); err != nil {
			o.logger.Errorf("Failed to stop instance %s: %v", instanceID, err)
		} else if stopped {
			o.logger.Infof("Stopped instance %s during shutdown", instanceID)
		}
		qemuInst.mu.Lock()
		_ = o.releasePorts(context.Background(), qemuInst.ports) // logged
		if err := qemuInst.stopEmulator(); err != nil {
			o.logger.Errorf("Failed to stop swtpm for instance %s: %v", instanceID, err)
		}
		qemuInst.mu.Unlock()
	}

	// Close cached vTPM connections
	if o.tpmProvider != nil {
		if err := o.tpmProvider.CloseAll(); err != nil {
			o.logger.Warnf("Failed to close vTPM connections: %v", err)
		}
	}

	// Close OVS client
	if o.ovsClient != nil {
		if err := o.ovsClient.Close(); err != nil {
			o.logger.Warnf("Failed to close OVS client: %v", err)
		}
	}

	o.logger.Info("QEMU orchestrator closed")

	return nil
}
