package qemu

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/cpuid/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// snpUsable stands in for the host SNP probe of an EPYC host.
func snpUsable() (SNPHost, error) { return SNPHost{CBitPos: 51, ReducedPhysBits: 1}, nil }

func snpMissing() (SNPHost, error) { return SNPHost{}, snpUnavailable(fs.ErrNotExist) }

// snpConfig is the golden x86 configuration with an SNP block.
func (f archFixture) snpConfig(t *testing.T) *Config {
	t.Helper()
	require.NoError(t, os.WriteFile(f.path("OVMF.snp.fd"), []byte("x"), 0o644))
	cfg := f.x86Config()
	cfg.SNP = &SNPConfig{Policy: SNPDefaultPolicy, Firmware: f.path("OVMF.snp.fd")}
	cfg.SNPProbe = snpUsable
	return cfg
}

// A disk or an interface added to a running SNP guest gets the options every
// virtio-pci device has at launch; a plain guest's request has neither.
func TestConnectMonitor_SNPHotplugOptions(t *testing.T) {
	ctx := context.Background()
	for name, snp := range map[string]*SNPConfig{"plain": nil, "snp": {Policy: SNPDefaultPolicy}} {
		t.Run(name, func(t *testing.T) {
			srv := newFakeQMP(t, nil)
			vm := runningVM(t, srv)
			vm.config.SNP = snp
			require.NoError(t, vm.ConnectMonitor(ctx))
			t.Cleanup(func() { require.NoError(t, vm.DisconnectMonitor()) })

			require.NoError(t, vm.Monitor().AddVirtioBlkDevice(ctx, "disk-a", "node-a", "rp1"))
			require.NoError(t, vm.Monitor().AddInterface(ctx, testNIC))

			var drivers []interface{}
			for _, req := range srv.requests {
				if req.Execute != "device_add" {
					continue
				}
				drivers = append(drivers, req.Arguments["driver"])
				if snp == nil {
					assert.NotContains(t, req.Arguments, "iommu_platform")
					assert.NotContains(t, req.Arguments, "disable-legacy")
					continue
				}
				assert.Equal(t, true, req.Arguments["iommu_platform"])
				assert.Equal(t, "on", req.Arguments["disable-legacy"])
			}
			assert.Equal(t, []interface{}{"virtio-blk-pci", "virtio-net-pci"}, drivers)
		})
	}
}

func TestBuildQEMUCommand_SNPLaunchArguments(t *testing.T) {
	f := newArchFixture(t)
	cfg := f.snpConfig(t)
	cfg.SNP.HostData = make([]byte, SNPHostDataSize)
	cfg.SNP.HostData[0] = 0xff

	want := concat([]string{
		"qemu-system-x86_64", "-enable-kvm",
		"-machine", "q35,confidential-guest-support=snp0,memory-backend=ram1",
		"-cpu", "host",
		"-smp", "cores=2,threads=1",
		"-m", "2048",
		"-object", "memory-backend-memfd,id=ram1,size=2048M,share=true",
		"-object", "sev-snp-guest,id=snp0,cbitpos=51,reduced-phys-bits=1,policy=0x30000,host-data=/wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"-drive", "file=" + f.path("disk.img") + ",if=none,format=qcow2,cache=writethrough,id=hd0",
		"-device", "ahci,id=ahci0",
		"-device", "ide-hd,drive=hd0,bus=ahci0.0",
		"-boot", "menu=on,strict=off", "-device", "VGA",
		"-netdev", "user,id=net0",
		"-device", "virtio-net-pci,netdev=net0,iommu_platform=on,disable-legacy=on",
		"-bios", f.path("OVMF.snp.fd"),
		"-object", "rng-random,filename=/dev/urandom,id=rng0",
		"-device", "virtio-rng-pci,rng=rng0,iommu_platform=on,disable-legacy=on",
	}, wantRootPorts(), []string{
		"-qmp", "unix:" + f.path("qmp.sock") + ",server,wait=off",
		"-serial", "file:" + f.path("serial.log"),
		"-nographic",
	})
	args := buildArgs(t, cfg, BootModeBoot)
	assert.Equal(t, want, args)
	assert.NotContains(t, args, "-tpmdev", "the host swtpm is outside an SNP guest's trust boundary")

	t.Run("no host data leaves the field out", func(t *testing.T) {
		cfg := f.snpConfig(t)
		assert.Equal(t, "sev-snp-guest,id=snp0,cbitpos=51,reduced-phys-bits=1,policy=0x30000",
			buildArgs(t, cfg, BootModeBoot)[13])
	})
}

func TestInitializeNVRAM_SNPHasNoNVRAM(t *testing.T) {
	f := newArchFixture(t)
	cfg := f.snpConfig(t)
	cfg.OVMFVars = f.path("absent.fd")
	cfg.WorkDir = t.TempDir()
	require.NoError(t, unvalidatedVM(cfg).initializeNVRAM())
	_, err := os.Stat(cfg.GetNVRAMPath())
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

func TestBuildQEMUCommand_SNPRefusedWithoutHostSupport(t *testing.T) {
	f := newArchFixture(t)
	for name, mutate := range map[string]func(*Config){
		"no SNP on the host":     func(c *Config) { c.SNPProbe = snpMissing },
		"KVM device unusable":    func(c *Config) { c.KVMProbe = kvmMissing },
		"KVM off":                func(c *Config) { c.EnableKVM = false },
		"host cannot accelerate": func(c *Config) { c.HostArch = "arm64" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := f.snpConfig(t)
			mutate(cfg)
			cmd, err := unvalidatedVM(cfg).buildQEMUCommand(context.Background(), BootModeBoot)
			assert.ErrorIs(t, err, ErrSNPUnavailable)
			assert.Nil(t, cmd, "never a plain guest instead")
		})
	}
}

func TestConfigValidate_SNP(t *testing.T) {
	f := newArchFixture(t)
	for name, tc := range map[string]struct {
		mutate func(*Config)
		want   error
	}{
		"debug policy":          {func(c *Config) { c.SNP.Policy |= SNPPolicyDebug }, ErrSNPInvalid},
		"no must-be-one bit":    {func(c *Config) { c.SNP.Policy = SNPPolicySMT }, ErrSNPInvalid},
		"short host data":       {func(c *Config) { c.SNP.HostData = []byte{1} }, ErrSNPInvalid},
		"Secure Boot":           {func(c *Config) { c.SecureBoot = true }, ErrSNPInvalid},
		"aarch64":               {func(c *Config) { c.Arch = ArchAArch64 }, ErrSNPInvalid},
		"passed-through device": {func(c *Config) { c.VFIODevices = []VFIODevice{{Address: "0000:01:00.0"}} }, ErrSNPInvalid},
		"no firmware":           {func(c *Config) { c.SNP.Firmware = "" }, ErrFirmwareMissing},
		"absent firmware":       {func(c *Config) { c.SNP.Firmware = f.path("absent.fd") }, ErrFirmwareMissing},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := f.snpConfig(t)
			tc.mutate(cfg)
			assert.ErrorIs(t, cfg.Validate(), tc.want)
			_, err := unvalidatedVM(cfg).buildQEMUCommand(context.Background(), BootModeBoot)
			assert.ErrorIs(t, err, tc.want)
		})
	}
	t.Run("a valid block needs no OVMF vars", func(t *testing.T) {
		cfg := f.snpConfig(t)
		cfg.OVMFVars = f.path("absent.fd")
		assert.NoError(t, cfg.Validate())
	})
}

func TestProbeSNPHostAt(t *testing.T) {
	dir := t.TempDir()
	param := filepath.Join(dir, "sev_snp")
	dev := filepath.Join(dir, "sev")
	require.NoError(t, os.WriteFile(dev, nil, 0o600))
	epyc := cpuid.AMDMemEncryptionSupport{Available: true, CBitPossition: 51, PhysAddrReduction: 1}

	t.Run("enabled", func(t *testing.T) {
		require.NoError(t, os.WriteFile(param, []byte("Y\n"), 0o600))
		h, err := probeSNPHostAt(param, dev, epyc)
		require.NoError(t, err)
		assert.Equal(t, SNPHost{CBitPos: 51, ReducedPhysBits: 1}, h)
	})
	t.Run("parameter off", func(t *testing.T) {
		require.NoError(t, os.WriteFile(param, []byte("N\n"), 0o600))
		_, err := probeSNPHostAt(param, dev, epyc)
		assert.ErrorIs(t, err, ErrSNPUnavailable)
	})
	t.Run("kvm_amd not loaded", func(t *testing.T) {
		_, err := probeSNPHostAt(filepath.Join(dir, "absent"), dev, epyc)
		assert.ErrorIs(t, err, ErrSNPUnavailable)
		assert.ErrorIs(t, err, fs.ErrNotExist)
	})
	t.Run("no /dev/sev", func(t *testing.T) {
		require.NoError(t, os.WriteFile(param, []byte("Y\n"), 0o600))
		_, err := probeSNPHostAt(param, filepath.Join(dir, "nosev"), epyc)
		assert.ErrorIs(t, err, ErrSNPUnavailable)
	})
	t.Run("CPU without memory encryption", func(t *testing.T) {
		require.NoError(t, os.WriteFile(param, []byte("1"), 0o600))
		_, err := probeSNPHostAt(param, dev, cpuid.AMDMemEncryptionSupport{})
		assert.ErrorIs(t, err, ErrSNPUnavailable)
	})
}

func TestSNPVirtioArgs(t *testing.T) {
	in := []string{"-device", "virtio-net-pci,netdev=net0", "-device", "VGA", "-device", "virtio-rng-pci", "-netdev", "virtio-x-pci"}
	assert.Equal(t, []string{
		"-device", "virtio-net-pci,netdev=net0,iommu_platform=on,disable-legacy=on",
		"-device", "VGA",
		"-device", "virtio-rng-pci,iommu_platform=on,disable-legacy=on",
		"-netdev", "virtio-x-pci",
	}, snpVirtioArgs(in))
	assert.Equal(t, "virtio-net-pci,netdev=net0", in[1], "the input is not changed")
}
