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

package firstboot

import (
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	libtpm2 "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
)

// The tests of this file check how the strategy clears and provisions the TPM
// from inside the installer.

// strategyTPM adds what provisioning uses to fakeTPM: the EK certificate
// lookup, the PPI ForceClear, Install, the hierarchy auth change and the raw
// transport tpmowner reads. Without a transport every command fails, so
// tpmowner.Prepare stops provisioning before any key is created.
type strategyTPM struct {
	*fakeTPM
	ekCert          *x509.Certificate
	ekErr           error
	forceClearErr   error
	forceClearCalls int
	transport       transport.TPM
	installErr      error
	installSOPIN    xkmssdk.Password
	installOpts     *xkmssdk.InstallOptions
	setAuthErr      error
	setAuthCalls    int
}

func (s *strategyTPM) EKCertificate() (*x509.Certificate, error) { return s.ekCert, s.ekErr }

func (s *strategyTPM) ForceClear() error {
	s.forceClearCalls++
	return s.forceClearErr
}

func (s *strategyTPM) Transport() transport.TPM {
	if s.transport == nil {
		return failingTransport{}
	}
	return s.transport
}

func (s *strategyTPM) Install(soPIN xkmssdk.Password, opts *xkmssdk.InstallOptions) error {
	s.installSOPIN, s.installOpts = soPIN, opts
	return s.installErr
}

func (s *strategyTPM) SetHierarchyAuth(_, _ xkmssdk.Password, _ *libtpm2.TPMHandle) error {
	s.setAuthCalls++
	return s.setAuthErr
}

// newTPMSimulator is an in-memory TPM as its maker ships it. go-tpm-tools
// holds one simulator per process, which only Close releases.
func newTPMSimulator(t *testing.T) *simulator.Simulator {
	t.Helper()
	sim, err := simulator.GetWithFixedSeedInsecure(1234567890)
	if err != nil {
		t.Fatalf("simulator: %v", err)
	}
	t.Cleanup(func() {
		if err := sim.Close(); err != nil {
			t.Errorf("close simulator: %v", err)
		}
	})
	return sim
}

// newProvisionableTPM is a TPM fresh from the factory: an in-memory simulator
// answers tpmowner's hierarchy reads with an empty owner auth, it has an EK
// certificate and its Platform KeyStore SRK is already present.
func newProvisionableTPM(t *testing.T) *strategyTPM {
	t.Helper()
	return &strategyTPM{
		fakeTPM:   &fakeTPM{cfg: fullTPMConfig()},
		ekCert:    &x509.Certificate{},
		transport: transport.FromReadWriter(newTPMSimulator(t)),
	}
}

// keyBackend stands in for the executor's key backend; the SRK probe only
// requires one to be present.
type keyBackend struct{ xkmssdk.TPMKeyBackend }

// newProvisioningStrategy is a strategy over tpm whose SO PIN resolves and
// whose executor carries a key backend and a seal PCR selection.
func newProvisioningStrategy(t *testing.T, tpm *strategyTPM, h luks.Handler) *FirstbootSealStrategy {
	t.Helper()
	s := newStrategy(tpm, h)
	s.executor.backend = keyBackend{}
	s.executor.config.PCRSelection = []uint{7}
	s.soPINConfigPaths, s.soPINHandoffFile = soPINSources(t, "123456")
	return s
}

// failingTransport is a TPM transport whose every command fails.
type failingTransport struct{}

func (failingTransport) Send([]byte) ([]byte, error) { return nil, errSeam }

func TestStrategyProvisionInsideInstaller_NoTPM(t *testing.T) {
	err := newStrategy(nil, nil).provisionInsideInstaller(context.Background())
	if !errors.Is(err, ErrTPMNotAvailable) {
		t.Fatalf("provisionInsideInstaller() = %v, want ErrTPMNotAvailable", err)
	}
}

func TestStrategyProvisionInsideInstaller_SOPINUnresolved(t *testing.T) {
	tpm := &strategyTPM{fakeTPM: &fakeTPM{}, ekCert: &x509.Certificate{}}
	s := newStrategy(tpm, nil)
	s.soPINConfigPaths = []string{filepath.Join(t.TempDir(), "missing.yaml")}

	err := s.provisionInsideInstaller(context.Background())
	requireWrapped(t, err, "SO PIN resolution failed")
	if !errors.Is(err, ErrSOPINConfigNotFound) {
		t.Errorf("provisionInsideInstaller() = %v, want ErrSOPINConfigNotFound", err)
	}
}

// The EK gate refuses the TPM before it is touched.
func TestStrategyProvisionInsideInstaller_EKCertificate(t *testing.T) {
	t.Run("lookup failure", func(t *testing.T) {
		useHostRoot(t)
		tpm := &strategyTPM{fakeTPM: &fakeTPM{}, ekErr: errSeam}
		s := newStrategy(tpm, nil)
		s.soPINConfigPaths, s.soPINHandoffFile = soPINSources(t, "123456")

		err := s.provisionInsideInstaller(context.Background())
		requireWrapped(t, err, "EK certificate lookup failed")
		if tpm.resetCalls+tpm.resetClearCalls != 0 {
			t.Error("the TPM was reset after a failed EK lookup")
		}
	})
	t.Run("missing", func(t *testing.T) {
		useHostRoot(t)
		tpm := &strategyTPM{fakeTPM: &fakeTPM{}}
		s := newStrategy(tpm, nil)
		s.soPINConfigPaths, s.soPINHandoffFile = soPINSources(t, "123456")

		err := s.provisionInsideInstaller(context.Background())
		var missing *EKCertificateMissingError
		if !errors.As(err, &missing) {
			t.Fatalf("provisionInsideInstaller() = %v, want *EKCertificateMissingError", err)
		}
	})
}

// With factory-reset-on-firstboot the TPM is cleared before ownership is
// prepared; a TPM whose commands fail stops at the owner preparation.
func TestStrategyProvisionInsideInstaller_PrepareFailure(t *testing.T) {
	useHostRoot(t)
	writeInstallerConfig(t, "disk:\n  encryption:\n    tpm:\n      factory-reset-on-firstboot: true\n")
	tpm := &strategyTPM{fakeTPM: &fakeTPM{}, ekCert: &x509.Certificate{}}
	s := newStrategy(tpm, nil)
	s.soPINConfigPaths, s.soPINHandoffFile = soPINSources(t, "123456")

	err := s.provisionInsideInstaller(context.Background())
	requireWrapped(t, err, "TPM owner hierarchy preparation failed")
	if !errors.Is(err, errSeam) {
		t.Errorf("provisionInsideInstaller() = %v, want the transport failure", err)
	}
	if tpm.resetClearCalls != 1 || tpm.resetCalls != 0 {
		t.Errorf("reset calls: clear=%d plain=%d, want clear=1 plain=0", tpm.resetClearCalls, tpm.resetCalls)
	}
}

// A software clear refused for stale auth escalates to a PPI ForceClear when
// the operator opted in; a ForceClear that cannot be scheduled leaves the
// loop-guard marker and continues.
func TestStrategyClearTPM_EscalatesToPPI(t *testing.T) {
	useHostRoot(t)
	swap(t, &hostSync, func() {})
	mountEFIDir(t)
	writeInstallerConfig(t, "disk:\n  encryption:\n    tpm:\n      force-clear-via-ppi: true\n")
	tpm := &strategyTPM{
		fakeTPM:       &fakeTPM{resetErr: errors.New("TPM_RC_LOCKOUT")},
		forceClearErr: errSeam,
	}

	newStrategy(tpm, nil).clearTPM()

	if tpm.forceClearCalls != 1 {
		t.Errorf("ForceClear calls = %d, want 1", tpm.forceClearCalls)
	}
	if got := readHostFile(t, strategyEFIMountPoint+"/tpm2/ppi-clear-attempted"); got != "1\n" {
		t.Errorf("PPI marker = %q, want \"1\\n\"", got)
	}
}

func TestStrategyClearTPM(t *testing.T) {
	t.Run("success drops the PPI marker", func(t *testing.T) {
		useHostRoot(t)
		writeHostFile(t, strategyEFIMountPoint+"/tpm2/ppi-clear-attempted", []byte("1\n"))
		tpm := &strategyTPM{fakeTPM: &fakeTPM{}}

		newStrategy(tpm, nil).clearTPM()
		if hostFileExists(strategyEFIMountPoint + "/tpm2/ppi-clear-attempted") {
			t.Error("the PPI marker survived a successful clear")
		}
	})
	t.Run("non-auth failure does not escalate", func(t *testing.T) {
		useHostRoot(t)
		writeInstallerConfig(t, "disk:\n  encryption:\n    tpm:\n      force-clear-via-ppi: true\n")
		tpm := &strategyTPM{fakeTPM: &fakeTPM{resetErr: errSeam}}

		newStrategy(tpm, nil).clearTPM()
		if tpm.forceClearCalls != 0 {
			t.Errorf("ForceClear calls = %d, want 0", tpm.forceClearCalls)
		}
	})
}

// The PPI marker is the reboot-loop guard: an existing marker, or one that
// cannot be written, stops the escalation before ForceClear.
func TestStrategyEscalateToPPIForceClear_LoopGuard(t *testing.T) {
	t.Run("marker exists", func(t *testing.T) {
		useHostRoot(t)
		mountEFIDir(t)
		writeHostFile(t, strategyEFIMountPoint+"/tpm2/ppi-clear-attempted", []byte("1\n"))
		tpm := &strategyTPM{fakeTPM: &fakeTPM{}}

		newStrategy(tpm, nil).escalateToPPIForceClear(errSeam)
		if tpm.forceClearCalls != 0 {
			t.Errorf("ForceClear calls = %d, want 0", tpm.forceClearCalls)
		}
	})
	t.Run("marker unwritable", func(t *testing.T) {
		useHostRoot(t)
		useESP(t, "", errSeam)
		writeHostFile(t, strategyEFIMountPoint+"/tpm2", []byte("not a directory"))
		tpm := &strategyTPM{fakeTPM: &fakeTPM{}}

		newStrategy(tpm, nil).escalateToPPIForceClear(errSeam)
		if tpm.forceClearCalls != 0 {
			t.Errorf("ForceClear calls = %d, want 0", tpm.forceClearCalls)
		}
	})
}

// A fresh TPM is provisioned in full: the stale handles are evicted, Install
// creates every key without changing the hierarchy auth, and ownership is
// taken last with the SO PIN platformd presents.
func TestStrategyProvisionInsideInstaller_Provisions(t *testing.T) {
	useHostRoot(t)
	tpm := newProvisionableTPM(t)

	if err := newProvisioningStrategy(t, tpm, nil).provisionInsideInstaller(context.Background()); err != nil {
		t.Fatalf("provisionInsideInstaller() = %v", err)
	}
	if tpm.resetCalls != 1 || tpm.resetClearCalls != 0 {
		t.Errorf("reset calls: plain=%d clear=%d, want plain=1 clear=0", tpm.resetCalls, tpm.resetClearCalls)
	}
	opts := tpm.installOpts
	if opts == nil || !opts.EK || !opts.SSRK || !opts.PlatformPolicy || !opts.IAK || !opts.IDevID {
		t.Errorf("Install options = %+v, want EK, SSRK, platform policy, IAK and IDevID", opts)
	}
	if tpm.installSOPIN != nil {
		t.Error("Install was given an SO PIN; it would change the endorsement and lockout auth")
	}
	if tpm.setAuthCalls != 1 || tpm.cfg.SSRK.HierarchyAuth != "123456" {
		t.Errorf("ownership: %d auth changes, presented %q, want 1 and the SO PIN", tpm.setAuthCalls, tpm.cfg.SSRK.HierarchyAuth)
	}
}

func TestStrategyProvisionInsideInstaller_Failures(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		prepare func(*strategyTPM)
		wantMsg string
	}{
		{name: "install", prepare: func(tpm *strategyTPM) { tpm.installErr = errSeam }, wantMsg: "TPM install failed"},
		{
			name:    "install without EK certificate when it is required",
			prepare: func(tpm *strategyTPM) { tpm.installErr = xkmssdk.ErrTPMEndorsementCertNotFound },
			wantMsg: "TPM install failed",
		},
		{name: "platform SRK", prepare: func(tpm *strategyTPM) { tpm.cfg.PlatformSRK = nil }, wantMsg: "Platform KeyStore SRK creation failed"},
		{name: "ownership", prepare: func(tpm *strategyTPM) { tpm.setAuthErr = errSeam }, wantMsg: "TPM ownership failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useHostRoot(t)
			tpm := newProvisionableTPM(t)
			tt.prepare(tpm)

			err := newProvisioningStrategy(t, tpm, nil).provisionInsideInstaller(context.Background())
			requireWrapped(t, err, tt.wantMsg)
		})
	}
}

// With allow-missing-ek-certificate, a TPM without an EK certificate is
// provisioned and only IDevID is left out.
func TestStrategyProvisionInsideInstaller_AllowMissingEK(t *testing.T) {
	useHostRoot(t)
	writeInstallerConfig(t, "disk:\n  encryption:\n    tpm:\n      allow-missing-ek-certificate: true\n")
	tpm := newProvisionableTPM(t)
	tpm.ekCert = nil
	tpm.installErr = xkmssdk.ErrTPMEndorsementCertNotFound

	if err := newProvisioningStrategy(t, tpm, nil).provisionInsideInstaller(context.Background()); err != nil {
		t.Fatalf("provisionInsideInstaller() = %v, want a TPM without an EK certificate accepted", err)
	}
	if tpm.setAuthCalls != 1 {
		t.Errorf("auth changes = %d, want ownership taken", tpm.setAuthCalls)
	}
}

func TestStrategyEnsurePlatformSRK(t *testing.T) {
	t.Run("present", func(t *testing.T) {
		tpm := &strategyTPM{fakeTPM: &fakeTPM{cfg: fullTPMConfig()}}
		tpm.cfg.PlatformSRK.CN = ""
		s := newStrategy(tpm, nil)
		s.executor.backend = keyBackend{}

		if err := s.ensurePlatformSRK(); err != nil {
			t.Fatalf("ensurePlatformSRK() = %v", err)
		}
		if tpm.cfg.PlatformSRK.CN != "platform" {
			t.Errorf("CN = %q, want platformd's default", tpm.cfg.PlatformSRK.CN)
		}
		if len(tpm.keyAttrsHandles) != 1 || tpm.keyAttrsHandles[0] != 0x81000010 {
			t.Errorf("probed %v, want the configured SRK handle", tpm.keyAttrsHandles)
		}
	})
	t.Run("no TPM", func(t *testing.T) {
		if err := newStrategy(nil, nil).ensurePlatformSRK(); !errors.Is(err, ErrTPMNotAvailable) {
			t.Fatalf("ensurePlatformSRK() = %v, want ErrTPMNotAvailable", err)
		}
	})
	t.Run("no configuration", func(t *testing.T) {
		tpm := &strategyTPM{fakeTPM: &fakeTPM{cfg: &xkmssdk.TPMConfig{}}}

		requireMessage(t, newStrategy(tpm, nil).ensurePlatformSRK(), "platform-srk")
	})
	t.Run("probe", func(t *testing.T) {
		tpm := &strategyTPM{fakeTPM: &fakeTPM{cfg: fullTPMConfig()}}

		err := newStrategy(tpm, nil).ensurePlatformSRK()
		requireWrapped(t, err, "platform keystore probe failed")
	})
}

// An installer-configured seal handle redirects the LUKS seal parent away
// from the Platform KeyStore SRK.
func TestStrategyGetLUKSSealParentHandle(t *testing.T) {
	useHostRoot(t)
	tpm := &strategyTPM{fakeTPM: &fakeTPM{cfg: fullTPMConfig()}}
	s := newStrategy(tpm, nil)

	if got := s.getLUKSSealParentHandle(); got != 0x81000010 {
		t.Errorf("getLUKSSealParentHandle() = %#x, want the Platform KeyStore SRK", got)
	}
	writeInstallerConfig(t, "disk:\n  encryption:\n    tpm:\n      handle: 0x81000020\n")
	if got := s.getLUKSSealParentHandle(); got != 0x81000020 {
		t.Errorf("getLUKSSealParentHandle() = %#x, want the installer's handle", got)
	}
}
