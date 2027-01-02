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
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/vm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ownerContextKey carries the tenant a tenantGenerator reads.
type ownerContextKey struct{}

func asTenant(tenantID string) context.Context {
	return context.WithValue(context.Background(), ownerContextKey{}, tenantID)
}

// tenantGenerator is a vtpm.Generator that knows the owner of each bundle.
type tenantGenerator struct {
	vtpm.Generator
	owners map[string]string
}

func (g *tenantGenerator) CallerTenant(ctx context.Context) (string, error) {
	tenantID, _ := ctx.Value(ownerContextKey{}).(string)
	if tenantID == "" {
		return "", vtpm.ErrTenantRequired{}
	}
	return tenantID, nil
}

func (g *tenantGenerator) HoldBinding(_ context.Context, binding vtpm.BundleBinding) (func(), error) {
	owner, known := g.owners[binding.BundleID]
	if known && owner == "" {
		return nil, vtpm.ErrBundleUnreadable{ID: binding.BundleID, Cause: errors.New("the manifest is damaged")}
	}
	if owner != binding.TenantID {
		return nil, vtpm.ErrVTPMNotFound{ID: binding.BundleID}
	}
	return func() {}, nil
}

// Attestation and verification open the TPM of a machine for the tenant that
// owns its bundle only. Every other caller gets the answer for a machine that
// does not exist, whatever state the machine is in, and no socket is opened.
func TestQEMUOrchestrator_AttestationIsForTheOwnerOfTheBundle(t *testing.T) {
	orch, device := newAttestTestOrchestrator(t)
	generator := &tenantGenerator{owners: map[string]string{"bundle-a": "tenant-a", "bundle-damaged": ""}}
	orch.SetVTPMGenerator(generator)
	opened := 0
	orch.vtpmDeviceFor = func(string) (vm.VTPMDevice, error) {
		opened++
		return device, nil
	}
	for id, bundle := range map[string]string{
		"running": "bundle-a", "stopped": "bundle-a", "removed": "bundle-x", "damaged": "bundle-damaged",
	} {
		addFakeVMInstance(t, orch, id, id != "stopped", "/vms/"+id+"/disk.qcow2", "/tmp/"+id+".sock")
		orch.instances[id].instance.Metadata["vtpm_bundle_id"] = bundle
		orch.instances[id].binding = vtpm.BundleBinding{BundleID: bundle, TenantID: "tenant-a"}
	}
	nonce := []byte("nonce")
	report, err := orch.AttestVM(asTenant("tenant-a"), "running", nonce, nil)
	require.NoError(t, err)
	evidence := &VMAttestationEvidence{
		Quote: report.Quote, Signature: report.Signature, SignatureAlgorithm: report.SignatureAlgorithm, Nonce: nonce,
	}
	result, err := orch.VerifyVMAttestation(asTenant("tenant-a"), "running", evidence)
	require.NoError(t, err)
	assert.True(t, result.Verified, result.Message)
	require.Equal(t, 2, opened)

	verbs := map[string]func(ctx context.Context, id string) error{
		"AttestVM": func(ctx context.Context, id string) error {
			_, err := orch.AttestVM(ctx, id, nonce, nil)
			return err
		},
		"VerifyVMAttestation": func(ctx context.Context, id string) error {
			_, err := orch.VerifyVMAttestation(ctx, id, evidence)
			return err
		},
	}
	for name, verb := range verbs {
		for _, caller := range []string{"tenant-b", "system", ""} {
			for _, id := range []string{"running", "stopped", "removed", "damaged"} {
				assert.Equal(t, verb(asTenant(caller), "absent"), verb(asTenant(caller), id), "%s of %s by %q", name, id, caller)
			}
		}
		assert.ErrorIs(t, verb(asTenant("tenant-a"), "stopped"), ErrInstanceNotRunning, name)
		assert.ErrorIs(t, verb(asTenant("tenant-a"), "removed"), ErrInstanceNotFound, name)
	}

	orch.SetVTPMGenerator(nil)
	for name, verb := range verbs {
		assert.ErrorIs(t, verb(asTenant("tenant-a"), "running"), ErrInstanceNotFound, "%s without a generator", name)
	}
	assert.Equal(t, 2, opened, "a refused call opens no socket")
}
