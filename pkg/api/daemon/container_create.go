package daemon

import (
	"context"
	"strconv"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// containerCreation is the outcome of createContainer.
type containerCreation struct {
	// Instance is the created container.
	Instance *compute.Instance
	// AttestErr is set when attest-on-create was asked for and the container,
	// already created, could not be attested.
	AttestErr error
}

// status reports the creation the way CreateContainerResponse.status does:
// a container that was created but failed attestation is not a success.
func (c containerCreation) status() *platformv1.Status {
	if c.AttestErr != nil {
		return &platformv1.Status{
			Success: false,
			Message: "Container created but attestation failed: " + c.AttestErr.Error(),
		}
	}
	return &platformv1.Status{
		Success: true,
		Message: "Container created successfully",
	}
}

// errContainerLimitUnsupported refuses a resource limit that the container
// runtime does not enforce.
type errContainerLimitUnsupported struct{ limit string }

func (e errContainerLimitUnsupported) Error() string {
	return "container resource limit " + e.limit + " is not supported"
}

// containerLimits are the limits of a CreateContainer request. One the runtime
// cannot enforce is refused, so that no caller takes it to be in force.
func containerLimits(limits *platformv1.ResourceLimits) (computequota.ContainerLimits, error) {
	var out computequota.ContainerLimits
	if limits.GetMaxDiskGb() != 0 {
		return out, errContainerLimitUnsupported{limit: "max_disk_gb"}
	}
	if limits.GetMaxInstances() != 0 {
		return out, errContainerLimitUnsupported{limit: "max_instances"}
	}
	if cpus := limits.GetMaxCpus(); cpus != 0 {
		out.CPUs = strconv.FormatUint(uint64(cpus), 10)
	}
	if memoryMB := limits.GetMaxMemoryMb(); memoryMB != 0 {
		out.Memory = strconv.FormatUint(memoryMB, 10) + "M"
	}
	return out, nil
}

// containerToolLimits are the limits in the config argument of the MCP
// container_create tool. It refuses the limits containerLimits refuses.
func containerToolLimits(config map[string]interface{}) (computequota.ContainerLimits, error) {
	resources, _ := config["resources"].(map[string]interface{})
	limits := computequota.ContainerLimits{}
	for _, limit := range []string{"max_disk_gb", "max_instances"} {
		switch value := resources[limit]; value {
		case nil, 0, int64(0), float64(0):
		default:
			return limits, errContainerLimitUnsupported{limit: limit}
		}
	}
	limits.CPUs, _ = resources["cpu_limit"].(string)
	limits.Memory, _ = resources["memory_limit"].(string)
	switch pids := resources["pids_limit"].(type) {
	case int:
		limits.Pids = int64(pids)
	case int64:
		limits.Pids = pids
	case float64:
		limits.Pids = int64(pids)
	}
	return limits, nil
}

// createContainer is the create path the gRPC CreateContainer RPC and the MCP
// container_create tool share. It creates the container from its image, with
// limits and for the tenant of the caller, and, when attestOnCreate is set, attests it. An orchestrator that cannot attest
// refuses an attest-on-create request with ErrContainerAttestNotSupported
// before anything is created. An error from the orchestrator's Create is
// returned as is, for each transport to map; a Create that answers no instance
// is refused with ErrContainerCreateNoInstance.
func createContainer(ctx context.Context, orchestrator compute.Orchestrator, name, image string, limits computequota.ContainerLimits, attestOnCreate bool) (containerCreation, error) {
	var attester containerAttester
	if attestOnCreate {
		var ok bool
		if attester, ok = orchestrator.(containerAttester); !ok {
			return containerCreation{}, ErrContainerAttestNotSupported{}
		}
	}

	profile := &entities.DeviceProfile{
		Name:  name,
		Model: "container:image=" + image,
	}
	createCtx := computequota.WithContainerLimits(withComputeCaller(ctx), limits)
	instance, err := orchestrator.Create(createCtx, profile)
	if err != nil {
		return containerCreation{}, err
	}
	if instance == nil {
		return containerCreation{}, ErrContainerCreateNoInstance{}
	}

	creation := containerCreation{Instance: instance}
	if attester != nil {
		_, creation.AttestErr = attester.Attest(ctx, instance.ID)
	}
	return creation, nil
}
