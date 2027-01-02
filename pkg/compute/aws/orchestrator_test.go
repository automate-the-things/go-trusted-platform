//go:build awscompute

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

package aws

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
)

func TestAWSOrchestrator_ImplementsContracts(t *testing.T) {
	var _ compute.Orchestrator = (*AWSOrchestrator)(nil)
	var _ compute.VMSnapshotter = (*AWSOrchestrator)(nil)
	var _ compute.VMAttester = (*AWSOrchestrator)(nil)
}

func TestProviderRegistered_UnderTag(t *testing.T) {
	if !compute.IsProviderCompiled(compute.ProviderAWS) {
		t.Fatal("ProviderAWS must be registered when the awscompute tag is built")
	}
}

func TestCreate_HappyPath(t *testing.T) {
	client := &fakeEC2{
		describeImages: func(context.Context, *ec2.DescribeImagesInput) (*ec2.DescribeImagesOutput, error) {
			return nitroTPMImages(), nil
		},
		runInstances: func(_ context.Context, in *ec2.RunInstancesInput) (*ec2.RunInstancesOutput, error) {
			if in.TagSpecifications == nil {
				t.Error("expected tag specifications on launch")
			}
			return &ec2.RunInstancesOutput{Instances: []ec2types.Instance{runningInstance("i-123")}}, nil
		},
	}
	o := newTestOrchestrator(t, client)

	inst, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "node-01"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if inst.ID != "i-123" {
		t.Errorf("ID = %q, want i-123", inst.ID)
	}
	if inst.Type != compute.ComputeTypeVM {
		t.Errorf("Type = %q, want vm", inst.Type)
	}
	if inst.Metadata["provider"] != string(compute.ProviderAWS) {
		t.Errorf("provider metadata = %q", inst.Metadata["provider"])
	}
}

func TestCreate_NitroTPMUnsupported(t *testing.T) {
	client := &fakeEC2{
		describeImages: func(context.Context, *ec2.DescribeImagesInput) (*ec2.DescribeImagesOutput, error) {
			return &ec2.DescribeImagesOutput{Images: []ec2types.Image{{
				ImageId:    awssdk.String("ami-nitrotpm"),
				TpmSupport: "", // not v2.0
			}}}, nil
		},
	}
	o := newTestOrchestrator(t, client)

	_, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "node-01"})
	if !errors.Is(err, ErrNitroTPMUnsupported) {
		t.Fatalf("err = %v, want ErrNitroTPMUnsupported", err)
	}
}

func TestCreate_NilProfile(t *testing.T) {
	o := newTestOrchestrator(t, &fakeEC2{})
	_, err := o.Create(context.Background(), nil)
	if !errors.Is(err, compute.ErrInvalidProfile) {
		t.Fatalf("err = %v, want ErrInvalidProfile", err)
	}
}

func TestCreate_RunInstancesError(t *testing.T) {
	client := &fakeEC2{
		describeImages: func(context.Context, *ec2.DescribeImagesInput) (*ec2.DescribeImagesOutput, error) {
			return nitroTPMImages(), nil
		},
		runInstances: func(context.Context, *ec2.RunInstancesInput) (*ec2.RunInstancesOutput, error) {
			return nil, errors.New("throttled")
		},
	}
	o := newTestOrchestrator(t, client)

	_, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "node-01"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Op != "RunInstances" {
		t.Fatalf("err = %v, want APIError{RunInstances}", err)
	}
}

func TestStartStopDelete(t *testing.T) {
	var started, stopped, terminated bool
	client := &fakeEC2{
		startInstances: func(context.Context, *ec2.StartInstancesInput) (*ec2.StartInstancesOutput, error) {
			started = true
			return &ec2.StartInstancesOutput{}, nil
		},
		stopInstances: func(context.Context, *ec2.StopInstancesInput) (*ec2.StopInstancesOutput, error) {
			stopped = true
			return &ec2.StopInstancesOutput{}, nil
		},
		terminateInstances: func(context.Context, *ec2.TerminateInstancesInput) (*ec2.TerminateInstancesOutput, error) {
			terminated = true
			return &ec2.TerminateInstancesOutput{}, nil
		},
	}
	o := newTestOrchestrator(t, client)
	ctx := context.Background()

	if err := o.Start(ctx, "i-1"); err != nil || !started {
		t.Fatalf("Start: %v started=%v", err, started)
	}
	if err := o.Stop(ctx, "i-1"); err != nil || !stopped {
		t.Fatalf("Stop: %v stopped=%v", err, stopped)
	}
	if err := o.Delete(ctx, "i-1"); err != nil || !terminated {
		t.Fatalf("Delete: %v terminated=%v", err, terminated)
	}
}

func TestLifecycle_EmptyInstanceID(t *testing.T) {
	o := newTestOrchestrator(t, &fakeEC2{})
	ctx := context.Background()
	for name, fn := range map[string]func() error{
		"Start":  func() error { return o.Start(ctx, "") },
		"Stop":   func() error { return o.Stop(ctx, "") },
		"Delete": func() error { return o.Delete(ctx, "") },
		"Wait":   func() error { return o.Wait(ctx, "") },
	} {
		if err := fn(); !errors.Is(err, compute.ErrInvalidInstanceID) {
			t.Errorf("%s: err = %v, want ErrInvalidInstanceID", name, err)
		}
	}
}

func TestStart_APIError(t *testing.T) {
	client := &fakeEC2{startInstances: func(context.Context, *ec2.StartInstancesInput) (*ec2.StartInstancesOutput, error) {
		return nil, errors.New("boom")
	}}
	o := newTestOrchestrator(t, client)
	err := o.Start(context.Background(), "i-1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Op != "StartInstances" {
		t.Fatalf("err = %v, want APIError{StartInstances}", err)
	}
}

func TestGetState_Mapping(t *testing.T) {
	cases := []struct {
		ec2State ec2types.InstanceStateName
		want     compute.InstanceState
	}{
		{ec2types.InstanceStateNamePending, compute.StateCreating},
		{ec2types.InstanceStateNameRunning, compute.StateRunning},
		{ec2types.InstanceStateNameStopping, compute.StateStopping},
		{ec2types.InstanceStateNameStopped, compute.StateStopped},
		{ec2types.InstanceStateNameTerminated, compute.StateDeleting},
	}
	for _, tc := range cases {
		inst := runningInstance("i-1")
		inst.State = &ec2types.InstanceState{Name: tc.ec2State}
		client := &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(inst), nil
		}}
		o := newTestOrchestrator(t, client)
		got, err := o.GetState(context.Background(), "i-1")
		if err != nil {
			t.Fatalf("GetState(%s): %v", tc.ec2State, err)
		}
		if got != tc.want {
			t.Errorf("state %s -> %q, want %q", tc.ec2State, got, tc.want)
		}
	}
}

func TestGet_NotFound(t *testing.T) {
	client := &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return &ec2.DescribeInstancesOutput{}, nil
	}}
	o := newTestOrchestrator(t, client)
	_, err := o.Get(context.Background(), "i-missing")
	if !errors.Is(err, compute.ErrInstanceNotFound) {
		t.Fatalf("err = %v, want ErrInstanceNotFound", err)
	}
}

func TestGet_NotFoundFromAPICode(t *testing.T) {
	client := &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return nil, notFoundErr{}
	}}
	o := newTestOrchestrator(t, client)
	_, err := o.Get(context.Background(), "i-missing")
	if !errors.Is(err, compute.ErrInstanceNotFound) {
		t.Fatalf("err = %v, want ErrInstanceNotFound", err)
	}
}

func TestList_FiltersByName(t *testing.T) {
	a := runningInstance("i-a")
	a.Tags = []ec2types.Tag{{Key: awssdk.String(nameTagKey), Value: awssdk.String("keep")}}
	b := runningInstance("i-b")
	b.Tags = []ec2types.Tag{{Key: awssdk.String(nameTagKey), Value: awssdk.String("drop")}}
	client := &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return describeOutput(a, b), nil
	}}
	o := newTestOrchestrator(t, client)

	list, err := o.List(context.Background(), &compute.InstanceFilter{Name: "keep"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 || list[0].ID != "i-a" {
		t.Fatalf("list = %+v, want single i-a", list)
	}
}

func TestList_APIError(t *testing.T) {
	client := &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return nil, errors.New("boom")
	}}
	o := newTestOrchestrator(t, client)
	_, err := o.List(context.Background(), nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want APIError", err)
	}
}

func TestWait_ReachesTerminal(t *testing.T) {
	inst := runningInstance("i-1")
	inst.State = &ec2types.InstanceState{Name: ec2types.InstanceStateNameStopped}
	client := &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return describeOutput(inst), nil
	}}
	o := newTestOrchestrator(t, client)
	if err := o.Wait(context.Background(), "i-1"); err != nil {
		t.Fatalf("Wait: %v", err)
	}
}

func TestWait_ContextCancelled(t *testing.T) {
	inst := runningInstance("i-1") // never terminal
	client := &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return describeOutput(inst), nil
	}}
	o := newTestOrchestrator(t, client)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := o.Wait(ctx, "i-1"); err == nil {
		t.Fatal("Wait: expected error on cancelled context")
	}
}

func TestAttachNetwork_HappyAndError(t *testing.T) {
	inst := runningInstance("i-1")
	var attached bool
	client := &fakeEC2{
		describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(inst), nil
		},
		attachNIC: func(_ context.Context, in *ec2.AttachNetworkInterfaceInput) (*ec2.AttachNetworkInterfaceOutput, error) {
			if awssdk.ToString(in.NetworkInterfaceId) != "eni-1" {
				t.Errorf("eni = %q", awssdk.ToString(in.NetworkInterfaceId))
			}
			attached = true
			return &ec2.AttachNetworkInterfaceOutput{}, nil
		},
	}
	o := newTestOrchestrator(t, client)
	if err := o.AttachNetwork(context.Background(), "i-1", "eni-1"); err != nil || !attached {
		t.Fatalf("AttachNetwork: %v attached=%v", err, attached)
	}

	if err := o.AttachNetwork(context.Background(), "i-1", ""); !errors.Is(err, compute.ErrNetworkAttachmentFailed) {
		t.Fatalf("empty port err = %v, want ErrNetworkAttachmentFailed", err)
	}
}

func TestDetachNetwork_NotAttached(t *testing.T) {
	inst := runningInstance("i-1") // no network interfaces
	client := &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return describeOutput(inst), nil
	}}
	o := newTestOrchestrator(t, client)
	err := o.DetachNetwork(context.Background(), "i-1", "eni-x")
	if !errors.Is(err, compute.ErrNetworkDetachmentFailed) {
		t.Fatalf("err = %v, want ErrNetworkDetachmentFailed", err)
	}
}

func TestDetachNetwork_Happy(t *testing.T) {
	inst := runningInstance("i-1")
	inst.NetworkInterfaces = []ec2types.InstanceNetworkInterface{{
		NetworkInterfaceId: awssdk.String("eni-1"),
		Attachment:         &ec2types.InstanceNetworkInterfaceAttachment{AttachmentId: awssdk.String("eni-attach-1")},
	}}
	var detached bool
	client := &fakeEC2{
		describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(inst), nil
		},
		detachNIC: func(_ context.Context, in *ec2.DetachNetworkInterfaceInput) (*ec2.DetachNetworkInterfaceOutput, error) {
			if awssdk.ToString(in.AttachmentId) != "eni-attach-1" {
				t.Errorf("attachment = %q", awssdk.ToString(in.AttachmentId))
			}
			detached = true
			return &ec2.DetachNetworkInterfaceOutput{}, nil
		},
	}
	o := newTestOrchestrator(t, client)
	if err := o.DetachNetwork(context.Background(), "i-1", "eni-1"); err != nil || !detached {
		t.Fatalf("DetachNetwork: %v detached=%v", err, detached)
	}
}

func TestActivateInstance_NotSupported(t *testing.T) {
	o := newTestOrchestrator(t, &fakeEC2{})
	err := o.ActivateInstance(context.Background(), "i-1", &policy.PortPolicy{})
	if !errors.Is(err, ErrCapabilityNotSupported) {
		t.Fatalf("err = %v, want ErrCapabilityNotSupported", err)
	}
}

func TestClose(t *testing.T) {
	o := newTestOrchestrator(t, &fakeEC2{})
	if err := o.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestNew_ConfigValidation(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		cfg  *compute.OrchestratorConfig
	}{
		{"nil config", nil},
		{"nil aws block", &compute.OrchestratorConfig{Provider: compute.ProviderAWS}},
		{"missing region", &compute.OrchestratorConfig{Provider: compute.ProviderAWS, AWS: &compute.AWSProviderConfig{AMIID: "ami-1", InstanceType: "m5.large"}}},
		{"missing ami", &compute.OrchestratorConfig{Provider: compute.ProviderAWS, AWS: &compute.AWSProviderConfig{Region: "us-east-1", InstanceType: "m5.large"}}},
		{"missing instance type", &compute.OrchestratorConfig{Provider: compute.ProviderAWS, AWS: &compute.AWSProviderConfig{Region: "us-east-1", AMIID: "ami-1"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(ctx, tc.cfg, nil)
			var cfgErr *ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("err = %v, want ConfigError", err)
			}
		})
	}
}

// errFakeAPI is the typed failure the fake EC2 client returns to drive the
// orchestrator's API-error paths.
type errFakeAPI struct{}

func (errFakeAPI) Error() string { return "fake ec2 failure" }

// assertAPIError checks err is an *APIError for op that wraps errFakeAPI.
func assertAPIError(t *testing.T, err error, op string) {
	t.Helper()
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want *APIError", err)
	}
	if apiErr.Op != op {
		t.Fatalf("APIError.Op = %q, want %q", apiErr.Op, op)
	}
	if !errors.Is(err, errFakeAPI{}) {
		t.Fatalf("err = %v, want it to wrap errFakeAPI", err)
	}
}

func TestNew_BuildsClientFromStaticCredentialsAndEndpoint(t *testing.T) {
	// Point the SDK's shared config at files that do not exist so the
	// host's ~/.aws never leaks into the test.
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))

	logger := logging.DefaultLogger()
	cfg := &compute.OrchestratorConfig{
		Provider: compute.ProviderAWS,
		AWS: &compute.AWSProviderConfig{
			Region:          "eu-west-1",
			AMIID:           "ami-1",
			InstanceType:    "m5.large",
			AccessKeyID:     "AKIDEXAMPLE",
			SecretAccessKey: "secret",
			SessionToken:    "token",
			Endpoint:        "http://127.0.0.1:4566",
		},
	}
	orch, err := New(context.Background(), cfg, &compute.Deps{Logger: logger})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	o, ok := orch.(*AWSOrchestrator)
	if !ok {
		t.Fatalf("New returned %T, want *AWSOrchestrator", orch)
	}
	if o.logger != logger {
		t.Fatal("New did not use the logger from deps")
	}
	client, ok := o.client.(*ec2.Client)
	if !ok {
		t.Fatalf("client is %T, want *ec2.Client", o.client)
	}
	opts := client.Options()
	if opts.Region != "eu-west-1" {
		t.Fatalf("region = %q, want eu-west-1", opts.Region)
	}
	if awssdk.ToString(opts.BaseEndpoint) != "http://127.0.0.1:4566" {
		t.Fatalf("endpoint = %q, want the configured endpoint", awssdk.ToString(opts.BaseEndpoint))
	}
	creds, err := opts.Credentials.Retrieve(context.Background())
	if err != nil {
		t.Fatalf("retrieve credentials: %v", err)
	}
	if creds.AccessKeyID != "AKIDEXAMPLE" || creds.SessionToken != "token" {
		t.Fatalf("credentials = %+v, want the static credentials", creds)
	}
}

func TestNewOrchestrator_NilLoggerUsesDefault(t *testing.T) {
	cfg := &compute.OrchestratorConfig{AWS: &compute.AWSProviderConfig{Region: "us-east-1"}}
	o := newOrchestrator(cfg, nil, &fakeEC2{})
	if o.logger == nil {
		t.Fatal("logger is nil, want the default logger")
	}
	if o.pollInterval != defaultPollInterval || o.pollTimeout != defaultPollTimeout {
		t.Fatalf("poll = %v/%v, want defaults", o.pollInterval, o.pollTimeout)
	}
}

func TestCreate_OptionalRunInputFields(t *testing.T) {
	var got *ec2.RunInstancesInput
	fake := &fakeEC2{
		runInstances: func(_ context.Context, in *ec2.RunInstancesInput) (*ec2.RunInstancesOutput, error) {
			got = in
			return &ec2.RunInstancesOutput{Instances: []ec2types.Instance{runningInstance("i-opt")}}, nil
		},
		describeImages: func(context.Context, *ec2.DescribeImagesInput) (*ec2.DescribeImagesOutput, error) {
			t.Fatal("DescribeImages called although the NitroTPM assertion is skipped")
			return nil, nil
		},
	}
	o := newTestOrchestrator(t, fake)
	o.aws.SkipNitroTPMAssertion = true
	o.aws.SubnetID = "subnet-1"
	o.aws.SecurityGroupIDs = []string{"sg-1", "sg-2"}
	o.aws.KeyName = "key-1"
	o.aws.IAMInstanceProfile = "profile-1"
	o.aws.RootVolumeSizeGiB = 40

	inst, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "node-opt"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if inst.ID != "i-opt" || inst.Name != "node-opt" {
		t.Fatalf("instance = %+v, want i-opt/node-opt", inst)
	}
	if awssdk.ToString(got.SubnetId) != "subnet-1" {
		t.Fatalf("SubnetId = %q", awssdk.ToString(got.SubnetId))
	}
	if len(got.SecurityGroupIds) != 2 {
		t.Fatalf("SecurityGroupIds = %v", got.SecurityGroupIds)
	}
	if awssdk.ToString(got.KeyName) != "key-1" {
		t.Fatalf("KeyName = %q", awssdk.ToString(got.KeyName))
	}
	if got.IamInstanceProfile == nil || awssdk.ToString(got.IamInstanceProfile.Name) != "profile-1" {
		t.Fatalf("IamInstanceProfile = %+v", got.IamInstanceProfile)
	}
	if len(got.BlockDeviceMappings) != 1 || awssdk.ToInt32(got.BlockDeviceMappings[0].Ebs.VolumeSize) != 40 {
		t.Fatalf("BlockDeviceMappings = %+v, want a 40 GiB root volume", got.BlockDeviceMappings)
	}
}

func TestCreate_Failures(t *testing.T) {
	cases := []struct {
		name   string
		fake   *fakeEC2
		assert func(t *testing.T, err error)
	}{
		{
			name: "DescribeImages error",
			fake: &fakeEC2{describeImages: func(context.Context, *ec2.DescribeImagesInput) (*ec2.DescribeImagesOutput, error) {
				return nil, errFakeAPI{}
			}},
			assert: func(t *testing.T, err error) { assertAPIError(t, err, "DescribeImages") },
		},
		{
			name: "AMI not found",
			fake: &fakeEC2{describeImages: func(context.Context, *ec2.DescribeImagesInput) (*ec2.DescribeImagesOutput, error) {
				return &ec2.DescribeImagesOutput{}, nil
			}},
			assert: func(t *testing.T, err error) {
				if !errors.Is(err, ErrNitroTPMUnsupported) {
					t.Fatalf("err = %v, want ErrNitroTPMUnsupported", err)
				}
			},
		},
		{
			name: "RunInstances returns no instance",
			fake: &fakeEC2{
				describeImages: func(context.Context, *ec2.DescribeImagesInput) (*ec2.DescribeImagesOutput, error) {
					return nitroTPMImages(), nil
				},
				runInstances: func(context.Context, *ec2.RunInstancesInput) (*ec2.RunInstancesOutput, error) {
					return &ec2.RunInstancesOutput{}, nil
				},
			},
			assert: func(t *testing.T, err error) {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.Op != "RunInstances" || !errors.Is(err, ErrWaitTimeout) {
					t.Fatalf("err = %v, want RunInstances APIError wrapping ErrWaitTimeout", err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := newTestOrchestrator(t, tc.fake)
			_, err := o.Create(context.Background(), &entities.DeviceProfile{Name: "n"})
			tc.assert(t, err)
		})
	}
}

func TestStopDelete_APIErrors(t *testing.T) {
	fake := &fakeEC2{
		stopInstances: func(context.Context, *ec2.StopInstancesInput) (*ec2.StopInstancesOutput, error) {
			return nil, errFakeAPI{}
		},
		terminateInstances: func(context.Context, *ec2.TerminateInstancesInput) (*ec2.TerminateInstancesOutput, error) {
			return nil, errFakeAPI{}
		},
	}
	o := newTestOrchestrator(t, fake)
	assertAPIError(t, o.Stop(context.Background(), "i-1"), "StopInstances")
	assertAPIError(t, o.Delete(context.Background(), "i-1"), "TerminateInstances")
}

// describeFails returns a fake whose DescribeInstances fails with err.
func describeFails(err error) *fakeEC2 {
	return &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return nil, err
	}}
}

func TestDescribeInstance_Errors(t *testing.T) {
	ctx := context.Background()

	o := newTestOrchestrator(t, describeFails(errFakeAPI{}))
	_, err := o.Get(ctx, "i-1")
	assertAPIError(t, err, "DescribeInstances")
	state, err := o.GetState(ctx, "i-1")
	assertAPIError(t, err, "DescribeInstances")
	if state != compute.StateUnknown {
		t.Fatalf("state = %v, want StateUnknown", state)
	}

	empty := newTestOrchestrator(t, &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
		return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{}}}, nil
	}})
	if _, err := empty.Get(ctx, "i-1"); !errors.Is(err, compute.ErrInstanceNotFound) {
		t.Fatalf("err = %v, want ErrInstanceNotFound for empty reservations", err)
	}
	if _, err := empty.describeInstance(ctx, ""); !errors.Is(err, compute.ErrInvalidInstanceID) {
		t.Fatalf("err = %v, want ErrInvalidInstanceID", err)
	}
}

func TestNetwork_ValidationAndAPIErrors(t *testing.T) {
	ctx := context.Background()
	o := newTestOrchestrator(t, describeFails(errFakeAPI{}))

	if err := o.AttachNetwork(ctx, "i-1", ""); !errors.Is(err, compute.ErrNetworkAttachmentFailed) {
		t.Fatalf("attach empty port: err = %v, want ErrNetworkAttachmentFailed", err)
	}
	assertAPIError(t, o.AttachNetwork(ctx, "i-1", "eni-1"), "DescribeInstances")

	if err := o.DetachNetwork(ctx, "", "eni-1"); !errors.Is(err, compute.ErrInvalidInstanceID) {
		t.Fatalf("detach empty instance: err = %v, want ErrInvalidInstanceID", err)
	}
	if err := o.DetachNetwork(ctx, "i-1", ""); !errors.Is(err, compute.ErrNetworkDetachmentFailed) {
		t.Fatalf("detach empty port: err = %v, want ErrNetworkDetachmentFailed", err)
	}
	assertAPIError(t, o.DetachNetwork(ctx, "i-1", "eni-1"), "DescribeInstances")

	attached := runningInstance("i-1")
	attached.NetworkInterfaces = []ec2types.InstanceNetworkInterface{{
		NetworkInterfaceId: awssdk.String("eni-1"),
		Attachment:         &ec2types.InstanceNetworkInterfaceAttachment{AttachmentId: awssdk.String("attach-1")},
	}}
	detachFails := newTestOrchestrator(t, &fakeEC2{
		describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(attached), nil
		},
		detachNIC: func(context.Context, *ec2.DetachNetworkInterfaceInput) (*ec2.DetachNetworkInterfaceOutput, error) {
			return nil, errFakeAPI{}
		},
	})
	err := detachFails.DetachNetwork(ctx, "i-1", "eni-1")
	if !errors.Is(err, compute.ErrNetworkDetachmentFailed) {
		t.Fatalf("err = %v, want ErrNetworkDetachmentFailed", err)
	}
	assertAPIError(t, err, "DetachNetworkInterface")
}

func TestPollInstanceUntil(t *testing.T) {
	ctx := context.Background()
	never := func(ec2types.InstanceStateName) bool { return false }

	t.Run("timeout", func(t *testing.T) {
		o := newTestOrchestrator(t, &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			return describeOutput(runningInstance("i-1")), nil
		}})
		o.pollTimeout = 5 * time.Millisecond
		if err := o.pollInstanceUntil(ctx, "i-1", never); !errors.Is(err, ErrWaitTimeout) {
			t.Fatalf("err = %v, want ErrWaitTimeout", err)
		}
	})

	t.Run("describe error on a later tick", func(t *testing.T) {
		calls := 0
		o := newTestOrchestrator(t, &fakeEC2{describeInstances: func(context.Context, *ec2.DescribeInstancesInput) (*ec2.DescribeInstancesOutput, error) {
			calls++
			if calls > 1 {
				return nil, errFakeAPI{}
			}
			return describeOutput(runningInstance("i-1")), nil
		}})
		assertAPIError(t, o.pollInstanceUntil(ctx, "i-1", never), "DescribeInstances")
	})
}

func TestToInstance_IPMetadata(t *testing.T) {
	o := newTestOrchestrator(t, &fakeEC2{})
	ec2Inst := runningInstance("i-1")
	ec2Inst.PrivateIpAddress = awssdk.String("192.0.2.5")
	ec2Inst.PublicIpAddress = awssdk.String("203.0.113.9")
	inst := o.toInstance(&ec2Inst, "node-01")
	if inst.Metadata["private_ip"] != "192.0.2.5" || inst.Metadata["public_ip"] != "203.0.113.9" {
		t.Fatalf("metadata = %v, want private and public IPs", inst.Metadata)
	}
	if inst.Metadata["availability_zone"] != "us-east-1a" {
		t.Fatalf("availability_zone = %q", inst.Metadata["availability_zone"])
	}
}

func TestMapInstanceState_EdgeCases(t *testing.T) {
	cases := []struct {
		name string
		inst *ec2types.Instance
		want compute.InstanceState
	}{
		{"nil instance", nil, compute.StateUnknown},
		{"nil state", &ec2types.Instance{}, compute.StateUnknown},
		{"stopping", &ec2types.Instance{State: &ec2types.InstanceState{Name: ec2types.InstanceStateNameStopping}}, compute.StateStopping},
		{"unrecognised", &ec2types.Instance{State: &ec2types.InstanceState{Name: "rebooting"}}, compute.StateUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mapInstanceState(tc.inst); got != tc.want {
				t.Fatalf("mapInstanceState = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTagValue_Missing(t *testing.T) {
	tags := []ec2types.Tag{{Key: awssdk.String("a"), Value: awssdk.String("1")}}
	if got := tagValue(tags, "b"); got != "" {
		t.Fatalf("tagValue = %q, want empty for a missing key", got)
	}
}
