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

package mcp

import (
	"encoding/base64"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	bmcsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/bmc"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

// createVMWindow is how long a create may take to answer. The daemon answers
// only once the VM's disk image is written, which takes milliseconds on an
// idle disk and tens of seconds on a busy one.
const createVMWindow = 2 * time.Minute

// startVMWindow is how long a start may take to answer. The daemon answers
// only once the machine's monitor does, and waits up to 30 seconds for that
// after 5 for the vTPM's socket. Its longest path is a start that fails: up to
// 10 seconds for each of 8 ports the last run left, 5 for the vTPM's socket,
// 5 to stop the vTPM and 10 for each of the 8 new ports, 170 in all. The
// window is longer, so the daemon's error reaches the caller. The daemon's
// startReplyWindow (pkg/api/mcp/tool_reply_window.go) is the same length.
const startVMWindow = 3 * time.Minute

// mcpReplyWindows routes the methods whose reply may outlast the client's
// timeout to how long the client waits for it: a graceful stop or reboot
// answers only once the guest has powered down, a create only once the disk
// image is written, a start only once the machine's monitor answers (both
// docs/compute/api.md §2), and a BMC address discovery only once the BMC has
// answered for each of its interfaces (docs/bmc/api.md). Methods absent from
// this map use the client's timeout.
var mcpReplyWindows = map[string]func(args interface{}) time.Duration{
	platformv1.ComputeService_CreateVM_FullMethodName: createVMReplyWindow,
	platformv1.ComputeService_StartVM_FullMethodName:  startVMReplyWindow,
	platformv1.ComputeService_StopVM_FullMethodName:   stopVMReplyWindow,
	platformv1.ComputeService_RebootVM_FullMethodName: rebootVMReplyWindow,
	platformv1.BMCService_DiscoverMACs_FullMethodName: discoverMACsReplyWindow,
}

// replyWindow is how long method's reply may take, or zero for the client's
// timeout.
func replyWindow(method string, args interface{}) time.Duration {
	window, ok := mcpReplyWindows[method]
	if !ok {
		return 0
	}
	return window(args)
}

func createVMReplyWindow(args interface{}) time.Duration {
	if _, ok := args.(*platformv1.CreateVMRequest); !ok {
		return 0
	}
	return createVMWindow
}

func startVMReplyWindow(args interface{}) time.Duration {
	if _, ok := args.(*platformv1.StartVMRequest); !ok {
		return 0
	}
	return startVMWindow
}

func stopVMReplyWindow(args interface{}) time.Duration {
	req, ok := args.(*platformv1.StopVMRequest)
	if !ok {
		return 0
	}
	return computesvc.StopReplyWindow(req.GetForce(), req.GetTimeoutSeconds())
}

// rebootVMReplyWindow is a stop's window: a reboot's stop half takes the
// default power-down window unless forced.
func rebootVMReplyWindow(args interface{}) time.Duration {
	req, ok := args.(*platformv1.RebootVMRequest)
	if !ok {
		return 0
	}
	return computesvc.StopReplyWindow(req.GetForce(), 0)
}

// discoverMACsReplyWindow is the same for every discovery: the request says
// nothing of how many interfaces the BMC reports.
func discoverMACsReplyWindow(args interface{}) time.Duration {
	if _, ok := args.(*platformv1.BMCDiscoverMACsRequest); !ok {
		return 0
	}
	return bmcsvc.DiscoverMACsReplyWindow
}

// vmLifecycleToolMap maps the ComputeService VM lifecycle methods to the
// platformd vm_* tools (pkg/api/mcp/vm_lifecycle_tools.go). Each tool takes
// its RPC's full request in protojson form and answers its response the
// same way, so every request field reaches the service (#704).
var vmLifecycleToolMap = map[string]string{
	platformv1.ComputeService_CreateVM_FullMethodName:          "vm_create",
	platformv1.ComputeService_ListVMs_FullMethodName:           "vm_list",
	platformv1.ComputeService_GetVM_FullMethodName:             "vm_get",
	platformv1.ComputeService_DeleteVM_FullMethodName:          "vm_delete",
	platformv1.ComputeService_StartVM_FullMethodName:           "vm_start",
	platformv1.ComputeService_StopVM_FullMethodName:            "vm_stop",
	platformv1.ComputeService_RebootVM_FullMethodName:          "vm_reboot",
	platformv1.ComputeService_SuspendVM_FullMethodName:         "vm_suspend",
	platformv1.ComputeService_ResumeVM_FullMethodName:          "vm_resume",
	platformv1.ComputeService_PrepareMigration_FullMethodName:  "vm_migration_prepare",
	platformv1.ComputeService_FinalizeMigration_FullMethodName: "vm_migration_finalize",
}

// vmSnapshotAttestTools maps the ComputeService snapshot and attestation
// methods to the platformd vm_snapshot_* and vm_attest* tools, each with the
// builder that renders the request as the tool's arguments. The snapshot
// verbs that name ids take the request's own field names.
var vmSnapshotAttestTools = map[string]struct {
	tool  string
	build func(method string) mcpArgBuilder
}{
	platformv1.ComputeService_CreateSnapshot_FullMethodName:      {"vm_snapshot_create", vmSnapshotCreateArgs},
	platformv1.ComputeService_ListSnapshots_FullMethodName:       {"vm_snapshot_list", vmFieldArgs("vm_id")},
	platformv1.ComputeService_GetSnapshot_FullMethodName:         {"vm_snapshot_get", vmFieldArgs("vm_id", "snapshot_id")},
	platformv1.ComputeService_DeleteSnapshot_FullMethodName:      {"vm_snapshot_delete", vmFieldArgs("vm_id", "snapshot_id")},
	platformv1.ComputeService_RestoreSnapshot_FullMethodName:     {"vm_snapshot_restore", vmFieldArgs("vm_id", "snapshot_id")},
	platformv1.ComputeService_AttestVM_FullMethodName:            {"vm_attest", vmAttestArgs},
	platformv1.ComputeService_VerifyVMAttestation_FullMethodName: {"vm_attest_verify", vmAttestVerifyArgs},
}

// logPageTools maps the paged log reads to the tools that answer them.
var logPageTools = map[string]struct {
	tool  string
	build func(method string) mcpArgBuilder
}{
	platformv1.ComputeService_ReadVMLogs_FullMethodName:        {"vm_logs", vmLogPageArgs},
	platformv1.ComputeService_ReadContainerLogs_FullMethodName: {"container_logs", containerLogPageArgs},
}

// vmFieldArgs renders a request whose tool arguments are exactly the named
// request fields, refusing a request that sets any other field.
func vmFieldArgs(carried ...string) func(method string) mcpArgBuilder {
	return func(method string) mcpArgBuilder {
		render := protoJSONArgs(method)
		return func(args interface{}) (map[string]interface{}, error) {
			request, ok := args.(proto.Message)
			if !ok || !request.ProtoReflect().IsValid() {
				return nil, ErrUnexpectedArgsType{Method: method}
			}
			if err := refuseUncarried(method, "", request, carried...); err != nil {
				return nil, err
			}
			return render(request)
		}
	}
}

// logPageArgs renders a page request as the arguments of a log tool. lines is
// always there, 0 included: a call that names no page argument is answered
// with the end of the log and not with its first page.
func logPageArgs(request interface {
	GetSince() *timestamppb.Timestamp
	GetUntil() *timestamppb.Timestamp
	GetLines() uint32
	GetCursor() string
}) map[string]interface{} {
	arguments := map[string]interface{}{"lines": request.GetLines()}
	if request.GetSince() != nil {
		arguments["since"] = request.GetSince().AsTime().Format(time.RFC3339Nano)
	}
	if request.GetUntil() != nil {
		arguments["until"] = request.GetUntil().AsTime().Format(time.RFC3339Nano)
	}
	if request.GetCursor() != "" {
		arguments["cursor"] = request.GetCursor()
	}
	return arguments
}

// vmLogPageArgs renders ReadVMLogs as vm_logs' arguments.
func vmLogPageArgs(method string) mcpArgBuilder {
	return func(args interface{}) (map[string]interface{}, error) {
		request, ok := args.(*platformv1.ReadVMLogsRequest)
		if !ok || request == nil {
			return nil, ErrUnexpectedArgsType{Method: method}
		}
		arguments := logPageArgs(request)
		arguments["vm_id"] = request.GetId()
		return arguments, nil
	}
}

// containerLogPageArgs renders ReadContainerLogs as container_logs'
// arguments. The tool takes an output it is not told about as asked for, so
// both are named; a request for neither means both, as on gRPC.
func containerLogPageArgs(method string) mcpArgBuilder {
	return func(args interface{}) (map[string]interface{}, error) {
		request, ok := args.(*platformv1.ReadContainerLogsRequest)
		if !ok || request == nil {
			return nil, ErrUnexpectedArgsType{Method: method}
		}
		both := !request.GetStdout() && !request.GetStderr()
		arguments := logPageArgs(request)
		arguments["id"] = request.GetId()
		arguments["stdout"] = both || request.GetStdout()
		arguments["stderr"] = both || request.GetStderr()
		return arguments, nil
	}
}

// vmSnapshotCreateArgs flattens the snapshot config into vm_snapshot_create's
// name, description, memory_snapshot and disk_snapshot arguments.
func vmSnapshotCreateArgs(method string) mcpArgBuilder {
	return func(args interface{}) (map[string]interface{}, error) {
		request, ok := args.(*platformv1.CreateSnapshotRequest)
		if !ok || request == nil {
			return nil, ErrUnexpectedArgsType{Method: method}
		}
		config := request.GetConfig()
		return map[string]interface{}{
			"vm_id":           request.GetVmId(),
			"name":            config.GetName(),
			"description":     config.GetDescription(),
			"memory_snapshot": config.GetMemorySnapshot(),
			"disk_snapshot":   config.GetDiskSnapshot(),
		}, nil
	}
}

// vmAttestArgs renders AttestVM as vm_attest's vm_id, base64 nonce and
// include_pcrs. The tool quotes the SHA-256 bank, the only one AttestVM
// accepts, so a request for another bank is refused.
func vmAttestArgs(method string) mcpArgBuilder {
	return func(args interface{}) (map[string]interface{}, error) {
		request, ok := args.(*platformv1.AttestVMRequest)
		if !ok || request == nil {
			return nil, ErrUnexpectedArgsType{Method: method}
		}
		if !vmToolBank(request.GetPcrBank()) {
			return nil, ErrFieldNotSupported{Method: method, Field: "pcr_bank"}
		}
		pcrs := make([]interface{}, 0, len(request.GetPcrIndices()))
		for _, index := range request.GetPcrIndices() {
			pcrs = append(pcrs, index)
		}
		return map[string]interface{}{
			"vm_id":        request.GetVmId(),
			"nonce":        base64.StdEncoding.EncodeToString(request.GetNonce()),
			"include_pcrs": pcrs,
		}, nil
	}
}

// vmAttestVerifyArgs renders VerifyVMAttestation as vm_attest_verify's
// arguments: the base64 evidence, the declared signature_algorithm, and
// expected_pcrs as a map of PCR index to base64 value. Expected values are
// SHA-256, so a value from another bank is refused.
func vmAttestVerifyArgs(method string) mcpArgBuilder {
	return func(args interface{}) (map[string]interface{}, error) {
		request, ok := args.(*platformv1.VerifyVMAttestationRequest)
		if !ok || request == nil {
			return nil, ErrUnexpectedArgsType{Method: method}
		}
		expected := make(map[string]interface{}, len(request.GetExpectedPcrs()))
		for _, pcr := range request.GetExpectedPcrs() {
			if !vmToolBank(pcr.GetBank()) {
				return nil, ErrFieldNotSupported{Method: method, Field: "expected_pcrs.bank"}
			}
			expected[strconv.FormatUint(uint64(pcr.GetIndex()), 10)] = base64.StdEncoding.EncodeToString(pcr.GetValue())
		}
		return map[string]interface{}{
			"vm_id":               request.GetVmId(),
			"quote":               base64.StdEncoding.EncodeToString(request.GetQuote()),
			"signature":           base64.StdEncoding.EncodeToString(request.GetSignature()),
			"signature_algorithm": request.GetSignatureAlgorithm(),
			"nonce":               base64.StdEncoding.EncodeToString(request.GetNonce()),
			"expected_pcrs":       expected,
		}, nil
	}
}

// vmToolBank reports whether the vm_attest tools carry a PCR bank: SHA-256,
// named or left unspecified.
func vmToolBank(bank platformv1.PCRBank) bool {
	return bank == platformv1.PCRBank_PCR_BANK_UNSPECIFIED || bank == platformv1.PCRBank_PCR_BANK_SHA256
}

func init() {
	for method, tool := range vmLifecycleToolMap {
		grpcMethodToMCPToolMap[method] = tool
		mcpArgBuilders[method] = protoJSONArgs(method)
		mcpReplyDecoders[method] = protoJSONReply(method)
	}
	for method, entry := range logPageTools {
		grpcMethodToMCPToolMap[method] = entry.tool
		mcpArgBuilders[method] = entry.build(method)
		mcpRequestReplyDecoders[method] = logPageReply(method)
	}
	for method, entry := range vmSnapshotAttestTools {
		grpcMethodToMCPToolMap[method] = entry.tool
		mcpArgBuilders[method] = entry.build(method)
		mcpReplyDecoders[method] = protoJSONReply(method)
	}
}
