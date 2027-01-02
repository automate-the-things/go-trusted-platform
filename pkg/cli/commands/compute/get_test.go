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
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
)

func TestNewGetCommand(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newGetCommand(getFlags)

	if cmd == nil {
		t.Fatal("newGetCommand returned nil")
	}

	if cmd.Use != "get <vm-id>" {
		t.Errorf("expected Use to be 'get <vm-id>', got %q", cmd.Use)
	}

	if cmd.Short != "Get virtual machine details" {
		t.Errorf("unexpected Short description: %q", cmd.Short)
	}

	// Verify aliases
	expectedAliases := []string{"inspect", "describe"}
	if len(cmd.Aliases) != len(expectedAliases) {
		t.Fatalf("expected %d aliases, got %d", len(expectedAliases), len(cmd.Aliases))
	}
	for i, alias := range expectedAliases {
		if cmd.Aliases[i] != alias {
			t.Errorf("expected alias[%d] to be %q, got %q", i, alias, cmd.Aliases[i])
		}
	}
}

func TestNewGetCommand_RequiresOneArg(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newGetCommand(getFlags)

	tests := []struct {
		name      string
		args      []string
		expectErr bool
	}{
		{name: "zero_args", args: []string{}, expectErr: true},
		{name: "one_arg", args: []string{"my-vm"}, expectErr: false},
		{name: "two_args", args: []string{"my-vm", "extra"}, expectErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cmd.Args(cmd, tt.args)
			if tt.expectErr && err == nil {
				t.Error("expected error for invalid args count")
			}
			if !tt.expectErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestPrintFullVMDetails_NilVM(t *testing.T) {
	var buf bytes.Buffer
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, &buf)

	err := printFullVMDetails(printer, nil)
	if err != nil {
		t.Errorf("expected nil error for nil VM, got: %v", err)
	}
}

func TestPrintFullVMDetails_WithFullConfig(t *testing.T) {
	var buf bytes.Buffer
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, &buf)

	now := time.Now()

	vm := &computesvc.VM{
		ID:     "full-vm-123456789012",
		State:  computesvc.StateRunning,
		HostID: "host-001",
		Config: &computesvc.VMConfig{
			Name:        "full-test-vm",
			Description: "A fully configured test VM",
			Firmware:    computesvc.FirmwareUEFISecureBoot,
			SecureBoot:  true,
			TPM:         &computesvc.TPMConfig{Enabled: true, Emulated: true},
			CPU: &computesvc.CPUConfig{
				Cores:    8,
				Sockets:  2,
				Threads:  2,
				Model:    "host",
				Features: []string{"aes", "avx2"},
			},
			Memory: &computesvc.MemoryConfig{
				SizeMB:    8192,
				Hugepages: true,
				Shared:    false,
			},
			Disks: []*computesvc.DiskConfig{
				{
					ID:       "disk-001",
					SizeGB:   100,
					Type:     computesvc.DiskTypeQCOW2,
					Bus:      computesvc.DiskBusVirtIO,
					Bootable: true,
					Path:     "/var/lib/vms/full-test-vm/disk0.qcow2",
				},
			},
			Networks: []*computesvc.NetworkConfig{
				{
					ID:                 "nic-001",
					Bridge:             "br0",
					MACAddress:         "52:54:00:ab:cd:ef",
					VLAN:               100,
					Model:              computesvc.NetworkModelVirtIO,
					BandwidthLimitMbps: 1000,
				},
			},
			Labels:   map[string]string{"env": "production", "team": "platform"},
			Metadata: map[string]string{"created-by": "test"},
		},
		Metrics: &computesvc.VMMetrics{
			CPUUsagePercent:   45.67,
			MemoryUsedMB:      4096,
			MemoryAvailableMB: 4096,
			DiskReadBytes:     1073741824,
			DiskWriteBytes:    536870912,
			NetworkRxBytes:    104857600,
			NetworkTxBytes:    52428800,
			UptimeSeconds:     86400,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}

	err := printFullVMDetails(printer, vm)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	output := buf.String()
	if len(output) == 0 {
		t.Error("expected output for fully configured VM")
	}

	// Verify key sections are present
	expectedStrings := []string{
		"full-vm-123456789012",
		"full-test-vm",
		"RUNNING",
		"host-001",
		"UEFI Secure Boot",
	}
	for _, expected := range expectedStrings {
		if !strings.Contains(output, expected) {
			t.Errorf("expected output to contain %q", expected)
		}
	}
}

func TestPrintFullVMDetails_MinimalVM(t *testing.T) {
	var buf bytes.Buffer
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, &buf)

	vm := &computesvc.VM{
		ID:    "minimal-vm",
		State: computesvc.StateStopped,
	}

	err := printFullVMDetails(printer, vm)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "minimal-vm") {
		t.Error("expected output to contain VM ID")
	}
}

func TestRunGet_EmptyVMID(t *testing.T) {
	flags := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatTable,
	}

	err := runGet(flags, "")
	if err == nil {
		t.Fatal("expected error for empty VM ID")
	}

	if _, ok := err.(ErrInvalidVMConfig); !ok {
		t.Errorf("expected ErrInvalidVMConfig, got %T: %v", err, err)
	}
}

func TestDiskBusValues(t *testing.T) {
	tests := []struct {
		bus      computesvc.DiskBus
		expected string
	}{
		{computesvc.DiskBusIDE, "IDE"},
		{computesvc.DiskBusSATA, "SATA"},
		{computesvc.DiskBusSCSI, "SCSI"},
		{computesvc.DiskBusVirtIO, "VirtIO"},
		{computesvc.DiskBusNVMe, "NVMe"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			result := string(tt.bus)
			if result != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, result)
			}
		})
	}
}

func TestDiskTypeValues(t *testing.T) {
	tests := []struct {
		diskType computesvc.DiskType
		expected string
	}{
		{computesvc.DiskTypeRAW, "RAW"},
		{computesvc.DiskTypeQCOW2, "QCOW2"},
		{computesvc.DiskTypeVDI, "VDI"},
		{computesvc.DiskTypeVMDK, "VMDK"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			result := string(tt.diskType)
			if result != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, result)
			}
		})
	}
}

func TestNetworkModelValues(t *testing.T) {
	tests := []struct {
		model    computesvc.NetworkModel
		expected string
	}{
		{computesvc.NetworkModelE1000, "e1000"},
		{computesvc.NetworkModelVirtIO, "virtio"},
		{computesvc.NetworkModelRTL8139, "rtl8139"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			result := string(tt.model)
			if result != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, result)
			}
		})
	}
}

func TestPrintFullVMDetails_WithMetrics_NoUptime(t *testing.T) {
	var buf bytes.Buffer
	printer := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, &buf)

	vm := &computesvc.VM{
		ID:    "metrics-vm",
		State: computesvc.StateRunning,
		Metrics: &computesvc.VMMetrics{
			CPUUsagePercent: 10.5,
			MemoryUsedMB:    512,
			DiskReadBytes:   1024,
			DiskWriteBytes:  2048,
			NetworkRxBytes:  4096,
			NetworkTxBytes:  8192,
			UptimeSeconds:   0,
		},
	}

	err := printFullVMDetails(printer, vm)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, fmt.Sprintf("%.2f%%", 10.5)) {
		t.Error("expected output to contain CPU usage percentage")
	}
}

func TestRunGet_Embedded(t *testing.T) {
	for _, format := range allFormats {
		t.Run(string(format), func(t *testing.T) {
			srv := &fakeComputeServer{}
			flags, _ := embeddedFlags(srv, format)
			if err := runGet(flags, "vm-7"); err != nil {
				t.Fatalf("runGet: %v", err)
			}
			if srv.getReq.GetId() != "vm-7" {
				t.Errorf("server got id %q, want vm-7", srv.getReq.GetId())
			}
		})
	}
}

func TestRunGet_Embedded_Errors(t *testing.T) {
	flags, _ := embeddedFlags(&fakeComputeServer{getErr: status.Error(codes.NotFound, "no such machine")}, cli.OutputFormatJSON)
	var nf ErrVMNotFound
	if err := runGet(flags, "vm-7"); !errors.As(err, &nf) || nf.ID != "vm-7" {
		t.Fatalf("expected ErrVMNotFound for vm-7, got %T: %v", err, err)
	}

	flags, _ = embeddedFlags(&fakeComputeServer{}, cli.OutputFormat("xml"))
	assertInvalidOutputFormat(t, runGet(flags, "vm-7"))
}

// A machine is reported as not found only when the server says so; any other
// failure keeps its cause.
func TestRunGet_ReportsNotFoundOnlyForNotFound(t *testing.T) {
	tests := []struct {
		code     codes.Code
		notFound bool
	}{
		{codes.NotFound, true},
		{codes.PermissionDenied, false},
		{codes.Unauthenticated, false},
		{codes.Unavailable, false},
		{codes.Internal, false},
	}
	for _, tt := range tests {
		t.Run(tt.code.String(), func(t *testing.T) {
			srv := &fakeComputeServer{getErr: status.Error(tt.code, "the reason of the server")}
			flags, _ := embeddedFlags(srv, cli.OutputFormatTable)

			err := runGet(flags, "vm-7")
			var nf ErrVMNotFound
			if got := errors.As(err, &nf); got != tt.notFound {
				t.Fatalf("reported as not found = %v, want %v: %v", got, tt.notFound, err)
			}
			if tt.notFound {
				return
			}
			assertOperationFailed(t, err, "get")
			for _, want := range []string{"vm-7", "the reason of the server"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			if status.Code(err) != tt.code {
				t.Errorf("code = %v, want %v", status.Code(err), tt.code)
			}
		})
	}
}
