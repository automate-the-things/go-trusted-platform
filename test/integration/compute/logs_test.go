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

//go:build integration

package compute_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/google/uuid"

	pb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	computesvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/compute"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

const (
	// logPageLines makes the shortest log the test accepts take several pages.
	logPageLines = 1
	// logMinEntries is the fewest entries that need more than one page.
	logMinEntries = 2
	// logDeadline bounds the wait for the firmware's first lines.
	logDeadline = 2 * time.Minute
	// logPollInterval is the wait between two reads of the log.
	logPollInterval = 2 * time.Second
)

// logAdapter is a transport that carries both the VM verbs and the log read.
type logAdapter interface {
	ComputeCommands
	LogCommands
}

// TestComputeLogsMultiProtocol reads the log of one running VM in pages over
// every API transport and through platformctl, and holds each result against
// the gRPC log stream.
func TestComputeLogsMultiProtocol(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)

	adapters := []logAdapter{
		NewCLIAdapter(),
		NewRESTAdapter(),
		NewGRPCAdapter(),
		NewQUICAdapter(),
		NewMCPAdapter(),
		NewUnixAdapter(),
	}
	gate := helpers.NewAdapterGate(t, "compute logs", helpers.AdapterNames(adapters)...)

	fixture := NewGRPCAdapter()
	if err := fixture.Setup(ctx); err != nil {
		t.Fatalf("gRPC fixture setup failed: %v", err)
	}
	t.Cleanup(func() {
		if err := fixture.Teardown(context.Background()); err != nil {
			t.Logf("Warning: fixture teardown failed: %v", err)
		}
	})
	vmID := startLoggingVM(t, ctx, fixture)

	for i, adapter := range adapters {
		passed := t.Run(adapter.Name(), func(t *testing.T) {
			gate.RequireSetup(t, adapter.Name(), adapter.Setup(ctx))
			t.Cleanup(func() {
				if err := adapter.Teardown(ctx); err != nil {
					t.Logf("Warning: teardown failed: %v", err)
				}
			})
			testVMLogMatchesStream(t, ctx, adapter, fixture, vmID)
		})
		if !passed {
			t.Fatalf("%s failed; stopping before the remaining protocols %v", adapter.Name(), helpers.AdapterNames(adapters[i+1:]))
		}
	}
}

// startLoggingVM starts a VM and waits until its log needs more than one
// page. The disk is empty, so the lines are those of the firmware.
func startLoggingVM(t *testing.T, ctx context.Context, fixture *GRPCAdapter) string {
	t.Helper()

	created, err := fixture.CreateVM(ctx, CreateVMOptions{
		Name:       generateTestVMName("logs-" + uuid.New().String()[:8]),
		CPUs:       1,
		MemoryMB:   512,
		DiskSizeGB: 1,
		Firmware:   "uefi",
	})
	if err != nil {
		t.Fatalf("fixture CreateVM failed: %v", err)
	}
	vmID := created.VMID
	t.Cleanup(func() { removeVM(t, fixture, vmID) })

	if _, err := fixture.StartVM(ctx, StartVMOptions{VMID: vmID}); err != nil {
		t.Fatalf("fixture StartVM failed: %v", err)
	}
	requireVMState(t, ctx, fixture, vmID, "running")

	deadline := time.Now().Add(logDeadline)
	for {
		entries := streamVMLog(t, ctx, fixture, vmID)
		if len(entries) >= logMinEntries {
			return vmID
		}
		if time.Now().After(deadline) {
			t.Fatalf("the log of running VM %s has %d entries after %s, want at least %d", vmID, len(entries), logDeadline, logMinEntries)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for the log of VM %s: %v", vmID, ctx.Err())
		case <-time.After(logPollInterval):
		}
	}
}

// testVMLogMatchesStream reads the log through the adapter between two reads
// of the stream. The VM may write lines meanwhile and a log only grows, so
// the adapter's entries must begin with all of the first read and be the
// beginning of the second: with no new line, all three are equal.
func testVMLogMatchesStream(t *testing.T, ctx context.Context, adapter LogCommands, fixture *GRPCAdapter, vmID string) {
	before := streamVMLog(t, ctx, fixture, vmID)
	got, err := adapter.ReadVMLog(ctx, ReadVMLogOptions{VMID: vmID, PageLines: logPageLines})
	if err != nil {
		t.Fatalf("ReadVMLog over %s failed: %v", adapter.Name(), err)
	}
	after := streamVMLog(t, ctx, fixture, vmID)

	if len(got) < len(before) || len(got) > len(after) {
		t.Fatalf("log over %s has %d entries, want between %d and %d as the gRPC stream has", adapter.Name(), len(got), len(before), len(after))
	}
	requireLogPrefix(t, "gRPC stream before the read", before, after)
	requireLogPrefix(t, adapter.Name(), got, after)
}

// requireLogPrefix fails unless the stream begins with the entries.
func requireLogPrefix(t *testing.T, name string, entries, stream []computesvc.LogEntry) {
	t.Helper()

	if len(entries) > len(stream) {
		t.Fatalf("%s: %d entries, more than the %d of the gRPC stream", name, len(entries), len(stream))
	}
	for i, entry := range entries {
		want := stream[i]
		if entry.Message != want.Message || entry.Stream != want.Stream || !entry.Timestamp.Equal(want.Timestamp) {
			t.Fatalf("%s: entry %d is %+v, want %+v as in the gRPC stream", name, i, entry, want)
		}
	}
}

// streamVMLog reads what the log holds now from the gRPC stream.
func streamVMLog(t *testing.T, ctx context.Context, fixture *GRPCAdapter, vmID string) []computesvc.LogEntry {
	t.Helper()

	stream, err := pb.NewComputeServiceClient(fixture.conn).GetVMLogs(ctx, &pb.GetVMLogsRequest{Id: vmID})
	if err != nil {
		t.Fatalf("GetVMLogs failed: %v", err)
	}
	var entries []computesvc.LogEntry
	for {
		entry, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return entries
		}
		if err != nil {
			t.Fatalf("GetVMLogs stream failed: %v", err)
		}
		entries = append(entries, computesvc.LogEntry{
			Timestamp: entry.GetTimestamp().AsTime(),
			Stream:    entry.GetSource(),
			Message:   entry.GetMessage(),
		})
	}
}
