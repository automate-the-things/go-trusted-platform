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

package cluster

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestNewCommand(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	}

	cmd := NewCommand(getFlags)
	if cmd == nil {
		t.Fatal("expected command to be created")
	}

	if cmd.Use != "cluster" {
		t.Errorf("expected Use to be 'cluster', got %q", cmd.Use)
	}

	if cmd.Short == "" {
		t.Error("expected Short description to be set")
	}

	if cmd.Long == "" {
		t.Error("expected Long description to be set")
	}

	// Check that all subcommands are registered
	expectedSubcommands := []string{"status", "nodes"}
	subcommands := cmd.Commands()

	if len(subcommands) != len(expectedSubcommands) {
		t.Errorf("expected %d subcommands, got %d", len(expectedSubcommands), len(subcommands))
	}

	subcommandNames := make(map[string]bool)
	for _, sub := range subcommands {
		subcommandNames[sub.Use] = true
	}

	for _, expected := range expectedSubcommands {
		if !subcommandNames[expected] {
			t.Errorf("expected subcommand %q to be registered", expected)
		}
	}
}

func TestNewStatusCommand(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	}

	cmd := NewStatusCommand(getFlags)
	if cmd == nil {
		t.Fatal("expected command to be created")
	}

	if cmd.Use != "status" {
		t.Errorf("expected Use to be 'status', got %q", cmd.Use)
	}

	if cmd.Short == "" {
		t.Error("expected Short description to be set")
	}

	if cmd.Long == "" {
		t.Error("expected Long description to be set")
	}
}

func TestNewNodesCommand(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	}

	cmd := NewNodesCommand(getFlags)
	if cmd == nil {
		t.Fatal("expected command to be created")
	}

	if cmd.Use != "nodes" {
		t.Errorf("expected Use to be 'nodes', got %q", cmd.Use)
	}

	if cmd.Short == "" {
		t.Error("expected Short description to be set")
	}

	if cmd.Long == "" {
		t.Error("expected Long description to be set")
	}
}

func TestRaftStateConstants(t *testing.T) {
	tests := []struct {
		state    RaftState
		expected string
	}{
		{RaftStateFollower, "follower"},
		{RaftStateCandidate, "candidate"},
		{RaftStateLeader, "leader"},
		{RaftStateShutdown, "shutdown"},
		{RaftStateUnknown, "unknown"},
	}

	for _, tc := range tests {
		if string(tc.state) != tc.expected {
			t.Errorf("expected RaftState %q, got %q", tc.expected, string(tc.state))
		}
	}
}

func TestNodeStateConstants(t *testing.T) {
	tests := []struct {
		state    NodeState
		expected string
	}{
		{NodeStateAlive, "alive"},
		{NodeStateSuspect, "suspect"},
		{NodeStateDead, "dead"},
		{NodeStateLeft, "left"},
		{NodeStateUnknown, "unknown"},
	}

	for _, tc := range tests {
		if string(tc.state) != tc.expected {
			t.Errorf("expected NodeState %q, got %q", tc.expected, string(tc.state))
		}
	}

}

// mockClusterService implements ClusterServiceServer for testing
type mockClusterService struct {
	platformv1.UnimplementedClusterServiceServer
}

// GetStatus implements the GetStatus RPC
func (m *mockClusterService) GetStatus(ctx context.Context, req *platformv1.GetClusterStatusRequest) (*platformv1.GetClusterStatusResponse, error) {
	now := timestamppb.Now()
	return &platformv1.GetClusterStatusResponse{
		Cluster: &platformv1.ClusterInfo{
			Id:            "cluster-test-123",
			Name:          "test-cluster",
			State:         platformv1.ClusterState_CLUSTER_STATE_HEALTHY,
			LeaderId:      "node-1",
			LeaderAddress: "198.51.100.1",
			TotalNodes:    3,
			HealthyNodes:  3,
			Term:          42,
		},
		LocalNode: &platformv1.ClusterNode{
			Id:            "node-1",
			Name:          "node-1",
			Address:       "198.51.100.1",
			Port:          7946,
			Role:          platformv1.NodeRole_NODE_ROLE_LEADER,
			State:         platformv1.NodeState_NODE_STATE_ACTIVE,
			Health:        platformv1.HealthStatus_HEALTH_STATUS_HEALTHY,
			LastHeartbeat: now,
		},
		Timestamp: now,
	}, nil
}

// ListNodes implements the ListNodes RPC
func (m *mockClusterService) ListNodes(ctx context.Context, req *platformv1.ListClusterNodesRequest) (*platformv1.ListClusterNodesResponse, error) {
	now := timestamppb.Now()
	return &platformv1.ListClusterNodesResponse{
		Nodes: []*platformv1.ClusterNode{
			{
				Id:            "node-1",
				Name:          "node-1",
				Address:       "198.51.100.1",
				Port:          7946,
				Role:          platformv1.NodeRole_NODE_ROLE_LEADER,
				State:         platformv1.NodeState_NODE_STATE_ACTIVE,
				Health:        platformv1.HealthStatus_HEALTH_STATUS_HEALTHY,
				JoinedAt:      timestamppb.New(time.Now().Add(-72 * time.Hour)),
				LastHeartbeat: now,
			},
			{
				Id:            "node-2",
				Name:          "node-2",
				Address:       "198.51.100.2",
				Port:          7946,
				Role:          platformv1.NodeRole_NODE_ROLE_FOLLOWER,
				State:         platformv1.NodeState_NODE_STATE_ACTIVE,
				Health:        platformv1.HealthStatus_HEALTH_STATUS_HEALTHY,
				JoinedAt:      timestamppb.New(time.Now().Add(-48 * time.Hour)),
				LastHeartbeat: now,
			},
			{
				Id:            "node-3",
				Name:          "node-3",
				Address:       "198.51.100.3",
				Port:          7946,
				Role:          platformv1.NodeRole_NODE_ROLE_FOLLOWER,
				State:         platformv1.NodeState_NODE_STATE_ACTIVE,
				Health:        platformv1.HealthStatus_HEALTH_STATUS_HEALTHY,
				JoinedAt:      timestamppb.New(time.Now().Add(-24 * time.Hour)),
				LastHeartbeat: now,
			},
		},
		Total: 3,
	}, nil
}

// startTestGRPCServer starts a gRPC server on a Unix socket for testing
func startTestGRPCServer(t *testing.T, socketPath string) (*grpc.Server, func()) {
	t.Helper()

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("failed to listen on Unix socket: %v", err)
	}

	server := grpc.NewServer()

	// Register the mock ClusterService
	platformv1.RegisterClusterServiceServer(server, &mockClusterService{})

	go func() {
		if err := server.Serve(listener); err != nil && err != grpc.ErrServerStopped {
			t.Logf("gRPC server error: %v", err)
		}
	}()

	// The listener is already bound: a dial queues in its backlog until
	// Serve accepts it, so no start-up wait is needed.
	cleanup := func() {
		server.GracefulStop()
		listener.Close()
	}

	return server, cleanup
}

// setupTestServer creates a test gRPC server for testing run* functions
func setupTestServer(t *testing.T) (string, *grpc.Server, func()) {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "test.sock")

	server, cleanup := startTestGRPCServer(t, socketPath)

	return socketPath, server, cleanup
}

// createTestFlags creates test flags with a working context
func createTestFlags(socketPath string, format cli.OutputFormat) *cli.CommonFlags {
	testCtx := &cli.Context{
		Name: "test",
		Type: cli.ContextTypeLocal,
		Local: &cli.LocalContext{
			SocketPath: socketPath,
		},
	}

	return &cli.CommonFlags{
		OutputFormat: format,
		NoColor:      true,
		GetConfig: func() (*cli.Config, error) {
			return cli.DefaultConfig(), nil
		},
		GetContext: func() (*cli.Context, error) {
			return testCtx, nil
		},
	}
}

// Test runStatus
func TestRunStatus_TableOutput(t *testing.T) {
	socketPath, _, cleanup := setupTestServer(t)
	defer cleanup()

	flags := createTestFlags(socketPath, cli.OutputFormatTable)

	err := runStatus(flags, false)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestRunStatus_JSONOutput(t *testing.T) {
	socketPath, _, cleanup := setupTestServer(t)
	defer cleanup()

	flags := createTestFlags(socketPath, cli.OutputFormatJSON)

	err := runStatus(flags, false)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestRunStatus_YAMLOutput(t *testing.T) {
	socketPath, _, cleanup := setupTestServer(t)
	defer cleanup()

	flags := createTestFlags(socketPath, cli.OutputFormatYAML)

	err := runStatus(flags, false)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestRunStatus_InvalidOutputFormat(t *testing.T) {
	socketPath, _, cleanup := setupTestServer(t)
	defer cleanup()

	flags := createTestFlags(socketPath, cli.OutputFormat("invalid"))

	err := runStatus(flags, false)
	if err == nil {
		t.Error("expected error for invalid output format")
	}
	if _, ok := err.(cli.ErrInvalidOutputFormat); !ok {
		t.Errorf("expected ErrInvalidOutputFormat, got %T", err)
	}
}

func TestRunStatus_ContextError(t *testing.T) {
	flags := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatTable,
		NoColor:      true,
		GetConfig: func() (*cli.Config, error) {
			return cli.DefaultConfig(), nil
		},
		GetContext: func() (*cli.Context, error) {
			return nil, cli.ErrContextNotFound{Context: "nonexistent"}
		},
	}

	err := runStatus(flags, false)
	if err == nil {
		t.Error("expected error for context failure")
	}
}

// Test runNodes
func TestRunNodes_TableOutput(t *testing.T) {
	socketPath, _, cleanup := setupTestServer(t)
	defer cleanup()

	flags := createTestFlags(socketPath, cli.OutputFormatTable)

	err := runNodes(flags)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestRunNodes_JSONOutput(t *testing.T) {
	socketPath, _, cleanup := setupTestServer(t)
	defer cleanup()

	flags := createTestFlags(socketPath, cli.OutputFormatJSON)

	err := runNodes(flags)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestRunNodes_YAMLOutput(t *testing.T) {
	socketPath, _, cleanup := setupTestServer(t)
	defer cleanup()

	flags := createTestFlags(socketPath, cli.OutputFormatYAML)

	err := runNodes(flags)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestRunNodes_InvalidOutputFormat(t *testing.T) {
	socketPath, _, cleanup := setupTestServer(t)
	defer cleanup()

	flags := createTestFlags(socketPath, cli.OutputFormat("invalid"))

	err := runNodes(flags)
	if err == nil {
		t.Error("expected error for invalid output format")
	}
	if _, ok := err.(cli.ErrInvalidOutputFormat); !ok {
		t.Errorf("expected ErrInvalidOutputFormat, got %T", err)
	}
}

func TestRunNodes_ContextError(t *testing.T) {
	flags := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatTable,
		NoColor:      true,
		GetConfig: func() (*cli.Config, error) {
			return cli.DefaultConfig(), nil
		},
		GetContext: func() (*cli.Context, error) {
			return nil, cli.ErrContextNotFound{Context: "nonexistent"}
		},
	}

	err := runNodes(flags)
	if err == nil {
		t.Error("expected error for context failure")
	}
}

// Test print functions with success and failure results
func TestPrintClusterStatus_Healthy(t *testing.T) {
	printer := cli.NewPrinter(cli.OutputFormatTable, true)
	status := &ClusterStatusSummary{
		ClusterID:    "cluster-123",
		NodeID:       "node-1",
		RaftState:    string(RaftStateLeader),
		LeaderID:     "node-1",
		LeaderAddr:   "198.51.100.1:7946",
		Term:         42,
		CommitIndex:  1234,
		AppliedIndex: 1234,
		LastContact:  "2025-01-15T10:30:00Z",
		NodeCount:    3,
		VoterCount:   3,
		Healthy:      true,
		Timestamp:    "2025-01-15T10:30:00Z",
	}

	err := printClusterStatus(printer, status)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestPrintClusterStatus_Unhealthy(t *testing.T) {
	printer := cli.NewPrinter(cli.OutputFormatTable, true)
	status := &ClusterStatusSummary{
		ClusterID:    "cluster-123",
		NodeID:       "node-2",
		RaftState:    string(RaftStateFollower),
		LeaderID:     "",
		LeaderAddr:   "",
		Term:         43,
		CommitIndex:  1234,
		AppliedIndex: 1230,
		LastContact:  "N/A",
		NodeCount:    2,
		VoterCount:   3,
		Healthy:      false,
		Timestamp:    "2025-01-15T10:30:00Z",
	}

	err := printClusterStatus(printer, status)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestPrintNodesTable_WithNodes(t *testing.T) {
	printer := cli.NewPrinter(cli.OutputFormatTable, true)
	response := &NodeListResponse{
		Nodes: []*NodeInfo{
			{
				NodeID:    "node-1",
				Address:   "198.51.100.1:7946",
				State:     string(NodeStateAlive),
				RaftState: string(RaftStateLeader),
				IsVoter:   true,
				IsLeader:  true,
				Uptime:    "3d5h",
			},
			{
				NodeID:    "node-2",
				Address:   "198.51.100.2:7946",
				State:     string(NodeStateAlive),
				RaftState: string(RaftStateFollower),
				IsVoter:   true,
				IsLeader:  false,
				Uptime:    "2d10h",
			},
		},
		TotalCount: 2,
		VoterCount: 2,
		LeaderID:   "node-1",
	}

	err := printNodesTable(printer, response)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestPrintNodesTable_EmptyCluster(t *testing.T) {
	printer := cli.NewPrinter(cli.OutputFormatTable, true)
	response := &NodeListResponse{
		Nodes:      []*NodeInfo{},
		TotalCount: 0,
		VoterCount: 0,
		LeaderID:   "",
	}

	err := printNodesTable(printer, response)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

func TestPrintNodesTable_NilNodes(t *testing.T) {
	printer := cli.NewPrinter(cli.OutputFormatTable, true)
	response := &NodeListResponse{
		Nodes:      nil,
		TotalCount: 0,
		VoterCount: 0,
		LeaderID:   "",
	}

	err := printNodesTable(printer, response)
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

// Test Status command through RunE
func TestStatusCommand_RunE(t *testing.T) {
	socketPath, _, cleanup := setupTestServer(t)
	defer cleanup()

	testCtx := &cli.Context{
		Name: "test",
		Type: cli.ContextTypeLocal,
		Local: &cli.LocalContext{
			SocketPath: socketPath,
		},
	}

	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
			NoColor:      true,
			GetConfig: func() (*cli.Config, error) {
				return cli.DefaultConfig(), nil
			},
			GetContext: func() (*cli.Context, error) {
				return testCtx, nil
			},
		}
	}

	cmd := NewStatusCommand(getFlags)

	err := cmd.RunE(cmd, []string{})
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

// Test Nodes command through RunE
func TestNodesCommand_RunE(t *testing.T) {
	socketPath, _, cleanup := setupTestServer(t)
	defer cleanup()

	testCtx := &cli.Context{
		Name: "test",
		Type: cli.ContextTypeLocal,
		Local: &cli.LocalContext{
			SocketPath: socketPath,
		},
	}

	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
			NoColor:      true,
			GetConfig: func() (*cli.Config, error) {
				return cli.DefaultConfig(), nil
			},
			GetContext: func() (*cli.Context, error) {
				return testCtx, nil
			},
		}
	}

	cmd := NewNodesCommand(getFlags)

	err := cmd.RunE(cmd, []string{})
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

// Test advertise address defaulting to listen address
