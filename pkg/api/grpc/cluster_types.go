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

package grpc

import "context"

// ClusterService reads the state and the membership of the cluster.
// This interface is implemented by cluster service providers and used by the gRPC service.
type ClusterService interface {
	// GetStatus returns the current cluster status including leader and health.
	GetStatus(ctx context.Context, req *ClusterGetStatusRequest) (*ClusterGetStatusResponse, error)

	// ListNodes returns all nodes in the cluster with their status.
	ListNodes(ctx context.Context, req *ClusterListNodesRequest) (*ClusterListNodesResponse, error)
}

// =============================================================================
// Cluster State and Role Types
// =============================================================================

// ClusterStateType represents the state of the cluster.
type ClusterStateType int32

const (
	ClusterStateUnspecified  ClusterStateType = 0
	ClusterStateInitializing ClusterStateType = 1
	ClusterStateHealthy      ClusterStateType = 2
	ClusterStateDegraded     ClusterStateType = 3
	ClusterStateUnavailable  ClusterStateType = 4
	ClusterStatePartitioned  ClusterStateType = 5
)

// NodeRoleType represents the role of a node in the cluster.
type NodeRoleType int32

const (
	NodeRoleUnspecified NodeRoleType = 0
	NodeRoleLeader      NodeRoleType = 1
	NodeRoleFollower    NodeRoleType = 2
	NodeRoleCandidate   NodeRoleType = 3
	NodeRoleObserver    NodeRoleType = 4
)

// NodeStateType represents the state of a node in the cluster.
type NodeStateType int32

const (
	NodeStateUnspecified NodeStateType = 0
	NodeStateJoining     NodeStateType = 1
	NodeStateActive      NodeStateType = 2
	NodeStateLeaving     NodeStateType = 3
	NodeStateLeft        NodeStateType = 4
	NodeStateFailed      NodeStateType = 5
	NodeStateUnreachable NodeStateType = 6
)

// HealthStatusType represents the health status of a node.
type HealthStatusType int32

const (
	HealthStatusUnspecified HealthStatusType = 0
	HealthStatusHealthy     HealthStatusType = 1
	HealthStatusDegraded    HealthStatusType = 2
	HealthStatusUnhealthy   HealthStatusType = 3
)

// =============================================================================
// Cluster Node Types
// =============================================================================

// ClusterNodeInfo represents a node in the cluster.
type ClusterNodeInfo struct {
	ID            string
	Name          string
	Address       string
	Port          uint32
	Role          NodeRoleType
	State         NodeStateType
	Health        HealthStatusType
	Version       string
	JoinedAt      int64
	LastHeartbeat int64
	Labels        map[string]string
	Metadata      map[string]string
}

// ClusterInfoData contains comprehensive cluster information.
type ClusterInfoData struct {
	ID            string
	Name          string
	State         ClusterStateType
	LeaderID      string
	LeaderAddress string
	TotalNodes    uint32
	HealthyNodes  uint32
	Term          uint64
	CreatedAt     int64
	LastElection  int64
	Metadata      map[string]string
}

// =============================================================================
// GetStatus Request/Response Types
// =============================================================================

// ClusterGetStatusRequest represents a cluster status request.
type ClusterGetStatusRequest struct {
	IncludeNodes bool
}

// ClusterGetStatusResponse represents a cluster status response.
type ClusterGetStatusResponse struct {
	Cluster   *ClusterInfoData
	LocalNode *ClusterNodeInfo
	Nodes     []*ClusterNodeInfo
	Timestamp int64
}

// =============================================================================
// ListNodes Request/Response Types
// =============================================================================

// ClusterListNodesRequest represents a list nodes request.
type ClusterListNodesRequest struct {
	Roles       []NodeRoleType
	States      []NodeStateType
	MatchLabels map[string]string
	Page        uint32
	PageSize    uint32
	SortBy      string
	Ascending   bool
}

// ClusterListNodesResponse represents a list nodes response.
type ClusterListNodesResponse struct {
	Nodes      []*ClusterNodeInfo
	Total      uint32
	Page       uint32
	PageSize   uint32
	TotalPages uint32
	TotalItems uint64
}

// =============================================================================
// Cluster Error Types
// =============================================================================

// ErrNilClusterService is returned when the cluster service is nil.
type ErrNilClusterService struct{}

func (e ErrNilClusterService) Error() string {
	return "cluster service is nil"
}

// ErrClusterServiceUnavailable is returned when no cluster coordinator is
// wired behind the service, so no cluster operation can run on this node.
type ErrClusterServiceUnavailable struct{}

func (e ErrClusterServiceUnavailable) Error() string {
	return "cluster service not configured"
}

// ErrUnsupportedNodeSortField is returned when a list request sorts by a
// field the node listing does not support.
type ErrUnsupportedNodeSortField struct {
	Field string
}

func (e ErrUnsupportedNodeSortField) Error() string {
	return "unsupported node sort field: " + e.Field
}

// ErrClusterNotInitialized is returned when the cluster is not initialized.
type ErrClusterNotInitialized struct{}

func (e ErrClusterNotInitialized) Error() string {
	return "cluster is not initialized"
}

// ErrClusterOperationFailed is returned when a cluster operation fails.
type ErrClusterOperationFailed struct {
	Operation string
	Reason    string
}

func (e ErrClusterOperationFailed) Error() string {
	return "cluster operation " + e.Operation + " failed: " + e.Reason
}
