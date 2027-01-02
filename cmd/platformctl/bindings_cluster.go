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

package main

import (
	"log/slog"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// ClusterBinding exposes cluster service methods to the Wails frontend.
type ClusterBinding struct {
	logger *slog.Logger
	conn   *ConnectionBinding
}

// NewClusterBinding creates a new ClusterBinding.
func NewClusterBinding(logger *slog.Logger, conn *ConnectionBinding) *ClusterBinding {
	return &ClusterBinding{logger: logger, conn: conn}
}

// getClient returns the current platform client or an error.
func (b *ClusterBinding) getClient() (platform.Client, error) {
	cl, err := b.conn.loadClient()
	if err != nil {
		return nil, err
	}
	return *cl, nil
}

// GetStatus returns the current cluster status including leader and health.
func (b *ClusterBinding) GetStatus() (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Cluster().GetStatus(b.conn.ctx, &platformv1.GetClusterStatusRequest{})
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}

// ListNodes returns all nodes in the cluster with their status.
func (b *ClusterBinding) ListNodes() (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Cluster().ListNodes(b.conn.ctx, &platformv1.ListClusterNodesRequest{})
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}
