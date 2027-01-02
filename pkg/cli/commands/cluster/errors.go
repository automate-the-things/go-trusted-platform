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

// Package cluster provides the CLI commands that read the cluster: its status
// and its nodes.
package cluster

import "fmt"

// ErrClusterStatusFailed is returned when getting cluster status fails
type ErrClusterStatusFailed struct {
	Err error
}

func (e ErrClusterStatusFailed) Error() string {
	return fmt.Sprintf("failed to get cluster status: %v", e.Err)
}

func (e ErrClusterStatusFailed) Unwrap() error {
	return e.Err
}

// ErrClusterNodesFailed is returned when listing cluster nodes fails
type ErrClusterNodesFailed struct {
	Err error
}

func (e ErrClusterNodesFailed) Error() string {
	return fmt.Sprintf("failed to list cluster nodes: %v", e.Err)
}

func (e ErrClusterNodesFailed) Unwrap() error {
	return e.Err
}

// ErrClusterNotBootstrapped is returned when cluster operations are attempted before bootstrap
type ErrClusterNotBootstrapped struct{}

func (e ErrClusterNotBootstrapped) Error() string {
	return "cluster is not bootstrapped"
}

// ErrNodeNotInCluster is returned when the node is not part of a cluster
type ErrNodeNotInCluster struct{}

func (e ErrNodeNotInCluster) Error() string {
	return "node is not part of a cluster"
}

// ErrClusterClientNotInitialized is returned when cluster client is not initialized
type ErrClusterClientNotInitialized struct{}

func (e ErrClusterClientNotInitialized) Error() string {
	return "cluster client not initialized"
}
