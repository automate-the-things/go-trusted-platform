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
	"errors"
	"testing"
)

func TestErrClusterStatusFailed_Error(t *testing.T) {
	cause := errors.New("unavailable")
	err := ErrClusterStatusFailed{Err: cause}
	expected := "failed to get cluster status: unavailable"
	if err.Error() != expected {
		t.Errorf("expected %q, got %q", expected, err.Error())
	}
}

func TestErrClusterStatusFailed_Unwrap(t *testing.T) {
	cause := errors.New("unavailable")
	err := ErrClusterStatusFailed{Err: cause}
	if !errors.Is(err, cause) {
		t.Error("expected Unwrap to return the underlying error")
	}
}

func TestErrClusterNodesFailed_Error(t *testing.T) {
	cause := errors.New("rpc error")
	err := ErrClusterNodesFailed{Err: cause}
	expected := "failed to list cluster nodes: rpc error"
	if err.Error() != expected {
		t.Errorf("expected %q, got %q", expected, err.Error())
	}
}

func TestErrClusterNodesFailed_Unwrap(t *testing.T) {
	cause := errors.New("rpc error")
	err := ErrClusterNodesFailed{Err: cause}
	if !errors.Is(err, cause) {
		t.Error("expected Unwrap to return the underlying error")
	}
}

func TestErrClusterNotBootstrapped_Error(t *testing.T) {
	err := ErrClusterNotBootstrapped{}
	expected := "cluster is not bootstrapped"
	if err.Error() != expected {
		t.Errorf("expected %q, got %q", expected, err.Error())
	}
}

func TestErrNodeNotInCluster_Error(t *testing.T) {
	err := ErrNodeNotInCluster{}
	expected := "node is not part of a cluster"
	if err.Error() != expected {
		t.Errorf("expected %q, got %q", expected, err.Error())
	}
}

func TestErrClusterClientNotInitialized_Error(t *testing.T) {
	err := ErrClusterClientNotInitialized{}
	expected := "cluster client not initialized"
	if err.Error() != expected {
		t.Errorf("expected %q, got %q", expected, err.Error())
	}
}
