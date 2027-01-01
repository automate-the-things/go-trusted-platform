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
	"context"
	"errors"
	"math"
	"math/big"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const testDEKPath = "tenants/a/dek"

var errDEKBackendDown = errors.New("dek backend down")

// TestDEKTools checks each dek_* tool decodes its arguments into the
// provider call and answers the provider's result.
func TestDEKTools(t *testing.T) {
	t.Run("Create", func(t *testing.T) {
		svc := newMockServiceProvider()
		var captured *DEKCreateRequest
		svc.dekCreateFunc = func(_ context.Context, req *DEKCreateRequest) (interface{}, error) {
			captured = req
			return map[string]interface{}{"path": req.Path}, nil
		}
		result, err := executeKMSToolViaDispatch(t, newKMSToolTestRegistry(svc), "dek_create", map[string]interface{}{
			"path":            testDEKPath,
			"algorithm":       float64(3),
			"description":     "orders",
			"max_operations":  float64(1000),
			"max_bytes":       float64(4096),
			"warning_percent": float64(80),
			"tags":            map[string]interface{}{"team": "orders"},
		})
		require.NoError(t, err)
		require.NotNil(t, captured)
		assert.Equal(t, DEKCreateRequest{
			Path:           testDEKPath,
			Algorithm:      3,
			Description:    "orders",
			MaxOperations:  1000,
			MaxBytes:       4096,
			WarningPercent: 80,
			Tags:           map[string]string{"team": "orders"},
		}, *captured)
		assert.Equal(t, map[string]interface{}{"path": testDEKPath}, result)
	})

	t.Run("List", func(t *testing.T) {
		svc := newMockServiceProvider()
		var captured *DEKListRequest
		svc.dekListFunc = func(_ context.Context, req *DEKListRequest) (interface{}, error) {
			captured = req
			return map[string]interface{}{"next_cursor": "c2"}, nil
		}
		result, err := executeKMSToolViaDispatch(t, newKMSToolTestRegistry(svc), "dek_list", map[string]interface{}{
			"prefix": "tenants/", "recursive": true, "limit": float64(10), "cursor": "c1",
		})
		require.NoError(t, err)
		assert.Equal(t, DEKListRequest{Prefix: "tenants/", Recursive: true, Limit: 10, Cursor: "c1"}, *captured)
		assert.Equal(t, map[string]interface{}{"next_cursor": "c2"}, result)
	})

	t.Run("Get", func(t *testing.T) {
		svc := newMockServiceProvider()
		var got string
		svc.dekGetFunc = func(_ context.Context, path string) (interface{}, error) {
			got = path
			return map[string]interface{}{"path": path}, nil
		}
		_, err := executeKMSToolViaDispatch(t, newKMSToolTestRegistry(svc), "dek_get", map[string]interface{}{"path": testDEKPath})
		require.NoError(t, err)
		assert.Equal(t, testDEKPath, got)
	})

	t.Run("Status", func(t *testing.T) {
		svc := newMockServiceProvider()
		var got string
		svc.dekStatusFunc = func(_ context.Context, path string) (interface{}, error) {
			got = path
			return map[string]interface{}{"needs_rotation": true}, nil
		}
		result, err := executeKMSToolViaDispatch(t, newKMSToolTestRegistry(svc), "dek_status", map[string]interface{}{"path": testDEKPath})
		require.NoError(t, err)
		assert.Equal(t, testDEKPath, got)
		assert.Equal(t, map[string]interface{}{"needs_rotation": true}, result)
	})

	t.Run("Rotate", func(t *testing.T) {
		svc := newMockServiceProvider()
		var gotPath string
		var gotBackground bool
		svc.dekRotateFunc = func(_ context.Context, path string, background bool) (interface{}, error) {
			gotPath, gotBackground = path, background
			return map[string]interface{}{"new_version": float64(2)}, nil
		}
		_, err := executeKMSToolViaDispatch(t, newKMSToolTestRegistry(svc), "dek_rotate", map[string]interface{}{
			"path": testDEKPath, "background": true,
		})
		require.NoError(t, err)
		assert.Equal(t, testDEKPath, gotPath)
		assert.True(t, gotBackground)
	})

	t.Run("Delete", func(t *testing.T) {
		svc := newMockServiceProvider()
		var captured *DEKDeleteRequest
		svc.dekDeleteFunc = func(_ context.Context, req *DEKDeleteRequest) (interface{}, error) {
			captured = req
			return map[string]interface{}{"success": true}, nil
		}
		_, err := executeKMSToolViaDispatch(t, newKMSToolTestRegistry(svc), "dek_delete", map[string]interface{}{
			"path": testDEKPath, "force": true, "migrate_to": "tenants/a/dek2",
		})
		require.NoError(t, err)
		assert.Equal(t, DEKDeleteRequest{Path: testDEKPath, Force: true, MigrateTo: "tenants/a/dek2"}, *captured)
	})
}

// TestDEKToolsErrors checks a missing path is refused before the provider
// runs and a provider failure reaches the caller.
// numberArgument is one number argument of a tool, for checkNumberArgument.
type numberArgument struct {
	tool string
	name string
	// others are the other arguments the tool needs.
	others map[string]interface{}
	// set puts the argument into the call; nil sets it by its name.
	set func(args map[string]interface{}, value interface{})
	// top is the largest value the argument's field holds.
	top uint64
	// missing is what the service gets without the argument, and missingErr
	// the refusal of a tool that requires it.
	missing    uint64
	missingErr error
	// registry builds the tools on a service that reports the value it got.
	registry func(got func(uint64)) *ToolRegistry
}

// checkNumberArgument checks that the service gets a number the argument's
// field holds as it is, and is not called with any other.
func checkNumberArgument(t *testing.T, arg numberArgument) {
	t.Helper()

	call := func(value interface{}) ([]uint64, error) {
		var got []uint64
		registry := arg.registry(func(v uint64) { got = append(got, v) })
		args := map[string]interface{}{}
		for key, other := range arg.others {
			args[key] = other
		}
		switch {
		case value == nil:
		case arg.set != nil:
			arg.set(args, value)
		default:
			args[arg.name] = value
		}
		_, err := registry.ExecuteTool(context.Background(), arg.tool, args)
		return got, err
	}

	aboveTop := new(big.Int).Add(new(big.Int).SetUint64(arg.top), big.NewInt(1)).String()
	for name, value := range map[string]interface{}{
		"negative":        float64(-1),
		"negative string": "-1",
		"fraction":        1.5,
		"above the field": aboveTop,
		"far too large":   1e20,
		"not a number":    "many",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := call(value)
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Contains(t, err.Error(), arg.name)
			assert.Empty(t, got, "the service was called")
		})
	}

	for name, value := range map[string]interface{}{
		"number":         float64(7),
		"decimal string": "7",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := call(value)
			require.NoError(t, err)
			assert.Equal(t, []uint64{7}, got)
		})
	}

	t.Run("largest", func(t *testing.T) {
		got, err := call(strconv.FormatUint(arg.top, 10))
		require.NoError(t, err)
		assert.Equal(t, []uint64{arg.top}, got)
	})

	t.Run("missing", func(t *testing.T) {
		got, err := call(nil)
		if arg.missingErr != nil {
			require.ErrorIs(t, err, arg.missingErr)
			assert.Empty(t, got, "the service was called")
			return
		}
		require.NoError(t, err)
		assert.Equal(t, []uint64{arg.missing}, got)
	})
}

// TestDEKToolNumberArguments checks that dek_create and dek_list refuse a
// number their field does not hold before the service is called.
func TestDEKToolNumberArguments(t *testing.T) {
	create := func(field func(*DEKCreateRequest) uint64) func(func(uint64)) *ToolRegistry {
		return func(got func(uint64)) *ToolRegistry {
			svc := newMockServiceProvider()
			svc.dekCreateFunc = func(_ context.Context, req *DEKCreateRequest) (interface{}, error) {
				got(field(req))
				return map[string]interface{}{}, nil
			}
			return newKMSToolTestRegistry(svc)
		}
	}
	list := func(got func(uint64)) *ToolRegistry {
		svc := newMockServiceProvider()
		svc.dekListFunc = func(_ context.Context, req *DEKListRequest) (interface{}, error) {
			got(uint64(req.Limit))
			return map[string]interface{}{}, nil
		}
		return newKMSToolTestRegistry(svc)
	}
	path := map[string]interface{}{"path": testDEKPath}

	for _, arg := range []numberArgument{
		{tool: "dek_create", name: "algorithm", others: path, top: math.MaxInt32,
			registry: create(func(req *DEKCreateRequest) uint64 { return uint64(req.Algorithm) })},
		{tool: "dek_create", name: "max_operations", others: path, top: math.MaxUint64,
			registry: create(func(req *DEKCreateRequest) uint64 { return req.MaxOperations })},
		{tool: "dek_create", name: "max_bytes", others: path, top: math.MaxUint64,
			registry: create(func(req *DEKCreateRequest) uint64 { return req.MaxBytes })},
		{tool: "dek_create", name: "warning_percent", others: path, top: math.MaxInt32,
			registry: create(func(req *DEKCreateRequest) uint64 { return uint64(req.WarningPercent) })},
		{tool: "dek_list", name: "limit", top: math.MaxInt32, registry: list},
	} {
		t.Run(arg.tool+" "+arg.name, func(t *testing.T) { checkNumberArgument(t, arg) })
	}
}

func TestDEKToolsErrors(t *testing.T) {
	for _, tool := range []string{"dek_create", "dek_get", "dek_status", "dek_rotate", "dek_delete"} {
		t.Run(tool+" without path", func(t *testing.T) {
			svc := newMockServiceProvider()
			ran := false
			svc.dekCreateFunc = func(context.Context, *DEKCreateRequest) (interface{}, error) { ran = true; return nil, nil }
			svc.dekGetFunc = func(context.Context, string) (interface{}, error) { ran = true; return nil, nil }
			svc.dekStatusFunc = func(context.Context, string) (interface{}, error) { ran = true; return nil, nil }
			svc.dekRotateFunc = func(context.Context, string, bool) (interface{}, error) { ran = true; return nil, nil }
			svc.dekDeleteFunc = func(context.Context, *DEKDeleteRequest) (interface{}, error) { ran = true; return nil, nil }

			_, err := executeKMSToolViaDispatch(t, newKMSToolTestRegistry(svc), tool, map[string]interface{}{})
			assert.ErrorIs(t, err, ErrDEKPathRequired)
			assert.False(t, ran, "provider must not run without a path")
		})
	}

	failing := newMockServiceProvider()
	failing.dekCreateFunc = func(context.Context, *DEKCreateRequest) (interface{}, error) { return nil, errDEKBackendDown }
	failing.dekListFunc = func(context.Context, *DEKListRequest) (interface{}, error) { return nil, errDEKBackendDown }
	failing.dekGetFunc = func(context.Context, string) (interface{}, error) { return nil, errDEKBackendDown }
	failing.dekStatusFunc = func(context.Context, string) (interface{}, error) { return nil, errDEKBackendDown }
	failing.dekRotateFunc = func(context.Context, string, bool) (interface{}, error) { return nil, errDEKBackendDown }
	failing.dekDeleteFunc = func(context.Context, *DEKDeleteRequest) (interface{}, error) { return nil, errDEKBackendDown }
	registry := newKMSToolTestRegistry(failing)
	for _, tool := range []string{"dek_create", "dek_list", "dek_get", "dek_status", "dek_rotate", "dek_delete"} {
		t.Run(tool+" provider failure", func(t *testing.T) {
			_, err := executeKMSToolViaDispatch(t, registry, tool, map[string]interface{}{"path": testDEKPath})
			assert.ErrorIs(t, err, errDEKBackendDown)
		})
	}
}
