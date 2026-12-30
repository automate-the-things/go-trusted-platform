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

package ovs

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClientGetOpenVSwitchUUIDEdgeCases tests edge cases in getOpenVSwitchUUID
func TestClientGetOpenVSwitchUUIDEdgeCases(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("getOpenVSwitchUUID returns UUID", func(t *testing.T) {
		uuid, err := client.getOpenVSwitchUUID(ctx)
		require.NoError(t, err)
		assert.NotEmpty(t, uuid)
	})

	t.Run("getOpenVSwitchUUID when not connected", func(t *testing.T) {
		disconnectedClient, err := NewClient(filepath.Join(tmpDir, "nonexistent.sock"))
		require.NoError(t, err)

		_, err = disconnectedClient.getOpenVSwitchUUID(ctx)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})
}

// TestClientSelectEdgeCases tests edge cases in Select
func TestClientSelectEdgeCases(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("select with empty result", func(t *testing.T) {
		// Select from table that exists but has no rows
		rows, err := client.Select(ctx, "Bridge", []Condition{NewCondition("name", "==", "nonexistent")}, nil)
		require.NoError(t, err)
		assert.Empty(t, rows)
	})

	t.Run("select handles transaction with no results", func(t *testing.T) {
		// Create operation that returns empty result
		op := NewSelectOperation("Bridge", []Condition{NewCondition("name", "==", "fake-bridge-xyz")}, nil)
		results, err := client.Transact(ctx, op)
		require.NoError(t, err)

		if len(results) > 0 {
			assert.Empty(t, results[0].Rows)
		}
	})
}

// TestClientTransactEdgeCases tests edge cases in Transact
func TestClientTransactEdgeCases(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("transact with multiple operations", func(t *testing.T) {
		// Create multiple valid operations
		op1 := NewSelectOperation("Bridge", nil, []string{"name"})
		op2 := NewSelectOperation("Port", nil, []string{"name"})

		results, err := client.Transact(ctx, op1, op2)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(results), 2)
	})

	t.Run("transact validates all operation errors", func(t *testing.T) {
		// This will cause an error at the server
		op := NewSelectOperation("InvalidTable", nil, nil)
		_, err := client.Transact(ctx, op)
		require.Error(t, err)
	})
}

// TestClientListDatabasesEdgeCases tests edge cases in ListDatabases
func TestClientListDatabasesEdgeCases(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("ListDatabases returns expected databases", func(t *testing.T) {
		dbs, err := client.ListDatabases(ctx)
		require.NoError(t, err)
		assert.NotEmpty(t, dbs)
		assert.Contains(t, dbs, DefaultDatabase)
	})
}

// TestClientGetSchemaEdgeCases tests edge cases in GetSchema
func TestClientGetSchemaEdgeCases(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("GetSchema validates result structure", func(t *testing.T) {
		schema, err := client.GetSchema(ctx)
		require.NoError(t, err)
		assert.NotNil(t, schema)
		assert.NotEmpty(t, schema.Name)
		assert.NotNil(t, schema.Tables)
	})
}

// TestClientEchoEdgeCases tests edge cases in Echo
func TestClientEchoEdgeCases(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("Echo with nil data", func(t *testing.T) {
		result, err := client.Echo(ctx, nil)
		require.NoError(t, err)
		assert.Nil(t, result)
	})

	t.Run("Echo with complex data types", func(t *testing.T) {
		testData := []interface{}{
			"string",
			float64(123.456),
			true,
			false,
			nil,
			[]interface{}{"nested", "array"},
			map[string]interface{}{"key": "value"},
		}

		result, err := client.Echo(ctx, testData)
		require.NoError(t, err)
		assert.Equal(t, len(testData), len(result))
	})
}

// TestClientResponseHandling tests response handling edge cases
func TestClientResponseHandling(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("concurrent requests don't interfere", func(t *testing.T) {
		done := make(chan bool, 10)

		for i := 0; i < 10; i++ {
			go func(id int) {
				data := []interface{}{float64(id)}
				result, err := client.Echo(ctx, data)
				assert.NoError(t, err)
				if err == nil {
					assert.Equal(t, data, result)
				}
				done <- true
			}(i)
		}

		for i := 0; i < 10; i++ {
			<-done
		}
	})
}

// TestJSONRPCResponseError tests error response handling
func TestJSONRPCResponseError(t *testing.T) {
	t.Run("response with error is handled", func(t *testing.T) {
		// This tests the error path in the call method
		// The mock server can return errors for invalid operations
		tmpDir := shortSocketDir(t)
		socketPath := filepath.Join(tmpDir, "db.sock")

		server, err := newMockOVSDBServer(t, socketPath)
		require.NoError(t, err)
		defer func() {
			if err := server.Close(); err != nil {
				t.Logf("cleanup: %v", err)
			}
		}()
		server.Start()

		client, err := NewClient(socketPath)
		require.NoError(t, err)
		defer func() {
			if err := client.Close(); err != nil {
				t.Logf("cleanup: %v", err)
			}
		}()

		ctx := context.Background()
		err = client.Connect(ctx)
		require.NoError(t, err)

		// Try an operation that will fail
		_, err = client.Transact(ctx, NewSelectOperation("NonExistentTable", nil, nil))
		require.Error(t, err)
	})
}

// TestSelectNoResults tests Select with no results
func TestSelectNoResults(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("select returns empty rows", func(t *testing.T) {
		rows, err := client.Select(ctx, "Bridge", []Condition{NewCondition("name", "==", "does-not-exist-xyz-123")}, nil)
		require.NoError(t, err)
		assert.Empty(t, rows)
	})
}

// TestGetOpenVSwitchUUIDBranches tests different branches
func TestGetOpenVSwitchUUIDBranches(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("getOpenVSwitchUUID returns valid UUID", func(t *testing.T) {
		uuid, err := client.getOpenVSwitchUUID(ctx)
		require.NoError(t, err)
		assert.NotEmpty(t, uuid)
		// Verify it's a valid format
		assert.Contains(t, uuid, "-")
	})
}

// TestTransactMultiOps tests Transact with multiple operations
func TestTransactMultiOps(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("transact with three operations", func(t *testing.T) {
		op1 := NewSelectOperation("Bridge", nil, nil)
		op2 := NewSelectOperation("Port", nil, nil)
		op3 := NewSelectOperation("Interface", nil, nil)

		results, err := client.Transact(ctx, op1, op2, op3)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(results), 3)
	})
}

// TestGetOpenVSwitchUUIDErrorPaths tests error paths in getOpenVSwitchUUID
func TestGetOpenVSwitchUUIDErrorPaths(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("getOpenVSwitchUUID parses UUID from array format", func(t *testing.T) {
		uuid, err := client.getOpenVSwitchUUID(ctx)
		require.NoError(t, err)
		assert.NotEmpty(t, uuid)

		// Should be a valid UUID format
		assert.Len(t, uuid, 36) // Standard UUID length with dashes
	})

	t.Run("getOpenVSwitchUUID fails when server is down", func(t *testing.T) {
		// Close the server so lazy connect cannot re-establish
		server.Close()
		// Disconnect the client
		err := client.Disconnect()
		require.NoError(t, err)
		// Now the lazy connect in call() will fail because the server socket is gone
		_, err = client.getOpenVSwitchUUID(ctx)
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})
}

// TestListDatabasesUnmarshalPath tests the unmarshal path
func TestListDatabasesUnmarshalPath(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("ListDatabases successfully unmarshals result", func(t *testing.T) {
		dbs, err := client.ListDatabases(ctx)
		require.NoError(t, err)
		assert.NotEmpty(t, dbs)
		assert.Contains(t, dbs, DefaultDatabase)
	})
}

// TestGetSchemaUnmarshalPath tests the unmarshal path
func TestGetSchemaUnmarshalPath(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("GetSchema successfully unmarshals result", func(t *testing.T) {
		schema, err := client.GetSchema(ctx)
		require.NoError(t, err)
		assert.NotNil(t, schema)
		assert.Equal(t, DefaultDatabase, schema.Name)
		assert.NotNil(t, schema.Tables)
	})
}

// TestEchoUnmarshalPath tests the unmarshal path
func TestEchoUnmarshalPath(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("Echo successfully unmarshals result", func(t *testing.T) {
		data := []interface{}{"test", float64(123), true}
		result, err := client.Echo(ctx, data)
		require.NoError(t, err)
		assert.Equal(t, data, result)
	})
}

// TestSelectEmptyResult tests Select returning empty result
func TestSelectEmptyResult(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("Select with condition that matches nothing", func(t *testing.T) {
		rows, err := client.Select(ctx, "Bridge",
			[]Condition{NewCondition("name", "==", "nonexistent-bridge-xyz-999")},
			nil)
		require.NoError(t, err)
		assert.Empty(t, rows)
	})

	t.Run("Select all from empty table", func(t *testing.T) {
		rows, err := client.Select(ctx, "Port", nil, []string{"name"})
		require.NoError(t, err)
		// When a table is empty, the Rows field with omitempty tag is excluded from JSON,
		// and unmarshals as nil. Both nil and empty slice are valid for empty results.
		assert.Empty(t, rows) // Works for both nil and empty slice
	})
}
