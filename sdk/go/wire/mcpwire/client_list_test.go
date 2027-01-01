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

package mcpwire

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The tests of this file check how the replies of the tool and resource lists are
// decoded, and that a malformed reply is refused.

func TestClient_ListToolsInvalidFormat(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req JSONRPCRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		resp := JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  "not a map",
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	config := &ClientConfig{
		ServerAddr: server.URL,
		Timeout:    5 * time.Second,
		MaxRetries: 1,
	}

	client, _ := NewClient(config)
	defer client.Close()

	_, err := client.ListTools(context.Background())
	if err == nil {
		t.Error("expected error for invalid format")
	}
}

func TestClient_ListToolsMissingTools(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req JSONRPCRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		resp := JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]interface{}{},
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	config := &ClientConfig{
		ServerAddr: server.URL,
		Timeout:    5 * time.Second,
		MaxRetries: 1,
	}

	client, _ := NewClient(config)
	defer client.Close()

	_, err := client.ListTools(context.Background())
	if err == nil {
		t.Error("expected error for missing tools field")
	}
}

func TestClient_ListResourcesInvalidFormat(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req JSONRPCRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		resp := JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  "not a map",
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	config := &ClientConfig{
		ServerAddr: server.URL,
		Timeout:    5 * time.Second,
		MaxRetries: 1,
	}

	client, _ := NewClient(config)
	defer client.Close()

	_, err := client.ListResources(context.Background())
	if err == nil {
		t.Error("expected error for invalid format")
	}
}

func TestClient_ListResourcesMissingResources(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req JSONRPCRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		resp := JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]interface{}{},
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	config := &ClientConfig{
		ServerAddr: server.URL,
		Timeout:    5 * time.Second,
		MaxRetries: 1,
	}

	client, _ := NewClient(config)
	defer client.Close()

	_, err := client.ListResources(context.Background())
	if err == nil {
		t.Error("expected error for missing resources field")
	}
}

func TestMapToStructSlice(t *testing.T) {
	type Item struct {
		Name  string `json:"name"`
		Value int    `json:"value"`
	}

	input := []interface{}{
		map[string]interface{}{"name": "item1", "value": 1},
		map[string]interface{}{"name": "item2", "value": 2},
	}

	var result []Item
	err := mapToStruct(input, &result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result) != 2 {
		t.Errorf("expected 2 items, got %d", len(result))
	}
	if result[0].Name != "item1" {
		t.Errorf("expected name 'item1', got %s", result[0].Name)
	}
}

// TestListResourcesInvalidResponse tests ListResources with invalid response format
func TestListResourcesInvalidResponse(t *testing.T) {
	// Create server that returns non-map response
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      1,
			"result":  "not_a_map", // Invalid - should be a map
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	client, err := NewClient(&ClientConfig{ServerAddr: server.URL})
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	_, err = client.ListResources(context.Background())
	if err == nil {
		t.Error("expected error for invalid response format")
	}
}

// TestListResourcesMissingResources tests ListResources with missing resources field
func TestListResourcesMissingResources(t *testing.T) {
	// Create server that returns map without resources field
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      1,
			"result":  map[string]interface{}{"other": "data"}, // Missing resources field
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	client, err := NewClient(&ClientConfig{ServerAddr: server.URL})
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	_, err = client.ListResources(context.Background())
	if err == nil {
		t.Error("expected error for missing resources field")
	}
}
