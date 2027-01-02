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
	"bytes"
	"encoding/json"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// exactNumberArgs names, per tool, the arguments whose JSON number must reach
// the tool as the caller wrote it. The default decoder rounds a number to a
// float64, so a fraction close enough to an integer becomes that integer
// before the tool can refuse it; for these tools it would name a keyslot or a
// lease time the caller did not.
var exactNumberArgs = map[string][]string{
	"platform_luks_remove_key":        {"slot"},
	"platform_luks_test_unlock":       {"slot"},
	"platform_luks_change_passphrase": {"slot"},
	"gateway_ipam_pool_create":        {leaseSecondsArg},
	"gateway_ipam_pool_update":        {leaseSecondsArg},
}

// wireRequest is a JSON-RPC request whose params are not decoded yet.
type wireRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

// decodeRequest reads one JSON-RPC request from dec. Numbers in the params
// are float64, except the exactNumberArgs of the tool called, which are
// json.Number. Both transports read their requests through it.
func decodeRequest(dec *json.Decoder) (*mcpwire.JSONRPCRequest, error) {
	var wire wireRequest
	if err := dec.Decode(&wire); err != nil {
		return nil, err
	}
	req := &mcpwire.JSONRPCRequest{JSONRPC: wire.JSONRPC, ID: wire.ID, Method: wire.Method}
	if len(wire.Params) == 0 {
		return req, nil
	}
	if err := json.Unmarshal(wire.Params, &req.Params); err != nil {
		return nil, err
	}
	if err := restoreExactNumbers(wire.Params, req.Params); err != nil {
		return nil, err
	}
	return req, nil
}

// decodeRequestLine reads the one JSON-RPC request a stdio line holds. Data
// after the request makes the line invalid.
func decodeRequestLine(line []byte) (*mcpwire.JSONRPCRequest, error) {
	var whole json.RawMessage
	if err := json.Unmarshal(line, &whole); err != nil {
		return nil, err
	}
	return decodeRequest(json.NewDecoder(bytes.NewReader(whole)))
}

// restoreExactNumbers replaces the exactNumberArgs in params, the decoded
// form of raw, with the number tokens raw carries.
func restoreExactNumbers(raw json.RawMessage, params interface{}) error {
	call, ok := params.(map[string]interface{})
	if !ok {
		return nil
	}
	tool, _ := call["name"].(string)
	names := exactNumberArgs[tool]
	args, ok := call["arguments"].(map[string]interface{})
	if !ok || len(names) == 0 {
		return nil
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var exact map[string]interface{}
	if err := dec.Decode(&exact); err != nil {
		return err
	}
	exactArgs, _ := exact["arguments"].(map[string]interface{})
	for _, name := range names {
		if number, isNumber := exactArgs[name].(json.Number); isNumber {
			args[name] = number
		}
	}
	return nil
}
