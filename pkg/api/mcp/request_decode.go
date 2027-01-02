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

// exactNumberArgs names, per tool, the arguments whose JSON numbers must reach
// the tool as the caller wrote them, those inside a list or an object
// included. The default decoder rounds a number to a float64, so a fraction
// close enough to an integer becomes that integer before the tool can refuse
// it; for these tools it would name a keyslot, a PCR, a port or a lease time
// the caller did not.
var exactNumberArgs = map[string][]string{
	"attestation_device_verdicts_poll": {"wait_ms"},
	"ca_issue":                         {"valid_days", "max_path_len"},
	"ca_renew":                         {"extend_days"},
	"ca_revoke":                        {"reason"},
	"ca_sign_csr":                      {"valid_days"},
	"container_list":                   {"limit"},
	"container_stop":                   {"timeout"},
	"dns_add_record":                   {"ttl"},
	"gateway_ipam_pool_create":         {leaseSecondsArg},
	"gateway_ipam_pool_update":         {leaseSecondsArg},
	"gateway_lb_vip_add":               {"port", "backends"},
	"gateway_lb_vip_get":               {"port"},
	"gateway_lb_vip_remove":            {"port"},
	"gateway_lb_vip_set_backends":      {"port", "backends"},
	"gateway_perf_conntrack":           {"zone"},
	"gateway_perf_flows":               {"count"},
	"overlay_mac_forget":               {"vni"},
	"overlay_mac_list":                 {"vni"},
	"overlay_tunnel_list":              {"vni"},
	"overlay_tunnel_stats":             {"vni"},
	"overlay_vni_create":               {"vni", "vlan"},
	"overlay_vni_delete":               {"vni"},
	"platform_fido2_wait_device":       {"timeout_seconds"},
	"platform_luks_change_passphrase":  {"slot"},
	"platform_luks_remove_key":         {"slot"},
	"platform_luks_test_unlock":        {"slot"},
	"sdn_create_vlan":                  {"vlan_id"},
	"sdn_delete_vlan":                  {"vlan_id"},
	"vtpm_bundle_list":                 {"limit", "offset"},
	"vtpm_bundle_pcr_extend":           {"pcr_index"},
	"vtpm_bundle_pcr_read":             {"pcr_index"},
	"vtpm_bundle_quote":                {"pcrs"},
	"vtpm_bundle_seal":                 {"pcrs"},
	"vtpm_extend_pcr":                  {"pcr"},
	"vtpm_list":                        {"limit", "offset"},
	"vtpm_quote":                       {"pcrs"},
	"vtpm_read_pcr":                    {"pcr"},
	"vtpm_seal":                        {"pcrs"},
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
// form of raw, with the same values holding the number tokens raw carries.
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
		if value, sent := exactArgs[name]; sent {
			args[name] = value
		}
	}
	return nil
}
