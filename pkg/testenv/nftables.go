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

//go:build linux

// SPDX-License-Identifier: Apache-2.0

package testenv

import (
	"fmt"
	"os/exec"
	"strings"
)

// nftRun runs the nft command with args and returns its output. It is a
// variable so that a test can stand in for the host firewall.
var nftRun = func(args ...string) ([]byte, error) {
	return exec.Command("nft", args...).CombinedOutput()
}

// nftRuleChains are the "<table> <chain>" pairs of family ip that hold the
// rules addNFTRules adds.
var nftRuleChains = [][]string{
	{"nat", "postrouting"},
	{"filter", "forward"},
}

// nftRuleComment returns the comment expression that marks the rules of
// bridge. The closing quote keeps it from matching a longer bridge name.
func nftRuleComment(bridge string) string {
	return fmt.Sprintf("comment %q", "platformctl-testenv:"+bridge)
}

// addNFTRules adds nftables rules as a fallback for systems where iptables-legacy
// doesn't work properly (e.g., systems with nftables as the primary firewall).
// It first removes the rules an earlier call added for bridge, because nft adds
// a rule again even when the same rule is already there.
func addNFTRules(logTag, subnet, bridge string) {
	removeNFTRules(bridge)

	// Create the nat table and chains if they don't exist
	nftCmds := [][]string{
		{"add", "table", "ip", "nat"},
		{"add", "chain", "ip", "nat", "postrouting", "{", "type", "nat", "hook", "postrouting", "priority", "100", ";", "}"},
		{"add", "table", "ip", "filter"},
		{"add", "chain", "ip", "filter", "forward", "{", "type", "filter", "hook", "forward", "priority", "0", ";", "}"},
	}
	for _, args := range nftCmds {
		_, _ = nftRun(args...) // Ignore errors - tables/chains may already exist
	}

	// Add the MASQUERADE rule and the forward rules
	rules := []string{
		fmt.Sprintf("ip nat postrouting ip saddr %s oifname != %q masquerade", subnet, bridge),
		fmt.Sprintf("ip filter forward iifname %q accept", bridge),
		fmt.Sprintf("ip filter forward oifname %q ct state related,established accept", bridge),
	}
	for _, rule := range rules {
		if output, err := nftRun("add rule " + rule + " " + nftRuleComment(bridge)); err != nil {
			fmt.Printf("[%s] nft rule %q was not added: %v: %s\n", logTag, rule, err, string(output))
		}
	}

	// Show nftables rules for verification
	fmt.Printf("[%s] nftables nat rules:\n", logTag)
	if output, err := nftRun("list", "table", "ip", "nat"); err == nil {
		fmt.Printf("%s\n", string(output))
	}
}

// removeNFTRules deletes the rules addNFTRules added for bridge and no other
// rule. The tables and chains stay: other software may use them. A host
// without nft, or without the chains, has nothing to delete.
func removeNFTRules(bridge string) {
	comment := nftRuleComment(bridge)
	for _, chain := range nftRuleChains {
		output, err := nftRun("-a", "list", "chain", "ip", chain[0], chain[1])
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(output), "\n") {
			rule, handle, found := strings.Cut(line, " # handle ")
			if !found || !strings.HasSuffix(rule, comment) {
				continue
			}
			_, _ = nftRun("delete", "rule", "ip", chain[0], chain[1], "handle", strings.TrimSpace(handle))
		}
	}
}
