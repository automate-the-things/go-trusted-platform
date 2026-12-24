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
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeNFT stands in for the nft command: it keeps the rules of each chain
// with their handles, and answers add, list and delete as nft does.
type fakeNFT struct {
	next  int
	rules map[string]map[int]string // "nat postrouting" -> handle -> rule
}

// swapNFT replaces the nft command for the test.
func swapNFT(t *testing.T) *fakeNFT {
	t.Helper()
	fake := &fakeNFT{rules: map[string]map[int]string{
		"nat postrouting": {},
		"filter forward":  {},
	}}
	orig := nftRun
	nftRun = fake.run
	t.Cleanup(func() { nftRun = orig })
	return fake
}

func (f *fakeNFT) add(chain, rule string) {
	f.next++
	f.rules[chain][f.next] = rule
}

func (f *fakeNFT) run(args ...string) ([]byte, error) {
	words := strings.Fields(strings.Join(args, " "))
	line := strings.Join(words, " ")
	switch {
	case strings.HasPrefix(line, "add table "), strings.HasPrefix(line, "add chain "), strings.HasPrefix(line, "list table "):
		return nil, nil
	case strings.HasPrefix(line, "add rule ip ") && len(words) > 5:
		f.add(words[3]+" "+words[4], strings.Join(words[5:], " "))
		return nil, nil
	case strings.HasPrefix(line, "-a list chain ip ") && len(words) == 6:
		var out strings.Builder
		fmt.Fprintf(&out, "table ip %s { # handle 1\n\tchain %s { # handle 1\n", words[4], words[5])
		for handle, rule := range f.rules[words[4]+" "+words[5]] {
			fmt.Fprintf(&out, "\t\t%s # handle %d\n", rule, handle)
		}
		out.WriteString("\t}\n}\n")
		return []byte(out.String()), nil
	case strings.HasPrefix(line, "delete rule ip ") && len(words) == 7 && words[5] == "handle":
		chain := f.rules[words[3]+" "+words[4]]
		handle, err := strconv.Atoi(words[6])
		if err != nil {
			return nil, err
		}
		if _, ok := chain[handle]; !ok {
			return nil, errors.New("no such rule")
		}
		delete(chain, handle)
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected nft command: %s", line)
}

// all returns the rules of every chain.
func (f *fakeNFT) all() []string {
	var rules []string
	for _, chain := range f.rules {
		for _, rule := range chain {
			rules = append(rules, rule)
		}
	}
	return rules
}

// nftTestConfig describes a network whose links do not exist on the host.
func nftTestConfig(t *testing.T) *NetworkConfig {
	t.Helper()
	_, subnet, err := net.ParseCIDR("198.51.100.0/24")
	require.NoError(t, err)
	cfg := DefaultNetworkConfig()
	cfg.BridgeName = "tpnftnone0"
	cfg.ServerTapName = "tpnftnone1"
	cfg.ClientTapName = "tpnftnone2"
	cfg.Subnet = subnet
	return cfg
}

func TestNFTRules_CleanupRemovesOnlyItsOwn(t *testing.T) {
	cleanups := map[string]func(cfg *NetworkConfig) error{
		"network cleanup": func(cfg *NetworkConfig) error {
			return (&LinuxIsolatedNetwork{config: cfg, iptablesCmd: "true"}).Cleanup()
		},
		"rules only": func(cfg *NetworkConfig) error {
			removeNFTRules(cfg.BridgeName)
			return nil
		},
	}
	for name, cleanup := range cleanups {
		t.Run(name, func(t *testing.T) {
			cfg := nftTestConfig(t)
			nft := swapNFT(t)

			// Rules of the host, and of a bridge whose name starts with ours.
			nft.add("filter forward", `iifname "`+cfg.BridgeName+`" drop`)
			addNFTRules("Network", cfg.Subnet.String(), cfg.BridgeName+"1")
			foreign := nft.all()
			require.Len(t, foreign, 4)

			addNFTRules("Network", cfg.Subnet.String(), cfg.BridgeName)
			require.Len(t, nft.all(), 7)

			require.NoError(t, cleanup(cfg))
			assert.ElementsMatch(t, foreign, nft.all())
		})
	}
}

func TestNFTRules_AddingAgainKeepsOneOfEach(t *testing.T) {
	cfg := nftTestConfig(t)
	nft := swapNFT(t)

	addNFTRules("Network", cfg.Subnet.String(), cfg.BridgeName)
	first := nft.all()
	require.Len(t, first, 3)

	addNFTRules("Network", cfg.Subnet.String(), cfg.BridgeName)
	assert.ElementsMatch(t, first, nft.all())
}

// TestSetupNAT_AddsMSSRulesOnce runs setupNAT twice, as EnsureRules does on a
// network that is used again, against an iptables that keeps its mangle rules
// in a file and reports every other rule as present.
func TestSetupNAT_AddsMSSRulesOnce(t *testing.T) {
	swapNFT(t)
	iptables := filepath.Join(t.TempDir(), "iptables")
	require.NoError(t, os.WriteFile(iptables, []byte(`#!/bin/sh
[ "$1 $2" = "-t mangle" ] || exit 0
op=$3
shift 3
case $op in
-A) echo "$*" >> "$0.rules" ;;
-C) grep -Fxq -e "$*" "$0.rules" ;;
esac
`), 0o700))
	swapIptablesProbe(t, iptables)

	n := &LinuxIsolatedNetwork{config: nftTestConfig(t)}
	require.NoError(t, n.setupNAT())
	require.NoError(t, n.setupNAT())

	rules, err := os.ReadFile(iptables + ".rules")
	require.NoError(t, err)
	assert.Len(t, strings.Split(strings.TrimSpace(string(rules)), "\n"), 2, "%s", rules)
}
