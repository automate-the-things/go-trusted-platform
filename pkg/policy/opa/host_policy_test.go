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

//go:build opa

package opa

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	noVerifierResultViolation = "No result of the Verifier provided"
	notVerifiedViolation      = "The Verifier did not accept the evidence"
)

// verifierResult is a result of the Verifier with the fields the policies read.
// One that does not accept the evidence gives the reason at the check.
func verifierResult(verified bool) map[string]interface{} {
	check := map[string]interface{}{"name": "pcrs", "reason": ""}
	if !verified {
		check = map[string]interface{}{"name": "pcrs", "reason": "PCR 7 does not match"}
	}
	return map[string]interface{}{"verified": verified, "checks": []interface{}{check}}
}

// unusableVerifierResults are the values that are no result, or a result that
// does not say the evidence was accepted, with the violation each one gives.
func unusableVerifierResults() map[string]struct {
	result interface{}
	want   string
} {
	return map[string]struct {
		result interface{}
		want   string
	}{
		"null":                    {nil, noVerifierResultViolation},
		"false":                   {false, noVerifierResultViolation},
		"true":                    {true, noVerifierResultViolation},
		"text":                    {"verified", noVerifierResultViolation},
		"list":                    {[]interface{}{true}, noVerifierResultViolation},
		"empty object":            {map[string]interface{}{}, notVerifiedViolation},
		"verified is null":        {map[string]interface{}{"verified": nil}, notVerifiedViolation},
		"verified is text":        {map[string]interface{}{"verified": "true"}, notVerifiedViolation},
		"verified is a number":    {map[string]interface{}{"verified": 1}, notVerifiedViolation},
		"checks without verified": {map[string]interface{}{"checks": []interface{}{}}, notVerifiedViolation},
	}
}

// evaluatePolicy evaluates one embedded policy on an engine of its own and
// returns the decision with the violation messages.
func evaluatePolicy(t *testing.T, name string, input, data map[string]interface{}) (bool, []string) {
	t.Helper()
	result, err := newVMPolicyEngine(t).EvaluateWithData(context.Background(), name, input, data)
	require.NoError(t, err)
	messages := make([]string, 0, len(result.Violations))
	for _, v := range result.Violations {
		messages = append(messages, v.Message)
	}
	return result.Allowed, messages
}

// The Verifier's result decides. Register values beside it, and values handed
// over as data to compare them with, change nothing in either direction.
func TestHostPolicy_TakesTheVerifiersResult(t *testing.T) {
	matching := map[string]interface{}{"7": "aa"}
	other := map[string]interface{}{"7": "bb"}
	cases := map[string]struct {
		verified   bool
		registers  map[string]interface{}
		data       map[string]interface{}
		want       bool
		violations []string
	}{
		"accepted": {true, nil, nil, true, []string{}},
		"accepted, registers differ from the data": {true, other, map[string]interface{}{"golden_pcrs": matching}, true, []string{}},
		"not accepted":                              {false, nil, nil, false, []string{notVerifiedViolation, "Verifier check pcrs: PCR 7 does not match"}},
		"not accepted, registers only":              {false, matching, nil, false, []string{notVerifiedViolation, "Verifier check pcrs: PCR 7 does not match"}},
		"not accepted, registers equal to the data": {false, matching, map[string]interface{}{"golden_pcrs": matching}, false, []string{notVerifiedViolation, "Verifier check pcrs: PCR 7 does not match"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			input := map[string]interface{}{"verifier_result": verifierResult(c.verified)}
			if c.registers != nil {
				input["pcr_values"] = c.registers
			}
			allowed, violations := evaluatePolicy(t, "host", input, c.data)
			assert.Equal(t, c.want, allowed)
			assert.ElementsMatch(t, c.violations, violations)
		})
	}
}

func TestHostPolicy_NoResultIsRefused(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		allowed, violations := evaluatePolicy(t, "host",
			map[string]interface{}{"pcr_values": map[string]interface{}{"7": "aa"}}, nil)
		assert.False(t, allowed)
		assert.Equal(t, []string{noVerifierResultViolation}, violations)
	})
	for name, c := range unusableVerifierResults() {
		t.Run(name, func(t *testing.T) {
			allowed, violations := evaluatePolicy(t, "host",
				map[string]interface{}{"verifier_result": c.result, "pcr_values": map[string]interface{}{"7": "aa"}}, nil)
			assert.False(t, allowed)
			assert.Equal(t, []string{c.want}, violations)
		})
	}
}

// The firmware minimum is asked beside the Verifier's result: neither makes up
// for the other.
func TestHostPolicy_FirmwareMinimumHolds(t *testing.T) {
	minimum := map[string]interface{}{"firmware_requirements": map[string]interface{}{"min_version": "2.1.0"}}
	const below = "Firmware version 2.0.9 is below minimum required 2.1.0"
	cases := map[string]struct {
		verified   bool
		firmware   string
		data       map[string]interface{}
		want       bool
		violations []string
	}{
		"at the minimum":               {true, "2.1.0", minimum, true, []string{}},
		"above the minimum":            {true, "2.10.0", minimum, true, []string{}},
		"below the minimum":            {true, "2.0.9", minimum, false, []string{below}},
		"no version":                   {true, "", minimum, false, []string{"Firmware version not provided"}},
		"no minimum asked":             {true, "", nil, true, []string{}},
		"at the minimum, not accepted": {false, "2.1.0", minimum, false, []string{notVerifiedViolation, "Verifier check pcrs: PCR 7 does not match"}},
		"below and not accepted":       {false, "2.0.9", minimum, false, []string{below, notVerifiedViolation, "Verifier check pcrs: PCR 7 does not match"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			input := map[string]interface{}{"verifier_result": verifierResult(c.verified)}
			if c.firmware != "" {
				input["firmware_version"] = c.firmware
			}
			allowed, violations := evaluatePolicy(t, "host", input, c.data)
			assert.Equal(t, c.want, allowed)
			assert.ElementsMatch(t, c.violations, violations)
		})
	}
}
