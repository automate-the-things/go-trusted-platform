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

package config

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestValidateConfigYAML_Empty(t *testing.T) {
	if issues := ValidateConfigYAML(nil); len(issues) == 0 {
		t.Error("expected issues for nil body")
	}
	if issues := ValidateConfigYAML([]byte("")); len(issues) == 0 {
		t.Error("expected issues for empty body")
	}
}

func TestValidateConfigYAML_BadYAML(t *testing.T) {
	if issues := ValidateConfigYAML([]byte("this: is: not: yaml")); len(issues) == 0 {
		t.Error("expected issues for malformed yaml")
	}
}

func TestValidateConfigYAML_NotAMap(t *testing.T) {
	// A YAML scalar at the top level is valid YAML but not a config
	// document. Should be rejected.
	issues := ValidateConfigYAML([]byte("42\n"))
	if len(issues) == 0 {
		t.Error("expected issues for top-level scalar")
	}
}

func TestValidateConfigYAML_Valid(t *testing.T) {
	good := []byte(`
tpm:
  device: /dev/tpm0
  family: 2.0
ca:
  identity:
    - subject:
        common-name: Trusted Platform Root CA
`)
	if issues := ValidateConfigYAML(good); len(issues) != 0 {
		t.Errorf("expected no issues, got %v", issues)
	}
}

func TestLoadConfigTree_RedactsSecrets(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	yamlBody := []byte(`
ca:
  password: hunter2
  identity:
    - subject:
        common-name: Trusted Platform Root CA
tpm:
  pin: 12345678
network:
  port: 8443
`)
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(bytes.NewReader(yamlBody)); err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	tree := LoadConfigTree(true)
	if !tree.SecretsHidden {
		t.Error("expected SecretsHidden=true")
	}
	if len(tree.RedactedKeys) == 0 {
		t.Error("expected at least one redacted key")
	}
	ca := tree.Tree["ca"].(map[string]interface{})
	if ca["password"] != secretRedacted {
		t.Errorf("ca.password not redacted: %v", ca["password"])
	}
	tpm := tree.Tree["tpm"].(map[string]interface{})
	if tpm["pin"] != secretRedacted {
		t.Errorf("tpm.pin not redacted: %v", tpm["pin"])
	}
	// Non-secret leaves untouched.
	net := tree.Tree["network"].(map[string]interface{})
	if net["port"] == secretRedacted {
		t.Error("network.port should not be redacted")
	}
}

func TestLoadConfigTree_RawWithoutRedaction(t *testing.T) {
	viper.Reset()
	defer viper.Reset()
	yamlBody := []byte("ca:\n  password: hunter2\n")
	viper.SetConfigType("yaml")
	if err := viper.ReadConfig(bytes.NewReader(yamlBody)); err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	tree := LoadConfigTree(false)
	if tree.SecretsHidden {
		t.Error("expected SecretsHidden=false when redact=false")
	}
	ca := tree.Tree["ca"].(map[string]interface{})
	if ca["password"] != "hunter2" {
		t.Errorf("password not preserved: %v", ca["password"])
	}
}

// TestLoadConfigTree_RedactsTypedContainers sets values Viper keeps as typed
// Go containers: a secret inside any of them is redacted and listed, and
// Viper's own value stays as it was.
func TestLoadConfigTree_RedactsTypedContainers(t *testing.T) {
	const secret = "hunter2"
	for _, tc := range []struct {
		name  string
		value interface{}
		key   string
	}{
		{"slice of string maps", []map[string]interface{}{{"password": secret}}, "box.items[0].password"},
		{"slice of interface-keyed maps", []map[interface{}]interface{}{{"password": secret}}, "box.items[0].password"},
		{"slice of typed maps", []map[string]string{{"password": secret}}, "box.items[0].password"},
		{"nested slices", [][]map[string]interface{}{{{"password": secret}}}, "box.items[0][0].password"},
		{"array of maps", [1]map[string]string{{"password": secret}}, "box.items[0].password"},
		{"slice of arrays of maps", [][1]map[string]string{{{"password": secret}}}, "box.items[0][0].password"},
		{"array of interfaces", [1]interface{}{map[string]string{"password": secret}}, "box.items[0].password"},
		{"interface-keyed map", map[interface{}]interface{}{"password": secret, 7: "x"}, "box.items.password"},
		{"string map", map[string]string{"password": secret}, "box.items.password"},
		{"map of string slices", map[string][]string{"password": {secret}}, "box.items.password"},
		{"map of maps", map[string]map[string]string{"a": {"password": secret}}, "box.items.a.password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viper.Reset()
			defer viper.Reset()
			viper.Set("box", map[string]interface{}{"items": tc.value})
			before := fmt.Sprint(tc.value)

			tree := LoadConfigTree(true)
			if got := fmt.Sprint(tree.Tree); strings.Contains(got, secret) {
				t.Errorf("secret survived redaction: %s", got)
			}
			if !slices.Contains(tree.RedactedKeys, tc.key) {
				t.Errorf("RedactedKeys = %v, want %q", tree.RedactedKeys, tc.key)
			}
			if after := fmt.Sprint(tc.value); after != before {
				t.Errorf("redaction changed the source: %s", after)
			}
		})
	}
}

func TestDeepCopyValue_SharesNothing(t *testing.T) {
	ints, raw, strs := []int{1, 2}, []byte("ab"), []string{"a"}
	typed := map[string]string{"k": "v"}
	maps := []map[string]interface{}{{"k": []int{1}}}
	arrays := [][1]map[string]string{{{"k": "v"}}}

	deepCopyValue(ints).([]int)[0] = 9
	deepCopyValue(raw).([]byte)[0] = 'z'
	deepCopyValue(strs).([]string)[0] = "z"
	deepCopyValue(typed).(map[string]interface{})["k"] = "z"
	deepCopyValue(maps).([]interface{})[0].(map[string]interface{})["k"].([]int)[0] = 9
	deepCopyValue(arrays).([]interface{})[0].([]interface{})[0].(map[string]interface{})["k"] = "z"

	if ints[0] != 1 || raw[0] != 'a' || strs[0] != "a" || typed["k"] != "v" || maps[0]["k"].([]int)[0] != 1 {
		t.Errorf("changing the copy changed the source: %v %s %v %v %v", ints, raw, strs, typed, maps)
	}
	if arrays[0][0]["k"] != "v" {
		t.Errorf("changing the copy changed the source: %v", arrays)
	}
}

func TestDeepCopyValue_KeepsNilAndEmpty(t *testing.T) {
	for _, tc := range []struct{ in, want interface{} }{
		{nil, nil},
		{[]string(nil), []string(nil)},
		{[]string{}, []string{}},
		{[]int(nil), []int(nil)},
		{[]int{}, []int{}},
		{[]interface{}(nil), []interface{}(nil)},
		{[]interface{}{}, []interface{}{}},
		{[]map[string]interface{}(nil), []interface{}(nil)},
		{[]map[string]interface{}{}, []interface{}{}},
		{map[string]interface{}(nil), map[string]interface{}(nil)},
		{map[string]interface{}{}, map[string]interface{}{}},
		{map[interface{}]interface{}(nil), map[string]interface{}(nil)},
		{map[string]string{}, map[string]interface{}{}},
		{[2]int{1, 2}, [2]int{1, 2}},
		{[1]map[string]string{}, []interface{}{map[string]interface{}(nil)}},
	} {
		if got := deepCopyValue(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("deepCopyValue(%#v) = %#v, want %#v", tc.in, got, tc.want)
		}
	}
}

func TestIsSecretKey(t *testing.T) {
	secrets := []string{"password", "PASSWORD", "api_key", "Token", "client_secret", "pin"}
	for _, k := range secrets {
		if !isSecretKey(k) {
			t.Errorf("%q should be detected as a secret key", k)
		}
	}
	nonSecrets := []string{"hostname", "port", "subject", "common-name", "device"}
	for _, k := range nonSecrets {
		if isSecretKey(k) {
			t.Errorf("%q should NOT be detected as a secret key", k)
		}
	}
}
