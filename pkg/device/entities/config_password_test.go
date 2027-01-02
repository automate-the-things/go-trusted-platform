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

package entities

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// configTestPassword returns a management password built at run time.
func configTestPassword() string {
	return base64.StdEncoding.EncodeToString([]byte("bmc of node one"))
}

func TestRedactConfigPassword_LeavesThePasswordOut(t *testing.T) {
	password := configTestPassword()
	for name, config := range map[string]string{
		"block":              "hostname: edge-01\nbmc:\n  address: 192.0.2.10\n  username: admin\n  password: " + password + "\n",
		"flow":               `{"hostname": "edge-01", "bmc": {"address": "192.0.2.10", "password": "` + password + `"}}`,
		"another case":       "hostname: edge-01\nBMC:\n  Password: " + password + "\n",
		"dotted key":         "hostname: edge-01\nbmc.password: " + password + "\n",
		"anchored password":  "hostname: edge-01\nsecret: &pw " + password + "\nbmc:\n  password: *pw\n",
		"anchored block":     "hostname: edge-01\ncontroller: &c\n  password: " + password + "\nbmc: *c\n",
		"merged block":       "hostname: edge-01\ncontroller: &c\n  password: " + password + "\nbmc:\n  <<: *c\n  username: admin\n",
		"merged block list":  "hostname: edge-01\ncontroller: &c\n  password: " + password + "\nbmc:\n  <<: [*c]\n",
		"block scalar":       "hostname: edge-01\nbmc:\n  password: |\n    " + password + "\n",
		"second document":    "hostname: edge-01\n---\nbmc:\n  password: " + password + "\n",
		"password as a list": "hostname: edge-01\nbmc:\n  password: [" + password + "]\n",
	} {
		t.Run(name, func(t *testing.T) {
			stored := []byte(config)
			shown := RedactConfigPassword(stored)
			assert.NotContains(t, string(shown), password)
			assert.Equal(t, config, string(stored), "the argument is not changed")

			var read map[string]any
			require.NoError(t, yaml.Unmarshal(shown, &read), "%s", shown)
			assert.Equal(t, "edge-01", read["hostname"], "the rest of the configuration is shown")
		})
	}
}

func TestRedactConfigPassword_ReturnsAConfigWithoutOneAsItIs(t *testing.T) {
	for name, config := range map[string]string{
		"empty":             "",
		"no block":          "hostname:   edge-01 # kept\n",
		"empty password":    "bmc:\n    password: \"\"\n",
		"null password":     "bmc:\n    password:\n",
		"no mapping":        "just text\n",
		"block is a scalar": "bmc:   none\n",
		"other password":    "ldap:\n    password: of-another-block\n",
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, config, string(RedactConfigPassword([]byte(config))))
		})
	}
}

func TestRedactConfigPassword_LeavesOutAConfigItCannotRead(t *testing.T) {
	assert.Empty(t, RedactConfigPassword([]byte("bmc: {password: "+configTestPassword())))
}

func TestKeepConfigPassword(t *testing.T) {
	password := configTestPassword()
	stored := []byte("hostname: edge-01\nbmc:\n  address: 192.0.2.10\n  username: admin\n  password: " + password + "\n")
	shown := RedactConfigPassword(stored)
	require.NotContains(t, string(shown), password)

	passwordOf := func(t *testing.T, config []byte) any {
		t.Helper()
		var read struct {
			BMC map[string]any `yaml:"bmc"`
		}
		require.NoError(t, yaml.Unmarshal(config, &read))
		return read.BMC["password"]
	}

	t.Run("a configuration sent back as it was shown", func(t *testing.T) {
		update := bytes.Replace(shown, []byte("edge-01"), []byte("edge-02"), 1)
		kept := KeepConfigPassword(update, stored)
		assert.Equal(t, password, passwordOf(t, kept))
		assert.Contains(t, string(kept), "edge-02")
	})
	for name, change := range map[string][2]string{
		"another controller": {"192.0.2.10", "192.0.2.66"},
		"another account":    {"username: admin", "username: other"},
		"a new password":     {`password: ""`, "password: changed"},
		"no password key":    {`  password: ""` + "\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			update := bytes.Replace(shown, []byte(change[0]), []byte(change[1]), 1)
			require.NotEqual(t, shown, update)
			assert.Equal(t, string(update), string(KeepConfigPassword(update, stored)))
		})
	}
	t.Run("nothing stored", func(t *testing.T) {
		assert.Equal(t, string(shown), string(KeepConfigPassword(shown, nil)))
	})
}
