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
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// numberArgCase describes one number argument of a tool: what the service
// receives for it, as fmt.Sprint writes it, and what its field does not hold.
type numberArgCase struct {
	tool string
	arg  string
	args map[string]interface{} // the other arguments of the call
	// put sets the argument; nil sets args[arg].
	put func(args map[string]interface{}, value interface{})
	// above is the lowest value too large for the field.
	above interface{}
	// digits is the decimal string a client may send; empty is "7".
	digits string
	// decimal is what the service receives for digits; empty is digits.
	decimal string
	// missing is what the service receives without the argument. missingErr
	// is the refusal instead, when the argument is required.
	missing    string
	missingErr error
}

// runNumberArgCases calls each tool with values its argument does not hold,
// which must be refused by an error that names the argument before the service
// is called, and with a decimal string and no argument, which keep their
// meaning. newRegistry returns a registry whose service reports the number it
// receives through record.
func runNumberArgCases(t *testing.T, newRegistry func(record func(value interface{})) *ToolRegistry, cases []numberArgCase) {
	t.Helper()
	for _, c := range cases {
		put := c.put
		if put == nil {
			put = func(args map[string]interface{}, value interface{}) { args[c.arg] = value }
		}
		call := func(args map[string]interface{}) ([]string, error) {
			var received []string
			registry := newRegistry(func(value interface{}) { received = append(received, fmt.Sprint(value)) })
			_, err := registry.ExecuteTool(context.Background(), c.tool, args)
			return received, err
		}
		with := func(value interface{}) map[string]interface{} {
			args := map[string]interface{}{}
			maps.Copy(args, c.args)
			put(args, value)
			return args
		}

		refused := map[string]interface{}{
			"negative":              float64(-1),
			"fraction":              1.5,
			"text":                  "7x",
			"above the field range": c.above,
		}
		for name, value := range refused {
			t.Run(c.tool+"/"+c.arg+"/"+name, func(t *testing.T) {
				received, err := call(with(value))
				require.Error(t, err)
				assert.Contains(t, err.Error(), c.arg, "the error names the argument")
				assert.Empty(t, received, "the service must not be called")
			})
		}

		t.Run(c.tool+"/"+c.arg+"/decimal string", func(t *testing.T) {
			digits := cmp.Or(c.digits, "7")
			want := cmp.Or(c.decimal, digits)
			received, err := call(with(digits))
			require.NoError(t, err)
			assert.Equal(t, []string{want}, received)
		})
		t.Run(c.tool+"/"+c.arg+"/missing", func(t *testing.T) {
			args := map[string]interface{}{}
			maps.Copy(args, c.args)
			received, err := call(args)
			if c.missingErr != nil {
				require.Truef(t, errors.Is(err, c.missingErr), "err = %v, want %v", err, c.missingErr)
				assert.Empty(t, received, "the service must not be called")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{c.missing}, received)
		})
	}
}
