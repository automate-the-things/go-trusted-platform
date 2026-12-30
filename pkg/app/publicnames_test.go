// Copyright (c) 2026 Automate The Things, LLC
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

package app

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/volume"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// machineDefault stands for a default that differs between machines.
const machineDefault = "(depends on the machine)"

// TestPublicNames_MatchTheFile holds the settings of platformd's
// configuration file: those App decodes, and the ones the daemon reads
// beside it. App starts empty, so the defaults are the ones the daemon's
// root command gives viper before it reads the file.
func TestPublicNames_MatchTheFile(t *testing.T) {
	entries := publicnames.ConfigKeys(publicnames.TagMapstructure, "", NewApp())
	entries = append(entries, publicnames.ConfigKeys(publicnames.TagMapstructure, "daemon", config.DefaultDaemonListeners())...)
	entries = append(entries, publicnames.ConfigKeys(publicnames.TagMapstructure, "volume", volume.Config{})...)
	// pkg/config names the format of a file whose name does not say it.
	entries = append(entries, publicnames.Entry{Name: "config-type", Type: "string"})

	defaults := rootCommandDefaults(t)
	for i, e := range entries {
		if def, ok := defaults[e.Name]; ok && e.Default == "" {
			entries[i].Default = def
		}
	}
	publicnames.MatchFile(t, publicnames.KindConfigKeys, "platformd", entries)
}

// rootCommandDefaults reads the defaults of the daemon's global flags,
// which viper hands to the decoder, and the ones it sets on viper itself.
// The package that sets them imports this one, so they are read from its
// source.
func rootCommandDefaults(t *testing.T) map[string]string {
	t.Helper()
	const file = "../daemon/commands/root.go"
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	add := func(name, def ast.Expr) {
		lit, ok := name.(*ast.BasicLit)
		if !ok {
			t.Errorf("%s: the name of the default %s is no literal", file, types.ExprString(name))
			return
		}
		key := strings.Trim(lit.Value, `"`)
		switch text := types.ExprString(def); text {
		case `""`, "0", "false":
		case `fmt.Sprintf("/etc/%s", app.Name)`:
			// The build sets app.Name.
			out[key] = `"/etc/<name of the build>"`
		case "platformDir":
			out[key] = machineDefault
		default:
			if _, ok := def.(*ast.BasicLit); !ok && text != "true" {
				t.Errorf("%s: this test cannot read the default %s of %s", file, text, key)
			}
			out[key] = text
		}
	}
	ast.Inspect(parsed, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		fn := types.ExprString(call.Fun)
		switch {
		case fn == "viper.SetDefault":
			add(call.Args[0], call.Args[1])
		case strings.HasPrefix(fn, "rootCmd.PersistentFlags().") && strings.HasSuffix(fn, "VarP"):
			add(call.Args[1], call.Args[3])
		case strings.HasPrefix(fn, "rootCmd.PersistentFlags().") && strings.HasSuffix(fn, "Var"):
			add(call.Args[1], call.Args[2])
		}
		return true
	})
	for _, key := range []string{"tenant-id", "platform-dir", "log-dir"} {
		if out[key] == "" {
			t.Errorf("%s: no default of %s found", file, key)
		}
	}
	return out
}
