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

package commands

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/spf13/viper"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/process"
)

// TestMulticall_ResolvesArgv0ToServiceRun proves the multi-call names of
// docs/gateway/supervisor.md: every process of the class table is reached
// as gatewayd-<name>, by bare name or by path, and its own arguments follow
// `service run <name>` unchanged.
func TestMulticall_ResolvesArgv0ToServiceRun(t *testing.T) {
	for _, def := range process.Definitions() {
		for _, argv0 := range []string{
			MulticallPrefix + def.Name,
			"/usr/libexec/gatewayd/" + MulticallPrefix + def.Name,
		} {
			args, err := resolveMulticall([]string{argv0, "--ipc-socket", "/run/gatewayd/x.sock"})
			if err != nil {
				t.Fatalf("resolveMulticall(%q): %v", argv0, err)
			}
			want := []string{"service", "run", def.Name, "--ipc-socket", "/run/gatewayd/x.sock"}
			if !slices.Equal(args, want) {
				t.Fatalf("resolveMulticall(%q) = %q, want %q", argv0, args, want)
			}
		}
	}
}

// TestMulticall_CleanupReachesServiceCleanup proves gatewayd-<name> cleanup
// is `service cleanup <name>` with the arguments after it unchanged, and that
// the word anywhere else is an argument of `service run`.
func TestMulticall_CleanupReachesServiceCleanup(t *testing.T) {
	for _, def := range process.Definitions() {
		argv0 := MulticallPrefix + def.Name
		for _, tc := range []struct{ argv, want []string }{
			{[]string{argv0, "cleanup", "--uid", "7"}, []string{"service", "cleanup", def.Name, "--uid", "7"}},
			{[]string{argv0, "--config", "cleanup"}, []string{"service", "run", def.Name, "--config", "cleanup"}},
		} {
			args, err := resolveMulticall(tc.argv)
			if err != nil {
				t.Fatalf("resolveMulticall(%q): %v", tc.argv, err)
			}
			if !slices.Equal(args, tc.want) {
				t.Fatalf("resolveMulticall(%q) = %q, want %q", tc.argv, args, tc.want)
			}
		}
	}
}

// TestMulticall_UnknownNameRefusedBeforeConfig proves a gatewayd-<name>
// that names no process is refused with ErrUnknownMulticallName before any
// configuration is read: the config file the run names is never loaded.
func TestMulticall_UnknownNameRefusedBeforeConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte("multicall_marker: read\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	viper.Reset()
	t.Cleanup(viper.Reset)

	for _, argv0 := range []string{
		MulticallPrefix + "nosuch",
		"/usr/libexec/gatewayd/" + MulticallPrefix,
		MulticallPrefix + "Datapath",
		MulticallPrefix + "datapath.old",
	} {
		err := executeArgs([]string{argv0, "--config", cfg})
		var unknown *ErrUnknownMulticallName
		if !errors.As(err, &unknown) {
			t.Fatalf("executeArgs(%q) = %v, want *ErrUnknownMulticallName", argv0, err)
		}
		var cause *process.ErrUnknownProcess
		if !errors.As(err, &cause) {
			t.Fatalf("executeArgs(%q) = %v, want it to wrap *process.ErrUnknownProcess", argv0, err)
		}
		if viper.IsSet("multicall_marker") {
			t.Fatalf("executeArgs(%q) read the configuration before refusing the name", argv0)
		}
	}
}

// TestMulticall_PlainGatewaydUnchanged proves a binary not named
// gatewayd-<name> parses its arguments exactly as before.
func TestMulticall_PlainGatewaydUnchanged(t *testing.T) {
	for _, argv0 := range []string{"gatewayd", "/usr/bin/gatewayd", "commands.test", "gatewayd.old"} {
		args, err := resolveMulticall([]string{argv0, "service", "run", "datapath"})
		if err != nil {
			t.Fatalf("resolveMulticall(%q): %v", argv0, err)
		}
		if want := []string{"service", "run", "datapath"}; !slices.Equal(args, want) {
			t.Fatalf("resolveMulticall(%q) = %q, want %q", argv0, args, want)
		}
	}
	args, err := resolveMulticall(nil)
	if err != nil || len(args) != 0 {
		t.Fatalf("resolveMulticall(nil) = %q, %v; want no arguments, no error", args, err)
	}
	if err := executeArgs([]string{"gatewayd", "version"}); err != nil {
		t.Fatalf("executeArgs(gatewayd version): %v", err)
	}
}
