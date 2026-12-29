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
	"errors"
	"os"
	"testing"

	"github.com/spf13/viper"
)

// A reload of a file that does not decode is refused as a whole: the live
// configuration keeps the last good values, later section updates still apply,
// and the corrected file reloads.
func TestReloadFromDisk_RefusedFileLeavesLiveConfig(t *testing.T) {
	cov964ResetViper(t)
	cfgPath, _ := writeDNSConfig(t)

	var tgt struct {
		DNS struct {
			DefaultTTL int `mapstructure:"default-ttl"`
		} `mapstructure:"dns"`
		Daemon struct {
			SocketGroup string `mapstructure:"socket_group"`
		} `mapstructure:"daemon"`
	}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	if _, err := ReloadFromDisk(&tgt); err != nil {
		t.Fatalf("ReloadFromDisk: %v", err)
	}

	write("dns:\n  default-ttl: not-a-number\n")
	var reloadErr ErrReloadFailed
	if _, err := ReloadFromDisk(&tgt); !errors.As(err, &reloadErr) {
		t.Fatalf("err = %v, want ErrReloadFailed", err)
	}
	if got := viper.Get("dns.default-ttl"); got != 60 {
		t.Errorf("live dns.default-ttl = %v after a refused reload, want 60", got)
	}
	if tgt.DNS.DefaultTTL != 60 {
		t.Errorf("target default TTL = %d after a refused reload, want 60", tgt.DNS.DefaultTTL)
	}

	if _, err := ApplySection(&tgt, "daemon", map[string]string{"socket_group": "trusted"}, false); err != nil {
		t.Fatalf("ApplySection after a refused reload: %v", err)
	}
	if tgt.Daemon.SocketGroup != "trusted" {
		t.Errorf("socket group = %q, want trusted", tgt.Daemon.SocketGroup)
	}

	write("dns:\n  default-ttl: 90\n")
	if _, err := ReloadFromDisk(&tgt); err != nil {
		t.Fatalf("ReloadFromDisk of the corrected file: %v", err)
	}
	if tgt.DNS.DefaultTTL != 90 {
		t.Errorf("target default TTL = %d, want 90", tgt.DNS.DefaultTTL)
	}
}
