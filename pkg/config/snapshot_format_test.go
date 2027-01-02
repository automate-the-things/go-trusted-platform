package config

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
)

// cov964ResetViper isolates a test from the process-global viper.
func cov964ResetViper(t *testing.T) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
}

func TestCov964ViperFormat(t *testing.T) {
	tests := []struct {
		name       string
		configType string
		configFile string
		want       string
	}{
		{"unset defaults to yaml", "", "", "yaml"},
		{"config-type wins", "json", "/etc/x.yaml", "json"},
		{"yaml suffix", "", "/cfg/platform.yaml", "yaml"},
		{"yml suffix", "", "/cfg/platform.yml", "yaml"},
		{"json suffix", "", "/cfg/platform.json", "json"},
		{"toml suffix", "", "/cfg/platform.toml", "toml"},
		{"unknown suffix defaults to yaml", "", "/cfg/platform.conf", "yaml"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cov964ResetViper(t)
			if tc.configType != "" {
				viper.Set("config-type", tc.configType)
			}
			if tc.configFile != "" {
				viper.SetConfigFile(tc.configFile)
			}
			if got := viperFormat(); got != tc.want {
				t.Fatalf("viperFormat() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCov964IsEmptyLeaf(t *testing.T) {
	tests := []struct {
		name string
		v    interface{}
		want bool
	}{
		{"nil", nil, true},
		{"empty string", "", true},
		{"empty slice", []interface{}{}, true},
		{"empty map", map[string]interface{}{}, true},
		{"non-empty string", "x", false},
		{"non-empty slice", []interface{}{1}, false},
		{"non-empty map", map[string]interface{}{"k": 1}, false},
		{"zero int is a value", 0, false},
		{"false is a value", false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isEmptyLeaf(tc.v); got != tc.want {
				t.Fatalf("isEmptyLeaf(%#v) = %v, want %v", tc.v, got, tc.want)
			}
		})
	}
}

func TestCov964ReloadFromDiskMissingFile(t *testing.T) {
	cov964ResetViper(t)
	viper.SetConfigFile(filepath.Join(t.TempDir(), "missing.yaml"))
	sections, err := ReloadFromDisk(nil)
	if sections != nil {
		t.Fatalf("sections = %v, want nil", sections)
	}
	var reload ErrReloadFailed
	if !errors.As(err, &reload) {
		t.Fatalf("err = %v, want ErrReloadFailed", err)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want it to wrap fs.ErrNotExist", err)
	}
}
