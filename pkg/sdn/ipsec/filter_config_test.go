package ipsec

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipsec/config"
)

func TestNewFilter(t *testing.T) {
	t.Run("valid config", func(t *testing.T) {
		cfg := validConfig()
		f, err := NewFilter(cfg)
		if err != nil {
			t.Fatalf("NewFilter = %v", err)
		}
		if f.iface != cfg.FabricInterface {
			t.Errorf("iface = %q, want %q", f.iface, cfg.FabricInterface)
		}
		if got, want := f.local, addr(cfg.LocalAddress); got != want {
			t.Errorf("local = %v, want %v", got, want)
		}
	})
	t.Run("not enabled", func(t *testing.T) {
		cfg := validConfig()
		cfg.Enabled = false
		if f, err := NewFilter(cfg); f != nil || !errors.Is(err, config.ErrNotEnabled) {
			t.Fatalf("NewFilter = %v, %v; want %v", f, err, config.ErrNotEnabled)
		}
	})
}
