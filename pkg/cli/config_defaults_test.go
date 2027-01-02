package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCov964DefaultConfigPathUsesHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	want := filepath.Join(home, ".platformctl", "config.yaml")
	if got := DefaultConfigPath(); got != want {
		t.Errorf("DefaultConfigPath() = %q, want %q", got, want)
	}
}

func TestCov964DefaultConfigPathFallsBackWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")

	if got := DefaultConfigPath(); got != SystemConfigPath {
		t.Errorf("DefaultConfigPath() = %q, want %q", got, SystemConfigPath)
	}
}

func TestCov964SaveAndLoadDefaultPathRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	config := DefaultConfig()
	config.AddContext(&Context{Name: "cov964", Type: ContextTypeRemote, Remote: &RemoteContext{Server: "https://cov964.example:8443"}})
	if err := config.SetCurrentContext("cov964"); err != nil {
		t.Fatalf("SetCurrentContext() error = %v", err)
	}
	if err := config.Save(""); err != nil {
		t.Fatalf("Save(\"\") error = %v", err)
	}

	path := filepath.Join(home, ".platformctl", "config.yaml")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("saved config not at the default path: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("config mode = %o, want 600", perm)
	}

	loaded, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig(\"\") error = %v", err)
	}
	current, err := loaded.GetCurrentContext()
	if err != nil {
		t.Fatalf("GetCurrentContext() error = %v", err)
	}
	if current.Remote == nil || current.Remote.Server != "https://cov964.example:8443" {
		t.Errorf("current context = %+v, want the saved remote", current)
	}
}

func TestCov964LoadConfigErrors(t *testing.T) {
	dir := t.TempDir()
	unparsable := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(unparsable, []byte("contexts: [unterminated"), 0600); err != nil {
		t.Fatalf("write bad config: %v", err)
	}

	t.Run("a directory cannot be read", func(t *testing.T) {
		_, err := LoadConfig(dir)
		var readErr ErrConfigReadFailed
		if !errors.As(err, &readErr) {
			t.Fatalf("error = %v, want ErrConfigReadFailed", err)
		}
		if readErr.Path != dir {
			t.Errorf("Path = %q, want %q", readErr.Path, dir)
		}
	})

	t.Run("invalid YAML", func(t *testing.T) {
		_, err := LoadConfig(unparsable)
		var parseErr ErrConfigParseFailed
		if !errors.As(err, &parseErr) {
			t.Fatalf("error = %v, want ErrConfigParseFailed", err)
		}
	})

	t.Run("missing file yields defaults bound to the path", func(t *testing.T) {
		missing := filepath.Join(dir, "absent.yaml")
		config, err := LoadConfig(missing)
		if err != nil {
			t.Fatalf("LoadConfig() error = %v", err)
		}
		if config.CurrentContext != DefaultConfig().CurrentContext {
			t.Errorf("CurrentContext = %q, want the default", config.CurrentContext)
		}
		if err := config.Save(""); err != nil {
			t.Fatalf("Save(\"\") error = %v", err)
		}
		if _, err := os.Stat(missing); err != nil {
			t.Errorf("Save(\"\") did not write the loaded path: %v", err)
		}
	})
}

func TestCov964SaveErrors(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}

	t.Run("parent is a file", func(t *testing.T) {
		err := DefaultConfig().Save(filepath.Join(blocker, "config.yaml"))
		var dirErr ErrConfigDirCreateFailed
		if !errors.As(err, &dirErr) {
			t.Fatalf("error = %v, want ErrConfigDirCreateFailed", err)
		}
	})

	t.Run("target is a directory", func(t *testing.T) {
		err := DefaultConfig().Save(dir)
		var writeErr ErrConfigWriteFailed
		if !errors.As(err, &writeErr) {
			t.Fatalf("error = %v, want ErrConfigWriteFailed", err)
		}
		if writeErr.Path != dir {
			t.Errorf("Path = %q, want %q", writeErr.Path, dir)
		}
	})
}

func TestCov964AutoDetectContext(t *testing.T) {
	t.Run("remote from the environment", func(t *testing.T) {
		t.Setenv("PLATFORMCTL_SERVER", "https://cov964.example:8443")
		t.Setenv("PLATFORMCTL_CA_CERT", "/x/ca.pem")
		t.Setenv("PLATFORMCTL_CLIENT_CERT", "/x/client.pem")
		t.Setenv("PLATFORMCTL_CLIENT_KEY", "/x/client-key.pem")

		ctx, err := AutoDetectContext()
		if err != nil {
			t.Fatalf("AutoDetectContext() error = %v", err)
		}
		if ctx.Type != ContextTypeRemote || ctx.Name != "remote-auto" {
			t.Fatalf("context = %s/%s, want remote-auto/remote", ctx.Name, ctx.Type)
		}
		want := RemoteContext{
			Server:     "https://cov964.example:8443",
			CACert:     "/x/ca.pem",
			ClientCert: "/x/client.pem",
			ClientKey:  "/x/client-key.pem",
		}
		got := *ctx.Remote
		if got.Server != want.Server || got.CACert != want.CACert || got.ClientCert != want.ClientCert || got.ClientKey != want.ClientKey {
			t.Errorf("remote = %+v, want %+v", got, want)
		}
	})

	t.Run("nothing configured", func(t *testing.T) {
		t.Setenv("PLATFORMCTL_SERVER", "")

		_, err := AutoDetectContext()
		var detectErr ErrAutoDetectionFailed
		if !errors.As(err, &detectErr) {
			t.Fatalf("error = %v, want ErrAutoDetectionFailed", err)
		}
		if !strings.Contains(detectErr.Reason, "no remote server configured") {
			t.Errorf("Reason = %q", detectErr.Reason)
		}
	})
}
