package diskimage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
)

// The rpi5 control-plane template is shipped (experimental), so --model rpi5
// --role control-plane resolves to it instead of being refused (#1701).
func TestRoleTemplate_RPi5ControlPlane(t *testing.T) {
	t.Chdir(repoRoot)
	got, err := roleTemplate("rpi", "rpi5", "control-plane", "")
	if err != nil {
		t.Fatalf("roleTemplate(rpi, rpi5, control-plane): %v", err)
	}
	want := filepath.Join("configs", "platform", "templates", "dedicated", "raspberrypi", "rpi5", "control-plane.yaml")
	if got != want {
		t.Errorf("roleTemplate(rpi, rpi5, control-plane) = %q, want %q", got, want)
	}
}

func TestRoleTemplate_UnderPlatformConfigDir(t *testing.T) {
	dir := t.TempDir()
	want := filepath.Join(dir, "templates", "dedicated", "raspberrypi", "rpi5", "control-plane.yaml")
	if err := os.MkdirAll(filepath.Dir(want), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(want, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PLATFORM_CONFIG_DIR", dir)
	got, err := roleTemplate("rpi", "rpi5", "control-plane", "")
	if err != nil {
		t.Fatalf("roleTemplate(rpi, rpi5, control-plane): %v", err)
	}
	if got != want {
		t.Errorf("roleTemplate(rpi, rpi5, control-plane) = %q, want %q", got, want)
	}

	t.Setenv("PLATFORM_CONFIG_DIR", t.TempDir())
	_, err = roleTemplate("rpi", "rpi5", "control-plane", "")
	var refused ErrRoleTemplate
	if !errors.As(err, &refused) {
		t.Errorf("roleTemplate with an empty PLATFORM_CONFIG_DIR = %v, want ErrRoleTemplate", err)
	}
}

// The help of --role names each model and role that has a shipped template,
// and no other. A file that is no host role (gatewayd.yaml,
// desk-overrides.yaml) is one roleTemplate does not build from.
func TestCreateRoleHelpNamesEveryShippedTemplate(t *testing.T) {
	t.Chdir(repoRoot)
	t.Setenv("PLATFORM_CONFIG_DIR", "")

	type build struct{ model, role string }
	shipped := map[build]bool{}
	files, err := filepath.Glob(cli.PlatformTemplatePath("dedicated", "raspberrypi", "*", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		b := build{
			model: filepath.Base(filepath.Dir(file)),
			role:  strings.TrimSuffix(filepath.Base(file), ".yaml"),
		}
		if _, ok := templateRoles[installer.HostRole(b.role)]; !ok {
			continue
		}
		if _, err := roleTemplate("rpi", b.model, b.role, ""); err != nil {
			t.Errorf("%s is shipped but not built: %v", file, err)
		}
		shipped[b] = true
	}
	if len(shipped) == 0 {
		t.Fatal("no shipped Raspberry Pi role template found")
	}

	usage := newCreateCommand(nil).Flags().Lookup("role").Usage
	_, list, _ := strings.Cut(usage, "(")
	list, _, ok := strings.Cut(list, ")")
	if !ok {
		t.Fatalf("the help of --role lists no templates in parentheses: %q", usage)
	}
	// "<role> on <model>, <model> and <model>, <role> on <model>"
	named := map[build]bool{}
	words := strings.Fields(strings.ReplaceAll(list, ",", " "))
	role := ""
	for i, word := range words {
		switch {
		case word == "on" || word == "and":
		case i+1 < len(words) && words[i+1] == "on":
			role = word
		default:
			named[build{model: word, role: role}] = true
		}
	}

	for b := range shipped {
		if !named[b] {
			t.Errorf("the help of --role leaves out %s on %s: %q", b.role, b.model, usage)
		}
	}
	for b := range named {
		if !shipped[b] {
			t.Errorf("the help of --role names %s on %s, which has no template: %q", b.role, b.model, usage)
		}
	}
}

func writePlatformTemplate(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A set PLATFORM_CONFIG_DIR must hold the disk-image media template: the
// in-tree public templates are never a fallback, its templates are the ones
// selected, and an explicit --platform-config bypasses it.
func TestISOConfig_PlatformConfigDir(t *testing.T) {
	t.Run("empty configured root is refused even with in-tree templates", func(t *testing.T) {
		t.Chdir(repoRoot)
		dir := t.TempDir()
		t.Setenv("PLATFORM_CONFIG_DIR", dir)
		for _, target := range []string{"rpi", ""} {
			_, err := (&mediaFlags{}).isoConfig(target, "")
			var missing *cli.ErrPlatformTemplateMissing
			if !errors.As(err, &missing) {
				t.Fatalf("isoConfig(%q) with an empty PLATFORM_CONFIG_DIR = %v, want ErrPlatformTemplateMissing", target, err)
			}
			want := filepath.Join("single-node", "default.yaml")
			if !strings.HasPrefix(missing.Path, dir+string(filepath.Separator)) || !strings.HasSuffix(missing.Path, want) {
				t.Errorf("isoConfig(%q) missing path = %q, want under %q ending in %q", target, missing.Path, dir, want)
			}
		}
	})

	t.Run("configured root template is selected", func(t *testing.T) {
		t.Chdir(repoRoot)
		dir := t.TempDir()
		single := filepath.Join(dir, "templates", "single-node", "default.yaml")
		rpi4 := filepath.Join(dir, "templates", "single-node", "raspberrypi", "rpi4", "default.yaml")
		writePlatformTemplate(t, single)
		writePlatformTemplate(t, rpi4)
		t.Setenv("PLATFORM_CONFIG_DIR", dir)
		for target, want := range map[string]string{"qemu-virt": single, "rpi": rpi4} {
			cfg, err := (&mediaFlags{}).isoConfig(target, "")
			if err != nil {
				t.Fatalf("isoConfig(%q): %v", target, err)
			}
			if cfg.PlatformConfigFile != want {
				t.Errorf("isoConfig(%q) PlatformConfigFile = %q, want %q", target, cfg.PlatformConfigFile, want)
			}
		}
	})

	t.Run("explicit platform config bypasses the configured root", func(t *testing.T) {
		t.Chdir(repoRoot)
		explicit := filepath.Join(t.TempDir(), "platform.yaml")
		writePlatformTemplate(t, explicit)
		t.Setenv("PLATFORM_CONFIG_DIR", t.TempDir())
		cfg, err := (&mediaFlags{platformConfig: explicit}).isoConfig("rpi", "")
		if err != nil {
			t.Fatalf("isoConfig with --platform-config: %v", err)
		}
		if cfg.PlatformConfigFile != explicit {
			t.Errorf("PlatformConfigFile = %q, want %q", cfg.PlatformConfigFile, explicit)
		}
	})
}
