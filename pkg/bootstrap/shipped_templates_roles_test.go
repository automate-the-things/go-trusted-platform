package bootstrap

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// serverBoardRoleTemplates names the template file bootstrap.yaml's
// templates map points each role at on a dedicated server board.
var serverBoardRoleTemplates = map[string]string{
	RoleControlPlane: "control-plane.yaml",
	RoleGateway:      "gateway.yaml",
	RoleWorker:       "compute.yaml",
}

// dedicatedServerBoards lists every <vendor>/<board> directory under
// root/dedicated except the Raspberry Pi tree, whose roles row #2614 owns
// (the reference architecture names no Pi gateway).
func dedicatedServerBoards(t *testing.T, root string) []string {
	t.Helper()
	dedicated := filepath.Join(root, "dedicated")
	vendors, err := os.ReadDir(dedicated)
	if err != nil {
		t.Fatalf("read %s: %v", dedicated, err)
	}
	var boards []string
	for _, vendor := range vendors {
		if !vendor.IsDir() || vendor.Name() == "raspberrypi" {
			continue
		}
		models, err := os.ReadDir(filepath.Join(dedicated, vendor.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", vendor.Name(), err)
		}
		for _, model := range models {
			if model.IsDir() {
				boards = append(boards, filepath.Join(vendor.Name(), model.Name()))
			}
		}
	}
	sort.Strings(boards)
	return boards
}

// missingServerBoardRoles returns, for each shipped server board, the role
// templates that are absent or do not load as a YAML mapping.
func missingServerBoardRoles(t *testing.T, root string) []string {
	t.Helper()
	var missing []string
	for _, board := range dedicatedServerBoards(t, root) {
		for _, role := range []string{RoleControlPlane, RoleGateway, RoleWorker} {
			rel := filepath.Join(board, serverBoardRoleTemplates[role])
			data, err := os.ReadFile(filepath.Join(root, "dedicated", rel))
			if err != nil {
				missing = append(missing, rel+": "+err.Error())
				continue
			}
			var doc map[string]any
			if err := yaml.Unmarshal(data, &doc); err != nil || len(doc) == 0 {
				missing = append(missing, rel+": does not load as a YAML mapping")
			}
		}
	}
	return missing
}

func TestShippedTemplates_EveryRoleEveryServerBoard(t *testing.T) {
	boards := dedicatedServerBoards(t, shippedTemplateRoot)
	if len(boards) == 0 {
		t.Fatal("no dedicated server board ships a template")
	}
	for _, m := range missingServerBoardRoles(t, shippedTemplateRoot) {
		t.Errorf("server board role template: %s", m)
	}
}

func TestShippedTemplates_EveryRoleEveryServerBoard_FlagsAMissingRole(t *testing.T) {
	root := t.TempDir()
	board := filepath.Join(root, "dedicated", "vendor", "board")
	if err := os.MkdirAll(board, 0o755); err != nil {
		t.Fatal(err)
	}
	pi := filepath.Join(root, "dedicated", "raspberrypi", "rpi4")
	if err := os.MkdirAll(pi, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"control-plane.yaml", "compute.yaml"} {
		if err := os.WriteFile(filepath.Join(board, name), []byte("platform: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	missing := missingServerBoardRoles(t, root)
	want := filepath.Join("vendor", "board", "gateway.yaml")
	if len(missing) != 1 || !strings.HasPrefix(missing[0], want) {
		t.Fatalf("missing = %q, want only %s (the Pi tree is not a server board)", missing, want)
	}
}
