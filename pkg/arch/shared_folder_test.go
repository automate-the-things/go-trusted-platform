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

package arch_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// sharedFolderFile is the one file that may name a QEMU shared-folder device:
// it holds the lists the command builder and the monitor refuse by.
const sharedFolderFile = "pkg/qemu/shared_folder.go"

// sharedFolderName matches the text that gives a guest a folder of its host.
// It is spelled out, never taken from pkg/qemu, so a name dropped there does
// not leave this check too.
var sharedFolderName = regexp.MustCompile(
	`virtio-9p|vhost-user-(?:fs|device|test-device)|usb-mtp|vvfat|virtfs|\bfsdev\b|(?:^|[=:])fat:|,(?:smb|tftp)=`)

// sharedFolderLiterals returns "file:line: text" for each text constant of a
// Go file that names a shared-folder device.
func sharedFolderLiterals(name string, src any) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var found []string
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if text, err := strconv.Unquote(lit.Value); err == nil && sharedFolderName.MatchString(text) {
			found = append(found, fset.Position(lit.Pos()).String()+": "+lit.Value)
		}
		return true
	})
	return found, nil
}

// TestGuests_NoSharedFolderDevice fails for each text constant of pkg/ and
// cmd/ that names a shared-folder device outside sharedFolderFile.
func TestGuests_NoSharedFolderDevice(t *testing.T) {
	t.Parallel()

	root := moduleRoot(t)
	allowed := 0
	for _, tree := range []string{"pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, tree), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			found, err := sharedFolderLiterals(path, nil)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if filepath.ToSlash(rel) == sharedFolderFile {
				allowed = len(found)
				return nil
			}
			for _, f := range found {
				t.Errorf("%s names a shared folder of the host; no guest gets one, and only %s names the devices", f, sharedFolderFile)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if allowed == 0 {
		t.Errorf("%s names no device: the scan or the file moved", sharedFolderFile)
	}
}

// TestGuests_DetectsSyntheticSharedFolder proves the scan catches each way to
// share a folder and passes the devices a guest does get.
func TestGuests_DetectsSyntheticSharedFolder(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]int{
		"virtio-9p-pci,fsdev=f0":        1,
		"vhost-user-fs-pci":             1,
		"vhost-user-device-pci":         1,
		"vhost-user-test-device-pci":    1,
		"usb-mtp":                       1,
		"driver=vvfat":                  1,
		"-virtfs":                       1,
		"-fsdev":                        1,
		"file=fat:rw:/srv":              1,
		"fat:/srv":                      1,
		"user,id=net0,smb=/srv":         1,
		"user,id=net0,tftp=/srv":        1,
		"virtio-blk-pci":                0,
		"virtio-net-pci,netdev=net0":    0,
		"vhost-user-blk-pci":            0,
		"user,id=net0,hostfwd=tcp::1-:": 0,
	} {
		found, err := sharedFolderLiterals("x.go", "package x\n\nvar v = "+strconv.Quote(text)+"\n")
		if err != nil {
			t.Fatal(err)
		}
		if len(found) != want {
			t.Errorf("%q: found %v, want %d", text, found, want)
		}
	}
}
