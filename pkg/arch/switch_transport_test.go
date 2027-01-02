package arch

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// switchDriverTrees hold the drivers of both switch families.
var switchDriverTrees = []string{"pkg/switch", "pkg/sdn/fabric"}

// switchTransportTree is where a connection to a switch is opened.
const switchTransportTree = "pkg/switch/transport"

// connectingImports are packages whose use opens a connection, or loads the
// credential or the pin for one. An entry covers the packages beneath it.
var connectingImports = []string{
	"crypto/tls",
	"golang.org/x/crypto/ssh",
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh",
	"github.com/jeremyhahn/go-xkms/sdk/go/ssh",
	"github.com/quic-go/quic-go",
	"google.golang.org/grpc",
	"net/http",
	"net/rpc",
	"os/exec",
}

// connectionsOpened returns what in a Go source file opens a connection: an
// import of connectingImports, or a use of a dialer of package net.
func connectionsOpened(name string, src any) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var found []string
	netName := ""
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		if path == "net" {
			netName = "net"
			if spec.Name != nil {
				netName = spec.Name.Name
			}
			if netName == "." {
				found = append(found, "dot import of net")
			}
		}
		for _, banned := range connectingImports {
			if path == banned || strings.HasPrefix(path, banned+"/") {
				found = append(found, "import "+path)
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if x, ok := sel.X.(*ast.Ident); ok && netName != "" && x.Name == netName && strings.HasPrefix(sel.Sel.Name, "Dial") {
			found = append(found, "net."+sel.Sel.Name)
		}
		return true
	})
	return found, nil
}

// TestSwitchDrivers_OpenNoConnectionThemselves holds both driver families to
// the seam: only a transport opens a connection to a switch (SPEC row
// switch-transport).
func TestSwitchDrivers_OpenNoConnectionThemselves(t *testing.T) {
	root := repoRoot(t)
	for _, tree := range switchDriverTrees {
		files := 0
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(tree)), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if d.IsDir() {
				if filepath.ToSlash(rel) == switchTransportTree {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
				return nil
			}
			files++
			found, err := connectionsOpened(path, nil)
			if err != nil {
				return err
			}
			for _, what := range found {
				t.Errorf("%s opens a connection of its own (%s); use a transport of %s", rel, what, switchTransportTree)
			}
			return nil
		})
		require.NoError(t, err)
		require.NotZero(t, files, "no Go files under %s: the check looks at nothing", tree)
	}
}

// TestConnectionsOpened_Finds shows that the check sees each way to open a
// connection, and leaves the rest of package net alone.
func TestConnectionsOpened_Finds(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []string
	}{
		{"ssh", `package p; import _ "golang.org/x/crypto/ssh"`, []string{"import golang.org/x/crypto/ssh"}},
		{
			"xkms session", `package p; import _ "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/session"`,
			[]string{"import github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/session"},
		},
		{"dial", `package p; import "net"; var _, _ = net.Dial("tcp", "")`, []string{"net.Dial"}},
		{"dialer", `package p; import n "net"; var _ n.Dialer`, []string{"net.Dialer"}},
		{"dot", `package p; import . "net"; var _ IP`, []string{"dot import of net"}},
		{"address", `package p; import "net"; var _ = net.ParseIP("")`, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			found, err := connectionsOpened(tc.name+".go", tc.src)
			require.NoError(t, err)
			require.Equal(t, tc.want, found)
		})
	}
}
