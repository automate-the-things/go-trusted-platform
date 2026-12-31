package arch

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// sdnTopologyAddressPaths are the SDN container topology, its setup script
// and the mock BGP tests. Each is a file or a directory whose regular files
// are all read, whatever their extension (#2350).
var sdnTopologyAddressPaths = []string{
	"test/integration/sdn/setup.sh",
	"test/integration/sdn/topology",
	"test/integration/sdn/mock_bgp",
}

// TestSDNTopologyFilesCarryNoPrivateAddresses requires the SDN topology
// files to carry no RFC 1918 address: the repository is public, and the
// topology uses RFC 5737 or 198.18/15 networks.
func TestSDNTopologyFilesCarryNoPrivateAddresses(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	var findings []string
	for _, rel := range sdnTopologyAddressPaths {
		top := filepath.Join(root, filepath.FromSlash(rel))
		_, err := os.Stat(top)
		require.NoError(t, err, "%s is missing", rel)
		err = filepath.WalkDir(top, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !d.Type().IsRegular() {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			name, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			findings = append(findings, privateAddressFindings(filepath.ToSlash(name), string(data))...)
			return nil
		})
		require.NoError(t, err, rel)
	}
	require.Empty(t, findings, "SDN topology files must use RFC 5737 or 198.18/15 addresses, not RFC 1918")
}

// sdnTopologySubnetFiles are the files that declare the Docker networks of
// the SDN container topology.
var sdnTopologySubnetFiles = []string{
	"test/integration/sdn/setup.sh",
	"test/integration/sdn/topology/docker-compose.tmpl",
	"test/integration/sdn/topology/presets.go",
}

// composeRoots are the trees that hold the repository's compose files.
var composeRoots = []string{"build", "configs", "examples", "test"}

// subnetDecl matches an IPv4 subnet in a compose file or a topology preset.
var subnetDecl = regexp.MustCompile(`(?:subnet:\s*["']?|SetSubnet\(")([0-9.]+/[0-9]+)`)

// declaredSubnets returns the distinct subnets the file at rel declares.
func declaredSubnets(t *testing.T, root, rel string) []netip.Prefix {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	require.NoError(t, err)
	seen := make(map[netip.Prefix]bool)
	var subnets []netip.Prefix
	for _, match := range subnetDecl.FindAllStringSubmatch(string(data), -1) {
		subnet, err := netip.ParsePrefix(match[1])
		require.NoError(t, err, rel)
		if !seen[subnet] {
			seen[subnet] = true
			subnets = append(subnets, subnet)
		}
	}
	return subnets
}

// composeFiles returns the repository's compose files, relative to root.
func composeFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, tree := range composeRoots {
		err := filepath.WalkDir(filepath.Join(root, tree), func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			ext := filepath.Ext(path)
			if !d.Type().IsRegular() || (ext != ".yml" && ext != ".yaml") || !strings.Contains(d.Name(), "compose") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(rel))
			return nil
		})
		require.NoError(t, err, tree)
	}
	return files
}

// TestSDNTopologySubnetsOverlapNoComposeNetwork requires every SDN topology
// network to be disjoint from the networks of the repository's compose files:
// Docker refuses a bridge network that overlaps an existing one, so an
// overlap stops the topology on a host that runs the reference cluster
// (#3591).
func TestSDNTopologySubnetsOverlapNoComposeNetwork(t *testing.T) {
	root := repoRoot(t)
	const cluster = "configs/platform/cluster/docker-compose.yaml"
	composes := composeFiles(t, root)
	require.Contains(t, composes, cluster)
	require.NotEmpty(t, declaredSubnets(t, root, cluster))

	for _, topology := range sdnTopologySubnetFiles {
		subnets := declaredSubnets(t, root, topology)
		require.NotEmpty(t, subnets, "%s declares no subnet", topology)
		for _, compose := range composes {
			for _, used := range declaredSubnets(t, root, compose) {
				for _, subnet := range subnets {
					require.False(t, subnet.Overlaps(used), "%s: %s overlaps %s of %s", topology, subnet, used, compose)
				}
			}
		}
	}
}

// sdnPresetsSource declares the topology presets.
const sdnPresetsSource = "test/integration/sdn/topology/presets.go"

// networkSubnets maps the names of a topology's networks to their subnets.
type networkSubnets map[string]netip.Prefix

// overlaps returns the pairs of networks that share addresses.
func (n networkSubnets) overlaps() []string {
	var found []string
	names := slices.Sorted(maps.Keys(n))
	for i, a := range names {
		for _, b := range names[i+1:] {
			if n[a].Overlaps(n[b]) {
				found = append(found, fmt.Sprintf("%s %s overlaps %s %s", a, n[a], b, n[b]))
			}
		}
	}
	return found
}

// goPresetNetworks returns the networks of each preset that the Go source src
// registers in presetTopologies. The source is parsed, not imported: its
// package needs the integration build tag.
func goPresetNetworks(t *testing.T, src string) map[string]networkSubnets {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "presets.go", src, 0)
	require.NoError(t, err)

	values := make(map[string]ast.Expr)
	funcs := make(map[string]*ast.FuncDecl)
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			funcs[d.Name.Name] = d
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if v, ok := spec.(*ast.ValueSpec); ok && len(v.Names) == len(v.Values) {
					for i, name := range v.Names {
						values[name.Name] = v.Values[i]
					}
				}
			}
		}
	}
	text := func(expr ast.Expr) string {
		if ident, ok := expr.(*ast.Ident); ok {
			expr = values[ident.Name]
		}
		lit, ok := expr.(*ast.BasicLit)
		require.True(t, ok, "a preset name, network name or subnet is not a string constant")
		value, err := strconv.Unquote(lit.Value)
		require.NoError(t, err)
		return value
	}

	registry, ok := values["presetTopologies"].(*ast.CompositeLit)
	require.True(t, ok, "presetTopologies is not a map literal")
	presets := make(map[string]networkSubnets)
	for _, elt := range registry.Elts {
		entry, ok := elt.(*ast.KeyValueExpr)
		require.True(t, ok)
		fn, ok := entry.Value.(*ast.Ident)
		require.True(t, ok)
		require.Contains(t, funcs, fn.Name)
		networks := make(networkSubnets)
		ast.Inspect(funcs[fn.Name], func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || calledMethod(call) != "Build" {
				return true
			}
			settings, root := builderSettings(call)
			if root != "NewNetworkBuilder" {
				return true
			}
			require.Contains(t, settings, "SetName")
			require.Contains(t, settings, "SetSubnet")
			name := text(settings["SetName"])
			require.NotContains(t, networks, name, fn.Name)
			subnet, err := netip.ParsePrefix(text(settings["SetSubnet"]))
			require.NoError(t, err)
			networks[name] = subnet
			return true
		})
		presets[text(entry.Key)] = networks
	}
	return presets
}

// calledMethod returns the name of the method call calls, or "".
func calledMethod(call *ast.CallExpr) string {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		return sel.Sel.Name
	}
	return ""
}

// builderSettings walks a builder call chain down to the function it starts
// with. It returns the argument of each one-argument call and that function.
func builderSettings(call *ast.CallExpr) (map[string]ast.Expr, string) {
	settings := make(map[string]ast.Expr)
	for {
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			return settings, fun.Name
		case *ast.SelectorExpr:
			if len(call.Args) == 1 {
				settings[fun.Sel.Name] = call.Args[0]
			}
			next, ok := fun.X.(*ast.CallExpr)
			if !ok {
				return settings, ""
			}
			call = next
		default:
			return settings, ""
		}
	}
}

// setupPresetList matches the preset names of the setup script.
var setupPresetList = regexp.MustCompile(`(?m)^PRESET_TOPOLOGIES=\(([^)]*)\)`)

// setupPresetNetworks returns the networks of the compose file the setup
// script generates for each of its presets.
func setupPresetNetworks(t *testing.T) map[string]networkSubnets {
	t.Helper()
	script, err := os.ReadFile(filepath.Join(repoRoot(t), sdnSetupScript))
	require.NoError(t, err)
	list := setupPresetList.FindStringSubmatch(string(script))
	require.NotNil(t, list, "%s lists no presets", sdnSetupScript)

	s := newSDNSetup(t)
	presets := make(map[string]networkSubnets)
	for _, quoted := range strings.Fields(list[1]) {
		preset := strings.Trim(quoted, `"`)
		_, err := s.start(t, preset)
		require.NoError(t, err, preset)
		data, err := os.ReadFile(s.composeFile(preset))
		require.NoError(t, err)
		var compose struct {
			Networks map[string]struct {
				IPAM struct {
					Config []struct {
						Subnet string `yaml:"subnet"`
					} `yaml:"config"`
				} `yaml:"ipam"`
			} `yaml:"networks"`
		}
		require.NoError(t, yaml.Unmarshal(data, &compose), preset)
		networks := make(networkSubnets)
		for name, network := range compose.Networks {
			require.Len(t, network.IPAM.Config, 1, "%s: %s", preset, name)
			subnet, err := netip.ParsePrefix(network.IPAM.Config[0].Subnet)
			require.NoError(t, err, "%s: %s", preset, name)
			networks[name] = subnet
		}
		presets[preset] = networks
	}
	return presets
}

// TestSDNTopologySubnetsAgree requires the setup script to give each preset
// the networks the Go preset has, by name, and the networks of one preset to
// be disjoint: Docker refuses networks that overlap.
func TestSDNTopologySubnetsAgree(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile(filepath.Join(repoRoot(t), sdnPresetsSource))
	require.NoError(t, err)
	presets := goPresetNetworks(t, string(src))
	require.NotEmpty(t, presets)
	require.Equal(t, presets, setupPresetNetworks(t))
	for preset, networks := range presets {
		require.NotEmpty(t, networks, preset)
		require.Empty(t, networks.overlaps(), preset)
	}
}

// templateNetwork matches a network of the example in the compose template.
var templateNetwork = regexp.MustCompile(`(?m)^#   ([a-z-]+):\n#     driver: bridge\n#     ipam:\n#       config:\n#         - subnet: (\S+)$`)

// TestSDNTopologyTemplateSubnetsAgree requires the example in the compose
// template to give its networks the subnets of the three-node preset.
func TestSDNTopologyTemplateSubnetsAgree(t *testing.T) {
	root := repoRoot(t)
	src, err := os.ReadFile(filepath.Join(root, sdnPresetsSource))
	require.NoError(t, err)
	const template = "test/integration/sdn/topology/docker-compose.tmpl"
	data, err := os.ReadFile(filepath.Join(root, template))
	require.NoError(t, err)
	networks := make(networkSubnets)
	for _, match := range templateNetwork.FindAllStringSubmatch(string(data), -1) {
		networks[match[1]], err = netip.ParsePrefix(match[2])
		require.NoError(t, err, match[1])
	}
	require.Equal(t, goPresetNetworks(t, string(src))["three-node"], networks)
}

// TestSDNTopologyPresetsAreComparedOneByOne moves the underlay of one preset
// onto its management network. The file still declares the same set of
// subnets, so only a comparison per preset sees the change (#3783).
func TestSDNTopologyPresetsAreComparedOneByOne(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot(t), sdnPresetsSource))
	require.NoError(t, err)
	before, after, found := strings.Cut(string(src), "func ThreeNodeTopology()")
	require.True(t, found)
	moved := before + "func ThreeNodeTopology()" + strings.Replace(after, "198.18.210.0/24", "198.18.200.0/24", 1)

	want, got := goPresetNetworks(t, string(src)), goPresetNetworks(t, moved)
	require.NotEqual(t, want["three-node"], got["three-node"])
	require.Equal(t, []string{"management 198.18.200.0/24 overlaps underlay 198.18.200.0/24"}, got["three-node"].overlaps())
	delete(want, "three-node")
	delete(got, "three-node")
	require.Equal(t, want, got)
}

// sdnSetupScript manages the SDN container topology.
const sdnSetupScript = "test/integration/sdn/setup.sh"

// composeStub stands in for docker-compose: it logs each verb with the
// subnets of the file it is given, and fails "up" when COMPOSE_UP_FAILS is set.
const composeStub = `#!/bin/bash
file="$2" verb="$5" subnets=""
while read -r dash key value; do
    if [ "$dash $key" = "- subnet:" ]; then subnets+=" $value"; fi
done < "$file"
echo "$verb$subnets" >> "$COMPOSE_LOG"
if [ "$verb" = up ] && [ -n "$COMPOSE_UP_FAILS" ]; then exit 1; fi
`

// sdnSetup runs the SDN setup script against composeStub.
type sdnSetup struct {
	workDir string
	log     string
	env     []string
}

func newSDNSetup(t *testing.T) *sdnSetup {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	require.NoError(t, os.Mkdir(bin, 0o750))
	require.NoError(t, writeExecutable(filepath.Join(bin, "docker-compose"), []byte(composeStub), 0o700)) // #nosec G306 -- an executable stub
	s := &sdnSetup{workDir: filepath.Join(dir, "work"), log: filepath.Join(dir, "compose.log")}
	s.env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"TOPOLOGY_WORK_DIR="+s.workDir,
		"COMPOSE_PROJECT=sdn-test",
		"COMPOSE_LOG="+s.log,
	)
	return s
}

// composeFile returns the path of the preset's generated compose file.
func (s *sdnSetup) composeFile(preset string) string {
	return filepath.Join(s.workDir, preset, "docker-compose.yml")
}

// start runs "topology start" and returns the docker-compose calls it made.
func (s *sdnSetup) start(t *testing.T, preset string, env ...string) ([]string, error) {
	t.Helper()
	require.NoError(t, os.WriteFile(s.log, nil, 0o600))
	cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(repoRoot(t), sdnSetupScript), "topology", "start", preset) // #nosec G204 -- the repository's own script
	cmd.Env = append(append([]string{}, s.env...), env...)
	out, runErr := cmd.CombinedOutput()
	t.Logf("%s", out)
	calls, err := os.ReadFile(s.log)
	require.NoError(t, err)
	return strings.Split(strings.TrimSpace(string(calls)), "\n"), runErr
}

// TestSDNTopologyStartReplacesStaleComposeFile requires a start to replace the
// compose file an earlier, failed start left with the old ranges, after it
// removes what that start created (#3783).
func TestSDNTopologyStartReplacesStaleComposeFile(t *testing.T) {
	const (
		oldSubnets = " 198.18.100.0/24 198.18.200.0/24"
		newSubnets = " 198.18.210.0/24 198.18.200.0/24"
	)
	s := newSDNSetup(t)

	calls, err := s.start(t, "three-node", "COMPOSE_UP_FAILS=1")
	require.Error(t, err)
	require.Equal(t, []string{"up" + newSubnets}, calls)
	current, err := os.ReadFile(s.composeFile("three-node"))
	require.NoError(t, err)

	stale := strings.ReplaceAll(string(current), "198.18.210.", "198.18.100.")
	require.NotEqual(t, string(current), stale)
	require.NoError(t, os.WriteFile(s.composeFile("three-node"), []byte(stale), 0o600))

	calls, err = s.start(t, "three-node")
	require.NoError(t, err)
	require.Equal(t, []string{"down" + oldSubnets, "up" + newSubnets, "ps" + newSubnets}, calls)
	refreshed, err := os.ReadFile(s.composeFile("three-node"))
	require.NoError(t, err)
	require.Equal(t, string(current), string(refreshed))

	// A current file is kept, and a running topology is not taken down.
	calls, err = s.start(t, "three-node")
	require.NoError(t, err)
	require.Equal(t, []string{"up" + newSubnets, "ps" + newSubnets}, calls)
}
