package arch

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// generatedGoDir is the only directory protoc writes the Go code of
// pkg/api/grpc/proto to.
const generatedGoDir = "sdk/go/gen/"

// platformProtoDir holds the contract that generatedGoDir is generated from.
const platformProtoDir = "pkg/api/grpc/proto/"

// workNoteRe matches a note about work to come that names no issue: a phase
// of a plan, or an adapter that nobody wrote.
var workNoteRe = regexp.MustCompile(`TODO` + `(\(phase-\d+\)|: Implement\b)`)

// leftoverFile reports why the repository must not hold rel, or "" when it
// may: a file no build reads, a copy of a file that has one home, or the
// output of a run.
func leftoverFile(rel string) string {
	switch {
	case strings.HasSuffix(rel, ".disabled"):
		return "no build reads it; a test belongs in a _test.go file"
	case path.Base(rel) == "docker-bake.hcl" && rel != "docker-bake.hcl":
		return "a copy of docker-bake.hcl at the root, which make and CI build from"
	case strings.Contains(rel, "/references-tmp/"):
		return "a temporary copy; the example is examples/docker/localhost"
	case strings.HasPrefix(rel, platformProtoDir) && strings.HasSuffix(rel, ".go"):
		return "generated code belongs in " + generatedGoDir
	case rel == "pkg/iso/configs/installer.yaml":
		return "the ISO builder generates it"
	case strings.HasPrefix(rel, "pkg/webservice/v1/test/trusted-data/"):
		return "the output of a test run"
	}
	return ""
}

// presentTreeFiles returns the files of the repository that exist in the
// working tree.
func presentTreeFiles(t *testing.T, root string) []string {
	t.Helper()
	all, err := vethTreeFiles(root)
	require.NoError(t, err)
	var files []string
	for _, rel := range all {
		if _, statErr := os.Lstat(filepath.Join(root, filepath.FromSlash(rel))); statErr == nil {
			files = append(files, filepath.ToSlash(rel))
		}
	}
	require.Contains(t, files, "go.mod", "the file list does not cover the repository")
	return files
}

// TestTreeHoldsNoLeftoverFiles requires the tree to hold no copy, generated
// output or disabled test beside the file that is used.
func TestTreeHoldsNoLeftoverFiles(t *testing.T) {
	t.Parallel()
	var findings []string
	for _, rel := range presentTreeFiles(t, repoRoot(t)) {
		if reason := leftoverFile(rel); reason != "" {
			findings = append(findings, rel+": "+reason)
		}
	}
	require.Empty(t, findings)
}

// TestLeftoverFileKeepsTheFilesInUse pins both sides of leftoverFile: the
// files that make, CI and the generators use pass, their copies do not.
func TestLeftoverFileKeepsTheFilesInUse(t *testing.T) {
	t.Parallel()
	for _, rel := range []string{
		"docker-bake.hcl",
		"examples/docker/localhost/docker-compose.yml",
		"pkg/api/grpc/proto/kms.proto",
		"sdk/go/gen/kms.pb.go",
		"pkg/iso/configs/config.installer.server.yaml",
		"pkg/webservice/v1/test/helpers.go",
	} {
		require.Empty(t, leftoverFile(rel), rel)
	}
	for _, rel := range []string{
		"build/docker/x/docker-bake.hcl",
		"build/docker/x/references-tmp/localhost/README.md",
		"pkg/api/grpc/proto/kms.pb.go",
		"pkg/iso/configs/installer.yaml",
		"pkg/webservice/v1/test/trusted-data/etc/config.yaml",
		"pkg/x/x_test.go.disabled",
	} {
		require.NotEmpty(t, leftoverFile(rel), rel)
	}
}

// TestNotesOnMissingWorkSayWhatIsMissing requires a comment about work that is
// not done to say what is missing today, not to name a phase or an adapter.
func TestNotesOnMissingWorkSayWhatIsMissing(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	var findings []string
	for _, rel := range presentTreeFiles(t, root) {
		if !strings.HasSuffix(rel, ".go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		require.NoError(t, err, rel)
		for _, note := range workNoteRe.FindAllString(string(data), -1) {
			findings = append(findings, rel+": "+note)
		}
	}
	require.Empty(t, findings)
}

// TestWailsConfigNamesNoMissingFrontend requires cmd/platformctl/wails.json to
// run no frontend command while the directory holds no frontend sources.
func TestWailsConfigNamesNoMissingFrontend(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(repoRoot(t), "cmd", "platformctl")
	data, err := os.ReadFile(filepath.Join(dir, "wails.json"))
	require.NoError(t, err)
	var config map[string]any
	require.NoError(t, json.Unmarshal(data, &config))
	require.Equal(t, "platformctl", config["name"])

	if _, err := os.Stat(filepath.Join(dir, "frontend", "package.json")); err == nil {
		return
	}
	for key := range config {
		require.False(t, strings.HasPrefix(key, "frontend:") || key == "wailsjsdir",
			"wails.json sets %s, but cmd/platformctl/frontend has no package.json", key)
	}
}

// TestSDKPackageHasOneComment requires the package comment of sdk/go to stand
// in doc.go only: go doc joins the comments of every file.
func TestSDKPackageHasOneComment(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join(repoRoot(t), "sdk", "go", "*.go"))
	require.NoError(t, err)
	var commented []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, parseErr := parser.ParseFile(token.NewFileSet(), file, nil, parser.PackageClauseOnly|parser.ParseComments)
		require.NoError(t, parseErr)
		if parsed.Doc != nil {
			commented = append(commented, filepath.Base(file))
		}
	}
	require.Equal(t, []string{"doc.go"}, commented)
}

// TestDevcontainerEntrypointHasNoCacheBuster requires the entrypoint to carry
// no line that exists only to change the file's digest.
func TestDevcontainerEntrypointHasNoCacheBuster(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "build", "docker", "devcontainer", "entrypoint.sh"))
	require.NoError(t, err)
	require.NotRegexp(t, `(?i)cache.?bust`, string(data))
}
