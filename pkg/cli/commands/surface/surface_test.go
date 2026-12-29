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

package surface

// The guards of two public surfaces of docs/public-surface/surfaces.yaml
// (SPEC row public-surface-stability, docs/plans/2993.md slice 4):
//
//   - platformctl-commands (guard cli-command-golden): every command of the
//     tree pkg/cli/commands/root.go builds, with its flags, their types and defaults, is
//     written to testdata/commands.golden;
//   - platformctl-output (guard cli-json-golden): the field names and types
//     of every result a command prints are written to one file per package
//     under testdata/output/. --output yaml prints the fields of --output
//     json (pkg/cli tests that), so one file covers both, and
//     TestOutput_EveryPrintingCommandTakesJSONAndYAML keeps every command on
//     that printer.
//
// A renamed command, flag or field is then a reviewed diff of a golden
// file. Table output is for people and is not guarded.
//
// After the freeze both goldens are also compared with those of the last
// release (released_test.go), which a rewrite does not change.
//
// Rewrite the goldens from the code, then review and commit the diff (make
// update-public-surface runs this too):
//
//	go test -count=1 -tags "$(make -s print-build-tags)" \
//	  -run '^(TestCommandTree_MatchesGolden|TestJSONOutput_MatchesGolden|TestJSONOutput_EveryPrintedTypeIsListed)$' \
//	  ./pkg/cli/commands/surface -args -update
//
// The command tree depends on the build tags, so each golden records the tag
// set it was written under. A test binary built with another set (the FIPS,
// no-OPA or no-kubernetes legs) skips the comparison; the Makefile's default
// set (make print-build-tags) must equal the recorded one, so a change of
// the tag set without a rewrite fails.

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	// Its init builds the tree and sets commandtree.Root.
	_ "github.com/jeremyhahn/go-trusted-platform/pkg/cli/commands"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli/commands/internal/commandtree"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
)

var updateSurface = flag.Bool("update", false, "rewrite the public-surface golden files of platformctl (testdata/commands.golden, testdata/output/) from the code")

const (
	surfaceModulePath   = "github.com/jeremyhahn/go-trusted-platform"
	surfaceDir          = "pkg/cli/commands/surface/"
	surfaceCLIPackage   = surfaceModulePath + "/pkg/cli/commands"
	commandsGoldenPath  = "testdata/commands.golden"
	jsonGoldenDir       = "testdata/output"
	goldenTagsPrefix    = "# build tags: "
	cliPrinterPrint     = "(*" + surfaceModulePath + "/pkg/cli.Printer).Print"
	cliBaseOutput       = "(*" + surfaceModulePath + "/pkg/cli.BaseCommand).Output"
	cliTableData        = surfaceModulePath + "/pkg/cli.TableData"
	jsonEncoderEncode   = "(*encoding/json.Encoder).Encode"
	jsonNewEncoder      = "encoding/json.NewEncoder"
	surfaceRewriteUsage = "rewrite with: go test -count=1 -tags \"$(make -s print-build-tags)\" -run '^(TestCommandTree_MatchesGolden|TestJSONOutput_MatchesGolden|TestJSONOutput_EveryPrintedTypeIsListed)$' ./pkg/cli/commands/surface -args -update, then review the diff"
)

// machineDependentFlags are the flags whose default the machine decides:
// the golden carries the placeholder, never the value. Each must exist.
var machineDependentFlags = map[string]string{
	"platformctl iso test all --cpus":           "<host cpu count>",
	"platformctl iso test boot --cpus":          "<host cpu count>",
	"platformctl iso test client-server --cpus": "<host cpu count, at most 8>",
	"platformctl iso test firstboot --cpus":     "<host cpu count>",
	"platformctl iso test install --cpus":       "<host cpu count>",
	"platformctl iso test pxe --cpus":           "<host cpu count>",
}

// TestCommandTree_MatchesGolden compares every command of the platformctl
// tree, with its aliases, flags, flag types and defaults, with
// testdata/commands.golden.
//
// Public surface guard: cli-command-golden.
func TestCommandTree_MatchesGolden(t *testing.T) {
	tags := surfaceTagGate(t, commandsGoldenPath)
	if os.Getenv(commandTreeChildEnv) == "" {
		runCommandTreeChild(t)
		testutil.CheckReleasedGolden(t, "cli-command-golden", commandFacts, surfaceDir+commandsGoldenPath)
		return
	}
	got, err := commandTreeText(commandtree.Root, tags)
	if err != nil {
		t.Fatal(err)
	}
	compareGolden(t, commandsGoldenPath, got)
}

// commandTreeChildEnv marks the child process of the test binary that
// compares the command tree.
const commandTreeChildEnv = "SURFACE_COMMAND_TREE_CHILD"

// runCommandTreeChild runs TestCommandTree_MatchesGolden in a child process
// of the test binary without any PLATFORMCTL_* variable or NO_COLOR:
// pkg/cli/commands reads them for flag defaults in its init, before a test
// could clear them, so the parent's tree depends on the environment.
func runCommandTreeChild(t *testing.T) {
	t.Helper()
	args := []string{"-test.run=^TestCommandTree_MatchesGolden$", "-test.count=1", "-test.v=true"}
	if *updateSurface {
		args = append(args, "-update")
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(surfaceChildEnv(os.Environ()), commandTreeChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the command tree comparison, run without PLATFORMCTL_* and NO_COLOR, failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestCommandTree_MatchesGolden") {
		t.Fatalf("the command tree comparison did not run in the child process:\n%s", out)
	}
}

// surfaceChildEnv is env without the variables that change platformctl's
// flag defaults.
func surfaceChildEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "PLATFORMCTL_") || name == "NO_COLOR" || name == commandTreeChildEnv {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// TestCommandTree_IgnoresEnvironment: the comparison passes with an
// environment that changes a flag default.
func TestCommandTree_IgnoresEnvironment(t *testing.T) {
	surfaceTagGate(t, commandsGoldenPath)
	if *updateSurface {
		t.Skip("the goldens are being rewritten")
	}
	t.Setenv("PLATFORMCTL_OUTPUT", "json")
	t.Setenv("NO_COLOR", "1")
	runCommandTreeChild(t)
}

// TestJSONOutput_MatchesGolden compares the JSON field names and types of
// every result listed in testdata/output/ with the types the code prints.
//
// Public surface guard: cli-json-golden.
func TestJSONOutput_MatchesGolden(t *testing.T) {
	tags := surfaceTagGate(t, commandsGoldenPath)
	a := loadJSONSurface(t, tags)
	if *updateSurface {
		writeJSONGoldens(t, a, tags)
	}
	golden := readJSONGoldens(t)
	for _, file := range sortedKeys(golden) {
		listed := golden[file].prints
		got := a.render(file, listed, tags)
		want := golden[file].text
		if shapeSection(got) != shapeSection(want) {
			t.Errorf("%s/%s: the JSON shape of a printed result changed:\n%s\n%s", jsonGoldenDir, file, lineDiff(shapeSection(want), shapeSection(got)), surfaceRewriteUsage)
		}
	}
	testutil.CheckReleasedGolden(t, "cli-json-golden", outputFactsOf, surfaceDir+jsonGoldenDir+"/*.golden")
}

// TestJSONOutput_EveryPrintedTypeIsListed fails on a result a command
// prints whose type is in no file of testdata/output/, on a listed result
// no command prints any more, and on a print whose type the analysis cannot
// name.
func TestJSONOutput_EveryPrintedTypeIsListed(t *testing.T) {
	tags := surfaceTagGate(t, commandsGoldenPath)
	a := loadJSONSurface(t, tags)
	for _, u := range a.unresolved {
		t.Errorf("a printed value whose type is not known statically: %s; print a named type, or a variable assigned only named types", u)
	}
	if *updateSurface {
		writeJSONGoldens(t, a, tags)
		return
	}
	golden := readJSONGoldens(t)
	files := map[string]bool{}
	for f := range golden {
		files[f] = true
	}
	for f := range a.byFile {
		files[f] = true
	}
	for _, file := range sortedKeys(files) {
		listed := map[string]bool{}
		if g, ok := golden[file]; ok {
			for _, p := range g.prints {
				listed[p] = true
			}
		}
		printed := a.byFile[file]
		for _, name := range sortedKeys(printed) {
			if !listed[name] {
				t.Errorf("%s/%s does not list the printed result %q (printed at %s); %s", jsonGoldenDir, file, name, printed[name].pos, surfaceRewriteUsage)
			}
		}
		for _, name := range sortedKeys(listed) {
			if _, ok := printed[name]; !ok {
				t.Errorf("%s/%s lists %q, which no command prints any more; %s", jsonGoldenDir, file, name, surfaceRewriteUsage)
			}
		}
	}
}

// TestOutput_EveryPrintingCommandTakesJSONAndYAML fails on a command that
// prints no data through the printer of pkg/cli, on a function that encodes
// JSON or YAML itself, and on a branch or a printer for one format, unless
// the lists below give the reason. So --output json and --output yaml print
// the same fields, and one golden file covers both.
func TestOutput_EveryPrintingCommandTakesJSONAndYAML(t *testing.T) {
	facts := loadJSONSurface(t, surfaceTagGate(t, commandsGoldenPath)).output
	check := func(what string, found, listed map[string]string) {
		for _, name := range sortedKeys(found) {
			if listed[name] == "" {
				t.Errorf("%s: %q (%s); print through the printer of pkg/cli, or list it with the reason", what, name, found[name])
			}
		}
		for _, name := range sortedKeys(listed) {
			if _, ok := found[name]; !ok {
				t.Errorf("%s: %q is listed and no longer does; drop it from the list", what, name)
			}
		}
	}
	check("a command that prints no result", facts.silent, commandsWithoutResult)
	check("a function that encodes JSON or YAML itself", facts.encoders, ownEncoders)
	check("a branch or a printer for one output format", facts.oneFormat, oneFormatBranches)
}

// commandsWithoutResult are the commands that ignore --output json and yaml.
var commandsWithoutResult = map[string]string{
	"acme.newDownloadCommand download":                           returnsAnError,
	"acme.newRegisterCommand register":                           returnsAnError,
	"acme.newRenewCommand renew":                                 returnsAnError,
	"acme.newRotateKeyCommand rotate-key":                        returnsAnError,
	"admin.newClaimCommand claim":                                "a ceremony at the terminal; admin claim-status has the result",
	"bmc.newConsoleCommand console":                              "an interactive terminal",
	"bootstrap.NewTrustCommand trust":                            reportsAnAction,
	"bootstrap.newCanonicalAutoCmd auto":                         reportsAnAction,
	"bootstrap.newCanonicalDaneCmd dane":                         reportsAnAction,
	"bootstrap.newCanonicalDirectCmd direct":                     reportsAnAction,
	"bootstrap.newCanonicalNoiseCmd noise":                       reportsAnAction,
	"bootstrap.newCanonicalSPKICmd spki":                         reportsAnAction,
	"bootstrap.newDeployCommand deploy":                          reportsAnAction,
	"bootstrap.newResolveCommand resolve":                        "prints the resolved YAML config files themselves",
	"bootstrap.newRunCommand run":                                "a report of the run and its plan for the operator; bootstrap discover and status have the nodes",
	"bootstrap.newTeardownCommand teardown":                      reportsAnAction,
	"ca.newCRLExportCommand export":                              "writes the CRL itself",
	"ceremony.newInitCommand init":                               "only returns an error that names the command to use",
	"commands.NewCompletionCommand completion":                   "prints a shell script",
	"commands.NewCredentialCommand v.use":                        returnsAnError,
	"commands.NewServiceCommand service":                         "prints its help",
	"commands.NewWipeCommand wipe":                               reportsAnAction,
	"commands.newAuthFactorRelabelCommand relabel":               reportsAnAction,
	"commands.newAuthFactorRemoveCommand remove":                 reportsAnAction,
	"commands.newAuthLoginCommand login":                         "shows the session token to the person who logs in; --save-token writes it for a program",
	"commands.newConfigReloadCommand reload":                     reportsAnAction,
	"commands.newConfigSetCommand set":                           reportsAnAction,
	"commands.newContextAddCommand add":                          reportsAnAction,
	"commands.newContextDeleteCommand delete":                    reportsAnAction,
	"commands.newContextUseCommand use":                          reportsAnAction,
	"db.NewDumpCommand dump":                                     "writes one YAML file for each entity; its --output is a directory",
	"diskimage.newAssembleCommand assemble":                      writesFiles,
	"diskimage.newCreateCommand create":                          writesFiles,
	"diskimage.newDisklessRootCommand diskless-root":             writesFiles,
	"diskimage.newNetbootCommand netboot":                        writesFiles,
	"diskimage.newNetbootInitfsCommand netboot-initfs":           writesFiles,
	"diskimage.newRPIEEPROMHSMCommandWithClients rpi-eeprom-hsm": "prints a signature in the form rpi-eeprom-digest reads",
	"diskimage.newTestBootCommand boot":                          reportsAnAction,
	"firstboot.NewCommand firstboot":                             reportsAnAction,
	"iam.newGroupAddMemberCommand add-member":                    reportsAnAction,
	"iam.newGroupRemoveMemberCommand remove-member":              reportsAnAction,
	"install.newConfiguredDiskCommand configured-disk":           "prints one device path for the installer's shell script",
	"install.newSystemCommand system":                            reportsAnAction,
	"install.newUKICommand uki":                                  reportsAnAction,
	"install.newUKIRebuildCommand uki-rebuild":                   reportsAnAction,
	"iso.createClientServerCommand client-server":                reportsAnAction,
	"iso.newModuleSigningKeyCommand module-signing-key":          reportsAnAction,
	"iso.newTestCommand all":                                     reportsAnAction,
	"iso.newTestCommand boot":                                    reportsAnAction,
	"iso.newTestCommand firstboot":                               reportsAnAction,
	"iso.newTestCommand install":                                 reportsAnAction,
	"iso.newTestPXECommand pxe":                                  reportsAnAction,
	"kms.newKeyBackendTestCommand backend-test":                  returnsAnError,
	"kms.newKeyCSRCommand csr":                                   "writes the PEM request itself",
	"kms.newKeyExportCommand export":                             returnsAnError,
	"kms.newKeyImportCommand import":                             returnsAnError,
	"kms.newKeyPolicySetCommand set":                             reportsAnAction,
	"kms.newKeyRevokeCommand revoke":                             reportsAnAction,
	"kms.newKeyUnwrapCommand unwrap":                             returnsAnError,
	"kms.newSecretsWatchCommand watch":                           returnsAnError,
	"kube.newClusterCommand verb + \" <name>\"":                  returnsAnError,
	"provision.newFetchConfigCommand fetch-config":               reportsAnAction,
	"provision.newInteractiveCommand interactive":                "shows a QR code and waits for a person",
	"sdn.newGatewayBGPCommand announce":                          reportsAnAction,
	"sdn.newGatewayBGPCommand withdraw":                          reportsAnAction,
	"sdn.newGatewayLBVIPCommand remove":                          reportsAnAction,
	"sdn.newOverlayMACCommand forget":                            reportsAnAction,
	"sdn.newOverlayVNICommand delete":                            reportsAnAction,
	"sdn.newZoneDeleteCommand delete":                            reportsAnAction,
	"tpm.newDestroyCommand destroy":                              returnsAnError,
	"tpm.newEnrollCommand enroll":                                returnsAnError,
	"tpm.newExtendCommand extend":                                returnsAnError,
	"tpm.newInstallCommand install":                              returnsAnError,
	"tpm.newPolicyCommand policy":                                returnsAnError,
	"tpm.newXKMSCommand xkms":                                    returnsAnError,
}

// The reasons that many commands share.
const (
	returnsAnError  = "only returns an error: the backend call it needs does not exist yet"
	reportsAnAction = "reports the action it took and has no data; its exit code says whether it worked"
	writesFiles     = "builds files and reports their paths in its build log"
)

// ownEncoders are the functions whose JSON or YAML is not printed.
var ownEncoders = map[string]string{
	"admin.(*claimClient).call":            "a request body",
	"bmc.doPost":                           "a request body",
	"bmc.writeEnrollBackup":                "a backup file",
	"compute.(*attestRequest).run":         "the evidence file that verify-attestation reads, which is JSON alone",
	"db.entityYAML":                        "the files db dump writes",
	"device.loadProfileConfig":             "the configuration of a request",
	"iso.ApplyNetworkConfig":               "a configuration file",
	"kube.WriteExecCredential":             "the answer kubectl reads from a credential plugin, whose form kubectl sets",
	"provision.decodeConfig":               "the configuration file fetch-config writes",
	"provision.sendConfigRequest":          "a request body",
	"registry.(*StatusResult).MarshalJSON": "the JSON form of a printed type, which YAML output also has",
	"registry.(unixSeconds).MarshalJSON":   "the JSON form of a printed type, which YAML output also has",
}

// oneFormatBranches are the branches and printers for one output format.
var oneFormatBranches = map[string]string{
	"attestation.(*runner).printVerdict": "writes --- between two YAML documents; the fields are the same",
	"commands.runContextAdd":             "prints that it added the context",
	"commands.runContextDelete":          "prints that it deleted the context",
	"commands.runContextUse":             "prints that it switched to the context",
	"compute.newAttestRequest":           "refuses YAML: the evidence is a file that verify-attestation reads as JSON",
	"switch.runListPorts":                "prints the table, after the branch for JSON and YAML",
	"switch.runPortStatus":               "prints the table, after the branch for JSON and YAML",
}

// ---------------------------------------------------------------------------
// Build tags.

// surfaceTagGate returns the build tags of this test binary. It fails when
// the Makefile's default tag set differs from the one the golden recorded,
// and skips when this binary was built with another set than the golden's.
func surfaceTagGate(t *testing.T, golden string) []string {
	t.Helper()
	running, err := runningBuildTags()
	if err != nil {
		t.Fatal(err)
	}
	makeTags, err := makefileBuildTags()
	if err != nil {
		t.Fatal(err)
	}
	if *updateSurface {
		if !sameTags(running, makeTags) {
			t.Fatalf("rewrite the goldens under the Makefile's tags %q; this test binary has %q", strings.Join(makeTags, " "), strings.Join(running, " "))
		}
		return running
	}
	recorded, err := goldenTags(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !sameTags(recorded, makeTags) {
		t.Fatalf("%s was written under the build tags %q, but make print-build-tags now prints %q; %s", golden, strings.Join(recorded, " "), strings.Join(makeTags, " "), surfaceRewriteUsage)
	}
	if !sameTags(running, recorded) {
		t.Skipf("this test binary has the build tags %q; the goldens are written under %q", strings.Join(running, " "), strings.Join(recorded, " "))
	}
	return running
}

func runningBuildTags() ([]string, error) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil, errors.New("the test binary carries no build info, so its build tags are unknown")
	}
	for _, s := range info.Settings {
		if s.Key == "-tags" {
			return normalTags(strings.Split(s.Value, ",")), nil
		}
	}
	return nil, nil
}

func buildFlagSet(key string) bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range info.Settings {
		if s.Key == key {
			return s.Value == "true"
		}
	}
	return false
}

// makefileBuildTags runs make print-build-tags with no WITH_* knob, so it
// prints the repository's default set whatever the job's environment.
func makefileBuildTags() ([]string, error) {
	root, err := surfaceRepoRoot()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("make", "-s", "--no-print-directory", "print-build-tags")
	cmd.Dir = root
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "WITH_") || strings.HasPrefix(key, "MAKE") || key == "MFLAGS" || key == "BUILD_TAGS" || key == "GO_BUILD_TAGS" {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("make print-build-tags in %s: %w: %s", root, err, strings.TrimSpace(stderr.String()))
	}
	return normalTags(strings.Fields(string(out))), nil
}

func goldenTags(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w; %s", path, err, surfaceRewriteUsage)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, goldenTagsPrefix); ok {
			return normalTags(strings.Fields(rest)), nil
		}
	}
	return nil, fmt.Errorf("%s has no %q line; %s", path, strings.TrimSpace(goldenTagsPrefix), surfaceRewriteUsage)
}

func normalTags(tags []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		out = append(out, tag)
	}
	sort.Strings(out)
	return out
}

func sameTags(a, b []string) bool {
	return strings.Join(a, " ") == strings.Join(b, " ")
}

func surfaceRepoRoot() (string, error) {
	root, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return "", fmt.Errorf("the repository root %s has no go.mod: %w", root, err)
	}
	return root, nil
}

// ---------------------------------------------------------------------------
// Golden files.

func goldenHeader(guard, what string, tags []string) string {
	return "# Public surface guard " + guard + " (docs/public-surface/surfaces.yaml).\n" +
		"# " + what + "\n" +
		"# Written by the tests of pkg/cli/commands/surface with -update; review the diff.\n" +
		goldenTagsPrefix + strings.Join(tags, " ") + "\n"
}

func compareGolden(t *testing.T, path, got string) {
	t.Helper()
	if *updateSurface {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v; %s", path, err, surfaceRewriteUsage)
	}
	if string(want) != got {
		t.Errorf("%s differs from the code:\n%s\n%s", path, lineDiff(string(want), got), surfaceRewriteUsage)
	}
}

// lineDiff names the lines only the golden has (removed) and the lines only
// the code has (added), in order.
func lineDiff(want, got string) string {
	count := func(s string) map[string]int {
		m := map[string]int{}
		for _, l := range strings.Split(s, "\n") {
			m[l]++
		}
		return m
	}
	var b strings.Builder
	const limit = 60
	n := 0
	emit := func(prefix, text string, other map[string]int) {
		for _, l := range strings.Split(text, "\n") {
			if other[l] > 0 {
				other[l]--
				continue
			}
			if n < limit {
				fmt.Fprintf(&b, "%s %s\n", prefix, l)
			}
			n++
		}
	}
	emit("removed:", want, count(got))
	emit("added:  ", got, count(want))
	if n > limit {
		fmt.Fprintf(&b, "... and %d more lines\n", n-limit)
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// The command tree.

var envInUsage = regexp.MustCompile(`\benv ([A-Z][A-Z0-9_]*)`)

// commandTreeText writes each command of the tree under root, depth first
// in name order, and its own flags in name order.
func commandTreeText(root *cobra.Command, tags []string) (string, error) {
	// Cobra adds the help command and the help and version flags when a
	// command first runs; add them now so the tree does not depend on
	// which test ran first.
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	var b strings.Builder
	b.WriteString(goldenHeader("cli-command-golden", "Every platformctl command, its aliases, and its own flags with their types and defaults.", tags))
	found := map[string]bool{}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.InitDefaultHelpFlag()
		c.InitDefaultVersionFlag()
		b.WriteString("\ncommand " + c.CommandPath())
		if len(c.Aliases) > 0 {
			aliases := append([]string(nil), c.Aliases...)
			sort.Strings(aliases)
			b.WriteString(" aliases=" + strings.Join(aliases, ","))
		}
		if c.Hidden {
			b.WriteString(" hidden")
		}
		if c.Deprecated != "" {
			b.WriteString(" deprecated")
		}
		b.WriteString("\n")
		var flags []*pflag.Flag
		c.LocalFlags().VisitAll(func(f *pflag.Flag) { flags = append(flags, f) })
		sort.Slice(flags, func(i, j int) bool { return flags[i].Name < flags[j].Name })
		for _, f := range flags {
			key := c.CommandPath() + " --" + f.Name
			def := f.DefValue
			if p, ok := machineDependentFlags[key]; ok {
				found[key] = true
				def = p
			} else {
				def = machinePlaceholders(f, def)
			}
			b.WriteString("  flag --" + f.Name)
			if f.Shorthand != "" {
				b.WriteString(" -" + f.Shorthand)
			}
			b.WriteString(" " + f.Value.Type() + " default=" + strconv.Quote(def))
			if c.PersistentFlags().Lookup(f.Name) != nil {
				b.WriteString(" persistent")
			}
			if f.Hidden {
				b.WriteString(" hidden")
			}
			if f.Deprecated != "" {
				b.WriteString(" deprecated")
			}
			if req := f.Annotations[cobra.BashCompOneRequiredFlag]; len(req) == 1 && req[0] == "true" {
				b.WriteString(" required")
			}
			b.WriteString("\n")
		}
		children := append([]*cobra.Command(nil), c.Commands()...)
		sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
		for _, child := range children {
			walk(child)
		}
	}
	walk(root)
	var missing []string
	for key := range machineDependentFlags {
		if !found[key] {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return "", fmt.Errorf("machineDependentFlags names flags the tree no longer has: %s", strings.Join(missing, ", "))
	}
	return b.String(), nil
}

// machinePlaceholders replaces in a default the values the machine decides:
// the home directory, the working directory, and a value read from an
// environment variable the flag's usage names.
func machinePlaceholders(f *pflag.Flag, def string) string {
	for _, m := range envInUsage.FindAllStringSubmatch(f.Usage, -1) {
		if v := os.Getenv(m[1]); v != "" && v == def {
			return "<env " + m[1] + ">"
		}
	}
	var pairs [][2]string
	if home, err := os.UserHomeDir(); err == nil && len(home) > 1 {
		pairs = append(pairs, [2]string{home, "<home>"})
	}
	if wd, err := os.Getwd(); err == nil && len(wd) > 1 {
		pairs = append(pairs, [2]string{wd, "<working directory>"})
	}
	sort.Slice(pairs, func(i, j int) bool { return len(pairs[i][0]) > len(pairs[j][0]) })
	for _, p := range pairs {
		def = strings.ReplaceAll(def, p[0], p[1])
	}
	return def
}

// ---------------------------------------------------------------------------
// The JSON output.
//
// A printed result is the argument of (*cli.Printer).Print, of a Print
// method of a local printer interface, of (*cli.BaseCommand).Output, or of
// (*json.Encoder).Encode on an encoder of os.Stdout (or of a writer
// parameter whose caller passes os.Stdout), in the non-test code of pkg/cli/commands/... . When
// that argument is an interface parameter of the enclosing function, that
// function prints too, and its callers' arguments are followed; when it is
// an interface variable, its assignments are. The packages are type-checked
// from source against the export data go list builds, under this binary's
// build tags.

type printedResult struct {
	pos  string
	typ  types.Type
	lit  *mapLiteral
	info *types.Info
	// proto is a proto message printed through its proto3 JSON mapping;
	// the proto file, not the Go struct tags, names its fields.
	proto bool
}

type mapLiteral struct {
	keys     []string
	vals     [][]mapValue // the values a key can have, one per assignment that reaches the print
	optional []bool       // a key not set on every path to the print
	from     string       // the function that returns the map, if not a literal
	open     bool         // also filled through a pointer, by a decoder: it has more keys than the code names
	rest     types.Type   // the type of the values of those other keys, when open
}

// mapValue is a value assigned to a key of a map, or an element of a list
// that is.
type mapValue struct {
	pos   token.Pos
	typ   types.Type
	lit   *mapLiteral // the keys, when it is a map mapOf follows
	elems []mapValue  // the elements, when it is a list elemsOf follows
	fail  string      // why its keys cannot be named, when the golden would miss some
}

type jsonSurface struct {
	byFile     map[string]map[string]printedResult
	unresolved []string
	// marshalers maps a type of a scanned package whose MarshalJSON
	// returns json.Marshal(v) to the static type of v.
	marshalers map[string]types.Type
	// output is what TestOutput_EveryPrintingCommandTakesJSONAndYAML checks.
	output *outputFacts
}

type checkedPackage struct {
	path  string
	files []*ast.File
	info  *types.Info
}

type callSite struct {
	pkg    *checkedPackage
	fn     *types.Func
	fnName string
	lit    *ast.FuncLit // the innermost function literal around the call
	call   *ast.CallExpr
	callee string // a declared function, by funcKey
	sig    string // a call of a function value, by funcValueKey
	sinkIf bool   // an interface Print method
}

var (
	jsonSurfaceOnce sync.Once
	jsonSurfaceVal  *jsonSurface
	jsonSurfaceErr  error
)

func loadJSONSurface(t *testing.T, tags []string) *jsonSurface {
	t.Helper()
	jsonSurfaceOnce.Do(func() {
		jsonSurfaceVal, jsonSurfaceErr = analyzeJSONSurface(tags)
	})
	if jsonSurfaceErr != nil {
		t.Fatal(jsonSurfaceErr)
	}
	return jsonSurfaceVal
}

type listedPackage struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	CgoFiles   []string
	Export     string
	DepOnly    bool
	Error      *struct{ Err string }
}

func analyzeJSONSurface(tags []string) (*jsonSurface, error) {
	root, err := surfaceRepoRoot()
	if err != nil {
		return nil, err
	}
	args := []string{"list", "-e", "-export", "-deps", "-json=ImportPath,Dir,GoFiles,CgoFiles,Export,DepOnly,Error"}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	if buildFlagSet("-race") {
		args = append(args, "-race")
	}
	args = append(args, "./pkg/cli/commands/...")
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	exports := map[string]string{}
	var targets []listedPackage
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p listedPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		if p.Error != nil && !p.DepOnly {
			return nil, fmt.Errorf("go list %s: %s", p.ImportPath, p.Error.Err)
		}
		exports[p.ImportPath] = p.Export
		if !p.DepOnly {
			targets = append(targets, p)
		}
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		f := exports[path]
		if f == "" {
			return nil, fmt.Errorf("go list built no export data for %s", path)
		}
		return os.Open(f)
	})
	var pkgs []*checkedPackage
	for _, p := range targets {
		cp := &checkedPackage{path: p.ImportPath}
		for _, name := range append(append([]string(nil), p.GoFiles...), p.CgoFiles...) {
			f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				return nil, err
			}
			cp.files = append(cp.files, f)
		}
		cp.info = &types.Info{
			Types: map[ast.Expr]types.TypeAndValue{},
			Defs:  map[*ast.Ident]types.Object{},
			Uses:  map[*ast.Ident]types.Object{},
		}
		var errs []string
		conf := types.Config{Importer: imp, FakeImportC: true, Error: func(err error) { errs = append(errs, err.Error()) }}
		_, _ = conf.Check(p.ImportPath, fset, cp.files, cp.info)
		if len(errs) > 0 {
			return nil, fmt.Errorf("type-check %s: %s", p.ImportPath, strings.Join(errs, "; "))
		}
		pkgs = append(pkgs, cp)
	}
	return collectPrints(fset, pkgs), nil
}

// outputFacts is how the commands choose and write their output format.
type outputFacts struct {
	// silent maps each command that never reaches a printer, as
	// "<package>.<function that builds it> <use>", to where it is built.
	silent map[string]string
	// encoders maps each function that encodes JSON or YAML itself, as
	// "<package>.<function>", to where it does.
	encoders map[string]string
	// oneFormat maps each function to where it has a condition or a case for
	// one of the two formats without the other, or makes a printer whose
	// format is a constant.
	oneFormat map[string]string
}

const (
	cobraCommand            = "github.com/spf13/cobra.Command"
	cliNewPrinter           = surfaceModulePath + "/pkg/cli.NewPrinter"
	cliNewPrinterWithWriter = surfaceModulePath + "/pkg/cli.NewPrinterWithWriter"
)

// dataEncoders are the calls that turn a value into JSON or YAML text.
var dataEncoders = map[string]bool{
	"encoding/json.Marshal":       true,
	"encoding/json.MarshalIndent": true,
	jsonNewEncoder:                true,
	"gopkg.in/yaml.v3.Marshal":    true,
	"gopkg.in/yaml.v3.NewEncoder": true,
}

// collectOutputFacts reads the output facts of the scanned packages. A
// command reaches a printer when its Run or RunE names a function that
// does, or that names one that does.
func collectOutputFacts(fset *token.FileSet, pkgs []*checkedPackage) *outputFacts {
	facts := &outputFacts{silent: map[string]string{}, encoders: map[string]string{}, oneFormat: map[string]string{}}
	// refs maps a function, a package variable or a parameter to the ones
	// it names, or that its callers pass for it.
	refs := map[types.Object]map[types.Object]bool{}
	refer := func(from, to types.Object) {
		if refs[from] == nil {
			refs[from] = map[types.Object]bool{}
		}
		refs[from][to] = true
	}
	named := func(info *types.Info, n ast.Node) []types.Object {
		var out []types.Object
		ast.Inspect(n, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				switch obj := info.Uses[id].(type) {
				case *types.Func:
					out = append(out, obj.Origin())
				case *types.Var:
					out = append(out, obj)
				}
			}
			return true
		})
		return out
	}
	type builtCommand struct {
		name, pos string
		run       []types.Object
	}
	var built []builtCommand

	for _, p := range pkgs {
		info := p.info
		rel := strings.TrimPrefix(strings.TrimPrefix(p.path, surfaceCLIPackage), "/")
		if rel == "" {
			rel = "commands"
		}
		scan := func(owner types.Object, name string, body ast.Node) {
			at := func(n ast.Node) string { return relPosition(fset.Position(n.Pos())) }
			for _, obj := range named(info, body) {
				refer(owner, obj)
			}
			ast.Inspect(body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					if len(n.Lhs) == len(n.Rhs) {
						for i, l := range n.Lhs {
							id, ok := l.(*ast.Ident)
							if !ok || info.ObjectOf(id) == nil {
								continue
							}
							for _, obj := range named(info, n.Rhs[i]) {
								refer(info.ObjectOf(id), obj)
							}
						}
					}
				case *ast.CallExpr:
					fn, ok := calledObject(n, info).(*types.Func)
					if !ok {
						break
					}
					if dataEncoders[funcKey(fn)] {
						facts.encoders[rel+"."+name] = at(n)
					}
					if key := funcKey(fn); (key == cliNewPrinter || key == cliNewPrinterWithWriter) && info.Types[n.Args[0]].Value != nil {
						facts.oneFormat[rel+"."+name] = at(n)
					}
					params := fn.Origin().Type().(*types.Signature).Params()
					for i, arg := range n.Args {
						if i < params.Len() {
							for _, obj := range named(info, arg) {
								refer(params.At(i), obj)
							}
						}
					}
				case *ast.IfStmt:
					if oneOfTwoFormats(info, []ast.Expr{n.Cond}) {
						facts.oneFormat[rel+"."+name] = at(n)
					}
				case *ast.CaseClause:
					if oneOfTwoFormats(info, n.List) {
						facts.oneFormat[rel+"."+name] = at(n)
					}
				case *ast.CompositeLit:
					t := info.TypeOf(n)
					if t == nil || namedOf(t) == nil || types.TypeString(namedOf(t), nil) != cobraCommand {
						break
					}
					cmd := builtCommand{pos: at(n)}
					use, runs := "", false
					for _, el := range n.Elts {
						kv, ok := el.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						switch types.ExprString(kv.Key) {
						case "Use":
							use = types.ExprString(kv.Value)
							if v := info.Types[kv.Value].Value; v != nil {
								use, _, _ = strings.Cut(constant.StringVal(v), " ")
							}
						case "Run", "RunE":
							runs = true
							cmd.run = append(cmd.run, named(info, kv.Value)...)
						}
					}
					if runs {
						cmd.name = rel + "." + name + " " + use
						built = append(built, cmd)
					}
				}
				return true
			})
		}
		for _, f := range p.files {
			for _, decl := range f.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if fn, _ := info.Defs[d.Name].(*types.Func); fn != nil && d.Body != nil {
						scan(fn, funcDisplay(fn), d.Body)
					}
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						if vs, ok := spec.(*ast.ValueSpec); ok && len(vs.Names) == len(vs.Values) {
							for i, v := range vs.Values {
								if obj := info.Defs[vs.Names[i]]; obj != nil {
									scan(obj, "var "+vs.Names[i].Name, v)
								}
							}
						}
					}
				}
			}
		}
	}

	prints := func(start []types.Object) bool {
		seen := map[types.Object]bool{}
		for queue := start; len(queue) > 0; {
			obj := queue[0]
			queue = queue[1:]
			if seen[obj] {
				continue
			}
			seen[obj] = true
			if fn, ok := obj.(*types.Func); ok {
				if key := funcKey(fn); key == cliPrinterPrint || key == cliBaseOutput || isInterfacePrint(fn) {
					return true
				}
			}
			for next := range refs[obj] {
				queue = append(queue, next)
			}
		}
		return false
	}
	for _, cmd := range built {
		if !prints(cmd.run) {
			facts.silent[cmd.name] = cmd.pos
		}
	}
	return facts
}

// oneOfTwoFormats reports whether the expressions name one of the output
// formats JSON and YAML without the other.
func oneOfTwoFormats(info *types.Info, exprs []ast.Expr) bool {
	found := map[string]bool{}
	for _, e := range exprs {
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				if c, ok := info.Uses[id].(*types.Const); ok && c.Pkg() != nil && c.Pkg().Path() == surfaceModulePath+"/pkg/cli" {
					found[c.Name()] = true
				}
			}
			return true
		})
	}
	return found["OutputFormatJSON"] != found["OutputFormatYAML"]
}

func funcKey(fn *types.Func) string {
	return fn.Origin().FullName()
}

// funcDisplay names a function without its package path.
func funcDisplay(fn *types.Func) string {
	sig, _ := fn.Type().(*types.Signature)
	if sig != nil && sig.Recv() != nil {
		return "(" + types.TypeString(sig.Recv().Type(), func(*types.Package) string { return "" }) + ")." + fn.Name()
	}
	return fn.Name()
}

// marshalerOf reads a MarshalJSON method declared in a scanned package. It
// returns the receiver type's name and, when the body is
// "return json.Marshal(v)", the static type of v; any other body gives a
// reason the JSON cannot be described. A declaration that is not a
// MarshalJSON method gives an empty name.
func marshalerOf(d *ast.FuncDecl, fn *types.Func, info *types.Info) (string, types.Type, string) {
	sig, _ := fn.Type().(*types.Signature)
	if d.Name.Name != "MarshalJSON" || sig == nil || sig.Recv() == nil {
		return "", nil, ""
	}
	recv := sig.Recv().Type()
	if p, ok := recv.(*types.Pointer); ok {
		recv = p.Elem()
	}
	n := namedOf(recv)
	if n == nil {
		return "", nil, ""
	}
	name := surfaceTypeString(n)
	if len(d.Body.List) != 1 {
		return name, nil, "the body is not return json.Marshal(v)"
	}
	ret, ok := d.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return name, nil, "the body is not return json.Marshal(v)"
	}
	call, ok := ast.Unparen(ret.Results[0]).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return name, nil, "the body is not return json.Marshal(v)"
	}
	m, ok := calledObject(call, info).(*types.Func)
	if !ok || m.Pkg() == nil || m.Pkg().Path() != "encoding/json" || m.Name() != "Marshal" {
		return name, nil, "the body is not return json.Marshal(v)"
	}
	t := info.TypeOf(call.Args[0])
	if t == nil {
		return name, nil, "the type of the marshalled value is unknown"
	}
	return name, t, ""
}

func collectPrints(fset *token.FileSet, pkgs []*checkedPackage) *jsonSurface {
	defs := map[*types.Var][]ast.Expr{}
	tuples := map[*types.Var]tupleDef{}
	elems := map[*types.Var][]ast.Expr{}
	var bodies []ast.Node // the declared functions and the function literals
	funcs := map[string]funcSource{}
	marshalers := map[string]types.Type{}
	var badMarshalers []string
	var calls []callSite
	for _, p := range pkgs {
		info := p.info
		for _, f := range p.files {
			ast.Inspect(f, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.FuncDecl, *ast.FuncLit:
					bodies = append(bodies, n)
				case *ast.AssignStmt:
					if len(n.Lhs) == len(n.Rhs) {
						for i, l := range n.Lhs {
							if ix, ok := ast.Unparen(l).(*ast.IndexExpr); ok {
								if id, ok := ast.Unparen(ix.X).(*ast.Ident); ok {
									if v, ok := info.Uses[id].(*types.Var); ok {
										elems[v] = append(elems[v], n.Rhs[i])
									}
								}
							}
							if id, ok := l.(*ast.Ident); ok {
								if v, ok := info.ObjectOf(id).(*types.Var); ok {
									defs[v] = append(defs[v], n.Rhs[i])
								}
							}
						}
					} else if len(n.Rhs) == 1 {
						if call, ok := ast.Unparen(n.Rhs[0]).(*ast.CallExpr); ok {
							for i, l := range n.Lhs {
								if id, ok := l.(*ast.Ident); ok {
									if v, ok := info.ObjectOf(id).(*types.Var); ok {
										tuples[v] = tupleDef{call: call, index: i}
									}
								}
							}
						}
					}
				case *ast.ValueSpec:
					if len(n.Names) == len(n.Values) {
						for i, id := range n.Names {
							if v, ok := info.Defs[id].(*types.Var); ok {
								defs[v] = append(defs[v], n.Values[i])
							}
						}
					}
				}
				return true
			})
			for _, decl := range f.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if fn, _ := info.Defs[d.Name].(*types.Func); fn != nil && d.Body != nil {
						funcs[funcKey(fn)] = funcSource{decl: d, info: info}
						if name, t, fail := marshalerOf(d, fn, info); fail != "" {
							badMarshalers = append(badMarshalers, fmt.Sprintf("%s (MarshalJSON of %s: %s)", relPosition(fset.Position(d.Pos())), name, fail))
						} else if t != nil {
							marshalers[name] = t
						}
						calls = walkCalls(p, fn, funcDisplay(fn), d.Body, calls)
					}
				case *ast.GenDecl:
					// The function literals of package-level variables.
					for _, spec := range d.Specs {
						if vs, ok := spec.(*ast.ValueSpec); ok {
							for i, v := range vs.Values {
								name := "var"
								if i < len(vs.Names) {
									name = "var " + vs.Names[i].Name
								}
								calls = walkCalls(p, nil, name, v, calls)
							}
						}
					}
				}
			}
		}
	}

	r := &printResolver{
		fset:       fset,
		defs:       defs,
		maps:       &mapSources{defs: defs, elems: elems, funcs: funcs, bodies: bodies, inner: otherWrites(pkgs, funcs), reset: reassigned(pkgs)},
		tuples:     tuples,
		sinks:      map[string]map[int]string{cliPrinterPrint: {0: ""}, cliBaseOutput: {0: ""}},
		results:    map[string]map[[2]int]string{},
		writers:    map[string]map[int][]writerUse{},
		writerSeen: map[string]bool{},
	}
	for changed := true; changed; {
		r.changed = false
		r.out = &jsonSurface{byFile: map[string]map[string]printedResult{}}
		r.litCount = map[string]int{}
		for _, c := range calls {
			idx := r.sinks[c.callee]
			if c.sig != "" {
				idx = r.sinks[c.sig]
			}
			if c.sinkIf {
				idx = map[int]string{0: ""}
			}
			if c.callee == jsonEncoderEncode && len(c.call.Args) == 1 {
				for _, w := range encoderWriters(c, defs) {
					r.writeTo(c, w, writerUse{site: c, arg: c.call.Args[0]})
				}
			}
			// A function that writes JSON to one of its parameters:
			// what it writes is printed where the caller passes os.Stdout.
			var writes []func()
			for wi, uses := range r.writers[c.callee] {
				if wi >= len(c.call.Args) {
					continue
				}
				for _, u := range uses {
					writes = append(writes, func() { r.writeTo(c, c.call.Args[wi], r.substitute(c, u)) })
				}
			}
			for _, w := range writes {
				w()
			}
			for i, kind := range idx {
				if i < len(c.call.Args) {
					r.resolve(c, c.call.Args[i], 0, kind)
				}
			}
			// A function argument whose results are printed: follow the
			// return statements of the literal passed.
			for pr, kind := range r.results[c.callee] {
				if pr[0] >= len(c.call.Args) {
					continue
				}
				lit, ok := ast.Unparen(c.call.Args[pr[0]]).(*ast.FuncLit)
				if !ok {
					r.out.unresolved = append(r.out.unresolved, fmt.Sprintf("%s (a function whose result %d is printed, in %s)", fset.Position(c.call.Args[pr[0]].Pos()), pr[1], c.fnName))
					continue
				}
				inner := c
				inner.lit = lit
				for _, ret := range returnsOf(lit.Body) {
					if pr[1] < len(ret.Results) && len(ret.Results) > 1 {
						r.resolve(inner, ret.Results[pr[1]], 0, kind)
					}
				}
			}
		}
		changed = r.changed
	}
	a := r.out
	a.marshalers = marshalers
	a.output = collectOutputFacts(fset, pkgs)
	a.unresolved = append(a.unresolved, badMarshalers...)
	sort.Strings(a.unresolved)
	a.unresolved = uniqueStrings(a.unresolved)
	return a
}

// walkCalls appends the calls under node, each with the function and the
// innermost function literal around it.
func walkCalls(p *checkedPackage, fn *types.Func, fnName string, node ast.Node, calls []callSite) []callSite {
	info := p.info
	var stack []ast.Node
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		site := callSite{pkg: p, fn: fn, fnName: fnName, lit: innermostLit(stack[:len(stack)-1]), call: call}
		var obj types.Object
		switch fun := ast.Unparen(call.Fun).(type) {
		case *ast.SelectorExpr:
			obj = info.Uses[fun.Sel]
		case *ast.Ident:
			obj = info.Uses[fun]
		}
		switch callee := obj.(type) {
		case *types.Func:
			site.callee = funcKey(callee)
			site.sinkIf = isInterfacePrint(callee)
		case *types.Var:
			site.sig = funcValueKey(p.path, callee.Type())
		default:
			return true
		}
		calls = append(calls, site)
		return true
	})
	return calls
}

type tupleDef struct {
	call  *ast.CallExpr
	index int
}

// printResolver follows a printed expression to the concrete types it can
// hold, marking the functions that forward it to a printer.
type printResolver struct {
	fset       *token.FileSet
	defs       map[*types.Var][]ast.Expr
	maps       *mapSources
	tuples     map[*types.Var]tupleDef
	sinks      map[string]map[int]string      // function (or function value) -> printed parameter -> kind
	results    map[string]map[[2]int]string   // function -> (function parameter, result) printed -> kind
	writers    map[string]map[int][]writerUse // function -> writer parameter -> the values written to it as JSON
	writerSeen map[string]bool
	changed    bool
	out        *jsonSurface
	litCount   map[string]int
}

func (r *printResolver) mark(key string, i int, kind string) {
	if r.sinks[key] == nil {
		r.sinks[key] = map[int]string{}
	}
	if _, ok := r.sinks[key][i]; !ok {
		r.sinks[key][i] = kind
		r.changed = true
	}
}

// resolve follows e to the concrete types it can hold. kind is "" for a
// value encoding/json prints and kindProto for a proto message printed
// through its proto3 JSON mapping.
func (r *printResolver) resolve(c callSite, e ast.Expr, depth int, kind string) {
	info := c.pkg.info
	t := info.TypeOf(e)
	if t == nil {
		r.out.unresolved = append(r.out.unresolved, relPosition(r.fset.Position(e.Pos())))
		return
	}
	if !types.IsInterface(t) {
		r.out.add(r.fset, c, e, t, r.maps, r.litCount, kind)
		return
	}
	if call, ok := ast.Unparen(e).(*ast.CallExpr); ok && depth < 8 {
		if arg := protoViewArg(call, info); arg != nil {
			r.resolve(c, arg, depth+1, kindProto)
			return
		}
	}
	if id, ok := ast.Unparen(e).(*ast.Ident); ok && depth < 8 {
		if v, ok := info.Uses[id].(*types.Var); ok {
			if c.lit != nil {
				if pi := litParamIndex(c.lit, info, v); pi >= 0 {
					r.mark(funcValueKey(c.pkg.path, info.TypeOf(c.lit)), pi, kind)
					return
				}
			}
			if pi := paramIndex(c.fn, v); c.fn != nil && pi >= 0 {
				r.mark(funcKey(c.fn), pi, kind)
				return
			}
			if xs := r.defs[v]; len(xs) > 0 {
				for _, x := range xs {
					r.resolve(c, x, depth+1, kind)
				}
				return
			}
			if td, ok := r.tuples[v]; ok {
				if arg := protoViewArg(td.call, info); arg != nil && td.index == 0 {
					r.resolve(c, arg, depth+1, kindProto)
					return
				}
				if fid, ok := ast.Unparen(td.call.Fun).(*ast.Ident); ok {
					if fv, ok := info.Uses[fid].(*types.Var); ok {
						if pi := paramIndex(c.fn, fv); c.fn != nil && pi >= 0 {
							key := funcKey(c.fn)
							if r.results[key] == nil {
								r.results[key] = map[[2]int]string{}
							}
							if _, ok := r.results[key][[2]int{pi, td.index}]; !ok {
								r.results[key][[2]int{pi, td.index}] = kind
								r.changed = true
							}
							return
						}
					}
				}
			}
		}
	}
	r.out.unresolved = append(r.out.unresolved, fmt.Sprintf("%s (%s in %s)", relPosition(r.fset.Position(e.Pos())), types.ExprString(e), c.fnName))
}

const kindProto = "proto"

// protoViewArg returns the message of a call of a function that takes one
// proto message and returns the generic value of its proto3 JSON mapping.
func protoViewArg(call *ast.CallExpr, info *types.Info) ast.Expr {
	if len(call.Args) != 1 {
		return nil
	}
	var obj types.Object
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		obj = info.Uses[fun.Sel]
	case *ast.Ident:
		obj = info.Uses[fun]
	}
	fn, ok := obj.(*types.Func)
	if !ok {
		return nil
	}
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil || sig.Params().Len() != 1 || sig.Results().Len() == 0 || !types.IsInterface(sig.Results().At(0).Type()) {
		return nil
	}
	// proto.Message is an alias of protoreflect.ProtoMessage.
	n, ok := types.Unalias(sig.Params().At(0).Type()).(*types.Named)
	if !ok || n.Obj().Pkg() == nil || n.Obj().Pkg().Path() != "google.golang.org/protobuf/reflect/protoreflect" || n.Obj().Name() != "ProtoMessage" {
		return nil
	}
	return call.Args[0]
}

// funcValueKey names the calls of function values of one signature in one
// package: a function literal that prints one of its parameters makes
// every call of a value of its signature in its package a print.
func funcValueKey(pkg string, t types.Type) string {
	sig, ok := t.Underlying().(*types.Signature)
	if !ok {
		return "value " + pkg + " " + types.TypeString(t.Underlying(), nil)
	}
	list := func(tu *types.Tuple) string {
		parts := make([]string, tu.Len())
		for i := range parts {
			parts[i] = types.TypeString(tu.At(i).Type(), nil)
		}
		return strings.Join(parts, ", ")
	}
	return "value " + pkg + " func(" + list(sig.Params()) + ") (" + list(sig.Results()) + ")"
}

func innermostLit(stack []ast.Node) *ast.FuncLit {
	for i := len(stack) - 1; i >= 0; i-- {
		if lit, ok := stack[i].(*ast.FuncLit); ok {
			return lit
		}
	}
	return nil
}

func litParamIndex(lit *ast.FuncLit, info *types.Info, v *types.Var) int {
	i := 0
	for _, field := range lit.Type.Params.List {
		if len(field.Names) == 0 {
			i++
			continue
		}
		for _, name := range field.Names {
			if info.Defs[name] == v {
				return i
			}
			i++
		}
	}
	return -1
}

// returnsOf lists the return statements of a function body, not of the
// literals inside it.
func returnsOf(body *ast.BlockStmt) []*ast.ReturnStmt {
	var out []*ast.ReturnStmt
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			out = append(out, n)
		}
		return true
	})
	return out
}

// isInterfacePrint reports a Print(v any) error method of an interface
// type: a printer the command reaches through an interface of its own.
func isInterfacePrint(fn *types.Func) bool {
	if fn.Name() != "Print" {
		return false
	}
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil || sig.Recv() == nil || !types.IsInterface(sig.Recv().Type()) {
		return false
	}
	return sig.Params().Len() == 1 && types.IsInterface(sig.Params().At(0).Type())
}

// encoderWriters returns the writers the encoder of an Encode call was
// made for by json.NewEncoder, directly or through a variable.
func encoderWriters(c callSite, defs map[*types.Var][]ast.Expr) []ast.Expr {
	sel, ok := ast.Unparen(c.call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	info := c.pkg.info
	var out []ast.Expr
	var walk func(e ast.Expr, depth int)
	walk = func(e ast.Expr, depth int) {
		switch e := ast.Unparen(e).(type) {
		case *ast.CallExpr:
			var obj types.Object
			if s, ok := ast.Unparen(e.Fun).(*ast.SelectorExpr); ok {
				obj = info.Uses[s.Sel]
			}
			if fn, ok := obj.(*types.Func); ok && funcKey(fn) == jsonNewEncoder && len(e.Args) == 1 {
				out = append(out, e.Args[0])
			}
		case *ast.Ident:
			if v, ok := info.Uses[e].(*types.Var); ok && depth < 8 {
				for _, x := range defs[v] {
					walk(x, depth+1)
				}
			}
		}
	}
	walk(sel.X, 0)
	return out
}

// isOsStdout reports whether e names os.Stdout.
func isOsStdout(info *types.Info, e ast.Expr) bool {
	sel, ok := ast.Unparen(e).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	v, ok := info.Uses[sel.Sel].(*types.Var)
	return ok && v.Pkg() != nil && v.Pkg().Path() == "os" && v.Name() == "Stdout"
}

// writerOrigins follows a writer through the variables assigned it: whether
// it can be os.Stdout, and the variables it can come from.
func writerOrigins(info *types.Info, defs map[*types.Var][]ast.Expr, w ast.Expr) (bool, []*types.Var) {
	stdout := false
	var vars []*types.Var
	var walk func(e ast.Expr)
	walk = func(e ast.Expr) {
		if isOsStdout(info, e) {
			stdout = true
			return
		}
		id, ok := ast.Unparen(e).(*ast.Ident)
		if !ok {
			return
		}
		v, ok := info.Uses[id].(*types.Var)
		if !ok || slices.Contains(vars, v) {
			return
		}
		vars = append(vars, v)
		for _, x := range defs[v] {
			walk(x)
		}
	}
	walk(w)
	return stdout, vars
}

// writerUse is a value written as JSON to a writer: arg, evaluated in the
// function of site.
type writerUse struct {
	site callSite
	arg  ast.Expr
}

// writeTo records that use is written to the writer w, an argument of the
// call c: printed when w can be os.Stdout, and written to each writer
// parameter of c's function w can come from, which its callers decide.
func (r *printResolver) writeTo(c callSite, w ast.Expr, use writerUse) {
	info := c.pkg.info
	stdout, vars := writerOrigins(info, r.defs, w)
	if stdout {
		r.resolve(use.site, use.arg, 0, "")
	}
	for _, v := range vars {
		if c.lit != nil && litParamIndex(c.lit, info, v) >= 0 {
			continue
		}
		if wi := paramIndex(c.fn, v); wi >= 0 {
			r.writesParam(c, wi, use)
		}
	}
}

// writesParam records that c's function writes use to its parameter wi.
func (r *printResolver) writesParam(c callSite, wi int, use writerUse) {
	key := funcKey(c.fn)
	seen := fmt.Sprintf("%s %d %d", key, wi, use.arg.Pos())
	if r.writerSeen[seen] {
		return
	}
	r.writerSeen[seen] = true
	if r.writers[key] == nil {
		r.writers[key] = map[int][]writerUse{}
	}
	r.writers[key][wi] = append(r.writers[key][wi], use)
	r.changed = true
}

// substitute rewrites a use recorded in a callee for the call c: a value
// that is a parameter of the callee is c's argument for it.
func (r *printResolver) substitute(c callSite, u writerUse) writerUse {
	id, ok := ast.Unparen(u.arg).(*ast.Ident)
	if !ok {
		return u
	}
	info := u.site.pkg.info
	v, ok := info.Uses[id].(*types.Var)
	if !ok || (u.site.lit != nil && litParamIndex(u.site.lit, info, v) >= 0) {
		return u
	}
	if vi := paramIndex(u.site.fn, v); vi >= 0 && vi < len(c.call.Args) {
		return writerUse{site: c, arg: c.call.Args[vi]}
	}
	return u
}

func paramIndex(fn *types.Func, v *types.Var) int {
	if fn == nil {
		return -1
	}
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil {
		return -1
	}
	for i := 0; i < sig.Params().Len(); i++ {
		if sig.Params().At(i) == v {
			return i
		}
	}
	return -1
}

func (a *jsonSurface) add(fset *token.FileSet, c callSite, e ast.Expr, t types.Type, maps *mapSources, litCount map[string]int, kind string) {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if n, ok := types.Unalias(t).(*types.Named); ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path()+"."+n.Obj().Name() == cliTableData {
		return // table output is for people
	}
	file := jsonGoldenFile(c.pkg.path)
	if a.byFile[file] == nil {
		a.byFile[file] = map[string]printedResult{}
	}
	r := printedResult{pos: relPosition(fset.Position(e.Pos())), typ: t, info: c.pkg.info}
	name := surfaceTypeString(t)
	if kind == kindProto {
		name = "proto3 JSON of " + name
		r.proto = true
	} else if lit, fail := mapLiteralOf(e, c.pkg.info, maps); lit.named() {
		if fail := lit.missed(); fail != "" {
			a.unresolved = append(a.unresolved, fmt.Sprintf("%s (%s in %s: %s)", r.pos, types.ExprString(e), c.fnName, fail))
			return
		}
		key := c.pkg.path + " " + c.fnName
		name = "map literal in " + c.fnName
		if lit.from != "" {
			key += " " + lit.from
			name = "map from " + lit.from + " in " + c.fnName
		}
		litCount[key]++
		if n := litCount[key]; n > 1 {
			name += " #" + strconv.Itoa(n)
		}
		r.lit = lit
	} else if fail != "" {
		a.unresolved = append(a.unresolved, fmt.Sprintf("%s (%s in %s: %s)", r.pos, types.ExprString(e), c.fnName, fail))
		return
	}
	if _, ok := a.byFile[file][name]; !ok {
		a.byFile[file][name] = r
	}
}

// mapLiteralOf returns the keys of a printed map with constant string
// keys (see mapSources.mapOf), or why a map it follows has other keys.
func mapLiteralOf(e ast.Expr, info *types.Info, m *mapSources) (*mapLiteral, string) {
	return m.mapOf(e, info, e, 0)
}

// funcSource is the declaration of a function of a scanned package.
type funcSource struct {
	decl *ast.FuncDecl
	info *types.Info
}

// mapSources is what mapLiteralOf follows: the assignments of variables,
// and the functions of the scanned packages.
type mapSources struct {
	defs   map[*types.Var][]ast.Expr
	elems  map[*types.Var][]ast.Expr // the values assigned to elements of a variable
	funcs  map[string]funcSource
	bodies []ast.Node            // *ast.FuncDecl and *ast.FuncLit
	inner  map[*types.Var]string // see otherWrites
	reset  map[*types.Var]bool   // see reassigned
}

// mapOf returns the keys of a map with string keys that e evaluates to: a
// composite literal, a make, a variable (see mapFlow), or the result of a
// function of a scanned package. A map is shared by all that refer to it, so
// a variable in e counts with the keys it is given up to until, the place
// the value built of e is read. It returns a reason when it follows a map
// whose keys it cannot name, and neither when e is no map it follows.
func (m *mapSources) mapOf(e ast.Expr, info *types.Info, until ast.Node, depth int) (*mapLiteral, string) {
	if depth > 8 {
		return nil, "nested too deep"
	}
	e = ast.Unparen(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = ast.Unparen(u.X)
	}
	if t := info.TypeOf(e); t == nil || !stringKeyedMap(t) {
		return nil, ""
	}
	switch x := e.(type) {
	case *ast.CompositeLit:
		return m.compositeKeys(x, info, until, depth), ""
	case *ast.Ident:
		v, ok := info.Uses[x].(*types.Var)
		if !ok {
			return nil, ""
		}
		st := m.varAt(v, x, info, until, depth+1)
		return st.lit, st.fail
	case *ast.CallExpr:
		if b, ok := calledObject(x, info).(*types.Builtin); ok && b.Name() == "make" {
			return &mapLiteral{}, ""
		}
		return m.callResult(x, 0, info, depth)
	}
	return nil, ""
}

// callResult returns the keys of the map result i of a call of a function
// of a scanned package.
func (m *mapSources) callResult(call *ast.CallExpr, i int, info *types.Info, depth int) (*mapLiteral, string) {
	if depth > 8 {
		return nil, "nested too deep"
	}
	fn, ok := calledObject(call, info).(*types.Func)
	if !ok {
		return nil, ""
	}
	src, ok := m.funcs[funcKey(fn)]
	if !ok {
		return nil, ""
	}
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil || i >= sig.Results().Len() || !stringKeyedMap(sig.Results().At(i).Type()) {
		return nil, ""
	}
	lit, fail := m.returned(src, i, sig.Results().Len(), depth+1)
	if lit == nil {
		return nil, "the map " + funcDisplay(fn) + " returns: " + fail
	}
	lit.from = funcDisplay(fn)
	return lit, ""
}

// mapState is what a map variable holds at one point of a function. A nil
// *mapState is a point no path reaches; a state with neither lit, fail nor
// null is a map that is not followed, such as a parameter.
type mapState struct {
	lit  *mapLiteral
	fail string
	null bool // the nil map

	// The map read at mapFlow.target, which the value read at
	// mapFlow.until refers to: live while the variable still holds it,
	// old once the variable is given another one. Neither has these two.
	live, old *mapState
}

// contents is st without the maps read at the target.
func (st *mapState) contents() *mapState {
	return &mapState{lit: st.lit, fail: st.fail, null: st.null}
}

// write is st after write changes the map the variable holds.
func (st *mapState) write(write func(*mapState) *mapState) *mapState {
	out := write(st.contents()).contents()
	if st.live != nil {
		out.live = write(st.live).contents()
	}
	out.old = st.old
	return out
}

// rebind is st after the variable is given the map to.
func (st *mapState) rebind(to *mapState) *mapState {
	out := to.contents()
	out.old = mergeStates(st.old, st.live)
	return out
}

// named reports whether the code names keys of lit. A map only a decoder
// fills is described by its type.
func (lit *mapLiteral) named() bool {
	return lit != nil && (!lit.open || len(lit.keys) > 0)
}

// clone copies the lists of lit that set and mergeMaps change.
func (lit *mapLiteral) clone() *mapLiteral {
	c := *lit
	c.keys = slices.Clone(lit.keys)
	c.vals = slices.Clone(lit.vals)
	c.optional = slices.Clone(lit.optional)
	return &c
}

// equal reports whether two states name the same keys with the same values.
func (st *mapState) equal(o *mapState) bool {
	if st == nil || o == nil {
		return st == o
	}
	if !st.live.equal(o.live) || !st.old.equal(o.old) {
		return false
	}
	if st.fail != o.fail || st.null != o.null || (st.lit == nil) != (o.lit == nil) {
		return false
	}
	if st.lit == nil {
		return true
	}
	if st.lit.open != o.lit.open || len(st.lit.keys) != len(o.lit.keys) {
		return false
	}
	for i, k := range st.lit.keys {
		j := slices.Index(o.lit.keys, k)
		if j < 0 || st.lit.optional[i] != o.lit.optional[j] || len(st.lit.vals[i]) != len(o.lit.vals[j]) {
			return false
		}
	}
	return true
}

// mergeMaps is the map that is a on one path and b on another: a key is
// optional unless both set it on every path.
func mergeMaps(a, b *mapLiteral) *mapLiteral {
	out := a.clone()
	if b.open {
		out.open, out.rest = true, b.rest
	}
	if a.from != b.from {
		out.from = ""
	}
	for i, k := range a.keys {
		if !slices.Contains(b.keys, k) {
			out.optional[i] = true
		}
	}
	for i, k := range b.keys {
		j := slices.Index(out.keys, k)
		if j < 0 {
			out.keys = append(out.keys, k)
			out.vals = append(out.vals, b.vals[i])
			out.optional = append(out.optional, true)
			continue
		}
		out.optional[j] = out.optional[j] || b.optional[i]
		out.vals[j] = mergeValues(out.vals[j], b.vals[i])
	}
	return out
}

// mergeValues is the union of two lists of values, by position. The map at
// one position can be read at two places, with other keys at each.
func mergeValues(a, b []mapValue) []mapValue {
	out := slices.Clone(a)
	for _, v := range b {
		i := slices.IndexFunc(out, func(o mapValue) bool {
			return o.pos == v.pos && (o.lit == nil) == (v.lit == nil)
		})
		switch {
		case i < 0:
			out = append(out, v)
		case v.lit != nil:
			out[i].lit = mergeMaps(out[i].lit, v.lit)
		default:
			out[i].elems = mergeValues(out[i].elems, v.elems)
			if out[i].fail == "" {
				out[i].fail = v.fail
			}
		}
	}
	return out
}

func mergeStates(a, b *mapState) *mapState {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	out := mergeContents(a, b).contents()
	out.live = mergeStates(a.live, b.live)
	out.old = mergeStates(a.old, b.old)
	return out
}

func mergeContents(a, b *mapState) *mapState {
	switch {
	case a.null:
		return b
	case b.null || a.fail != "":
		return a
	case b.fail != "":
		return b
	case a.lit != nil && b.lit != nil:
		return &mapState{lit: mergeMaps(a.lit, b.lit)}
	case a.lit != nil || b.lit != nil:
		return &mapState{fail: "a map that is followed on one path only"}
	}
	return a
}

// mapFlow walks the statements of a function in execution order and tracks
// what the map variable v holds. Of the map v holds at target, the place v is
// read, it finds the keys every path to until has set: until is the place
// the value target is part of is read, target itself or a later one.
type mapFlow struct {
	m      *mapSources
	info   *types.Info
	v      *types.Var
	depth  int
	target ast.Node
	until  ast.Node
	leaves bool      // until is outside the function: the value leaves it
	inLit  int       // the function literals being walked
	at     *mapState // the maps read at target, as they reach until, merged
	seen   *mapState // the states that reach target, merged
	frames []*flowFrame
	jumps  bool // a goto, whose paths are not followed
}

// flowFrame is a loop, switch, select or labeled statement being walked,
// with the states its break and continue statements leave it in.
type flowFrame struct {
	label               string
	loop, breakable     bool
	broke, again, falls *mapState
}

// varAt returns what the map that the variable v holds at target, in a
// function of the scanned packages, holds at until (see mapFlow).
func (m *mapSources) varAt(v *types.Var, target ast.Node, info *types.Info, until ast.Node, depth int) *mapState {
	st := m.flowAt(v, target, info, until, depth)
	if why := m.inner[v]; why != "" && st.lit != nil {
		return &mapState{fail: v.Name() + why}
	}
	return st
}

func (m *mapSources) flowAt(v *types.Var, target ast.Node, info *types.Info, until ast.Node, depth int) *mapState {
	var fn ast.Node // the innermost function that declares v and reads it
	for _, b := range m.bodies {
		if within(b, v.Pos()) && within(b, target.Pos()) && (fn == nil || within(fn, b.Pos())) {
			fn = b
		}
	}
	if fn == nil { // a package-level variable
		if len(m.defs[v]) != 1 {
			return &mapState{}
		}
		lit, fail := m.mapOf(m.defs[v][0], info, m.defs[v][0], depth)
		return &mapState{lit: lit, fail: fail}
	}
	typ, body := funcParts(fn)
	st := &mapState{null: true}
	if within(typ.Params, v.Pos()) {
		st = &mapState{}
	}
	f := &mapFlow{m: m, info: info, v: v, depth: depth, target: target, until: until, leaves: !within(body, until.Pos())}
	if end := f.stmt(body, st); f.leaves && end != nil {
		f.read(end)
	}
	switch {
	case f.jumps:
		return &mapState{fail: "the function that sets " + v.Name() + " has a goto"}
	case f.at != nil:
		return f.at
	case f.seen != nil:
		return f.seen
	}
	return &mapState{}
}

func within(n ast.Node, p token.Pos) bool { return n.Pos() <= p && p < n.End() }

func funcParts(fn ast.Node) (*ast.FuncType, *ast.BlockStmt) {
	if d, ok := fn.(*ast.FuncDecl); ok {
		return d.Type, d.Body
	}
	lit := fn.(*ast.FuncLit)
	return lit.Type, lit.Body
}

func (f *mapFlow) list(stmts []ast.Stmt, st *mapState) *mapState {
	for _, s := range stmts {
		st = f.stmt(s, st)
	}
	return st
}

// stmt returns the state after s, nil when s does not complete.
func (f *mapFlow) stmt(s ast.Stmt, st *mapState) *mapState {
	return f.labeled(s, "", st)
}

func (f *mapFlow) labeled(s ast.Stmt, label string, st *mapState) *mapState {
	if s == nil || st == nil {
		return st
	}
	switch s := s.(type) {
	case *ast.BlockStmt:
		return f.list(s.List, st)
	case *ast.LabeledStmt:
		switch s.Stmt.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			return f.labeled(s.Stmt, s.Label.Name, st)
		}
		fr := f.push(&flowFrame{label: s.Label.Name})
		st = f.stmt(s.Stmt, st)
		f.pop()
		return mergeStates(st, fr.broke)
	case *ast.IfStmt:
		st = f.leaf(s.Cond, f.stmt(s.Init, st))
		then := f.stmt(s.Body, st)
		return mergeStates(then, f.stmt(s.Else, st))
	case *ast.ForStmt:
		st = f.stmt(s.Init, st)
		return f.loop(label, st, s.Cond != nil, func(st *mapState) *mapState {
			if s.Cond != nil {
				st = f.leaf(s.Cond, st)
			}
			return st
		}, s.Body, s.Post)
	case *ast.RangeStmt:
		st = f.leaf(s.X, st)
		return f.loop(label, st, true, func(st *mapState) *mapState {
			for _, e := range []ast.Expr{s.Key, s.Value} {
				if e != nil && f.isVar(e) {
					st = st.rebind(&mapState{}) // an element of the ranged value
				}
			}
			return st
		}, s.Body, nil)
	case *ast.SwitchStmt:
		st = f.stmt(s.Init, st)
		if s.Tag != nil {
			st = f.leaf(s.Tag, st)
		}
		return f.cases(label, s.Body, st)
	case *ast.TypeSwitchStmt:
		return f.cases(label, s.Body, f.stmt(s.Assign, f.stmt(s.Init, st)))
	case *ast.SelectStmt:
		return f.cases(label, s.Body, st)
	case *ast.BranchStmt:
		f.branch(s, st)
		return nil
	case *ast.ReturnStmt:
		st = f.leaf(s, st)
		if f.leaves && f.inLit == 0 {
			f.read(st)
		}
		return nil
	case *ast.ExprStmt:
		st = f.leaf(s, st)
		if call, ok := ast.Unparen(s.X).(*ast.CallExpr); ok && neverReturns(call, f.info) {
			return nil
		}
		return st
	}
	return f.leaf(s, st)
}

func neverReturns(call *ast.CallExpr, info *types.Info) bool {
	switch o := calledObject(call, info).(type) {
	case *types.Builtin:
		return o.Name() == "panic"
	case *types.Func:
		return funcKey(o) == "os.Exit"
	}
	return false
}

func (f *mapFlow) push(fr *flowFrame) *flowFrame {
	f.frames = append(f.frames, fr)
	return fr
}

func (f *mapFlow) pop() { f.frames = f.frames[:len(f.frames)-1] }

// loop walks a loop until the state at its head no longer changes: each
// round can only add keys or make them optional.
func (f *mapFlow) loop(label string, entry *mapState, ends bool, head func(*mapState) *mapState, body *ast.BlockStmt, post ast.Stmt) *mapState {
	in := entry
	for {
		fr := f.push(&flowFrame{label: label, loop: true, breakable: true})
		top := head(in)
		out := f.stmt(body, top)
		f.pop()
		next := mergeStates(in, f.stmt(post, mergeStates(out, fr.again)))
		if next.equal(in) {
			if ends {
				// A range that assigns v leaves it as it was when empty.
				return mergeStates(mergeStates(in, top), fr.broke)
			}
			return fr.broke
		}
		in = next
	}
}

// cases walks the clauses of a switch or select. A switch without a
// default can run none of them; a select always runs one.
func (f *mapFlow) cases(label string, body *ast.BlockStmt, st *mapState) *mapState {
	if st == nil {
		return nil
	}
	fr := f.push(&flowFrame{label: label, breakable: true})
	defer f.pop()
	var out *mapState
	exhaustive := false
	for _, c := range body.List {
		in := st
		var list []ast.Stmt
		switch c := c.(type) {
		case *ast.CaseClause:
			exhaustive = exhaustive || c.List == nil
			for _, e := range c.List {
				in = f.leaf(e, in)
			}
			list = c.Body
		case *ast.CommClause:
			exhaustive = true
			in = f.stmt(c.Comm, in)
			list = c.Body
		}
		in = mergeStates(in, fr.falls)
		fr.falls = nil
		out = mergeStates(out, f.list(list, in))
	}
	if !exhaustive {
		out = mergeStates(out, st)
	}
	return mergeStates(out, fr.broke)
}

// branch hands st to the statement a break, continue or fallthrough ends.
func (f *mapFlow) branch(s *ast.BranchStmt, st *mapState) {
	if s.Tok == token.GOTO {
		f.jumps = true
		return
	}
	for i := len(f.frames) - 1; i >= 0; i-- {
		fr := f.frames[i]
		if s.Label != nil && s.Label.Name != fr.label {
			continue
		}
		switch {
		case s.Tok == token.CONTINUE && fr.loop:
			fr.again = mergeStates(fr.again, st)
			return
		case s.Tok == token.BREAK && (fr.breakable || s.Label != nil):
			fr.broke = mergeStates(fr.broke, st)
			return
		case s.Tok == token.FALLTHROUGH && !fr.loop:
			fr.falls = st
			return
		}
	}
}

// attach records that v is read at target: the map it holds is part of the
// value read at until.
func (f *mapFlow) attach(st *mapState) *mapState {
	out := st.contents()
	out.live = st.contents()
	if !within(f.until, f.target.Pos()) {
		out.old = st.old // the map of an earlier round can be read as well
	}
	f.seen = mergeStates(f.seen, out.live)
	return out
}

// read records the state that reaches until.
func (f *mapFlow) read(st *mapState) {
	f.at = mergeStates(f.at, mergeStates(st.old, st.live))
}

// literalAt is the outermost function literal in n around p, or nil.
func literalAt(n ast.Node, p token.Pos) *ast.FuncLit {
	var lit *ast.FuncLit
	ast.Inspect(n, func(n ast.Node) bool {
		if l, ok := n.(*ast.FuncLit); ok && lit == nil && within(l.Body, p) {
			lit = l
		}
		return lit == nil
	})
	return lit
}

// leaf walks a statement or expression without control flow of its own:
// the state that reaches target and until when they are in it, then its
// assignments to v and to elements of v.
func (f *mapFlow) leaf(n ast.Node, st *mapState) *mapState {
	if st == nil {
		return nil
	}
	var walked *ast.FuncLit
	if within(n, f.target.Pos()) {
		if walked = literalAt(n, f.target.Pos()); walked == nil {
			st = f.attach(st)
		} else {
			f.closure(walked, st)
			if f.seen != nil && !within(walked, f.until.Pos()) {
				// The literal can have run when until is reached.
				out := *st
				out.live = mergeStates(st.live, f.seen)
				st = &out
			}
		}
	}
	if within(n, f.until.Pos()) {
		if lit := literalAt(n, f.until.Pos()); lit == nil {
			f.read(st)
		} else if lit != walked {
			f.closure(lit, st)
		}
	}
	return f.effects(n, st)
}

// closure walks the function literal that reads v or the value v is part
// of. It can run after any later assignment to an element of v, so those
// keys are optional in it.
func (f *mapFlow) closure(lit *ast.FuncLit, st *mapState) {
	if st.live == nil && !within(lit, f.target.Pos()) {
		// It can also run after a target that comes later.
		out := *st
		out.live = f.m.varAt(f.v, f.target, f.info, f.target, f.depth+1).contents()
		st = &out
	}
	for _, b := range f.m.bodies {
		if within(b, f.v.Pos()) && within(b, lit.Pos()) {
			_, body := funcParts(b)
			ast.Inspect(body, func(n ast.Node) bool {
				if n == ast.Node(lit) {
					return false
				}
				if a, ok := n.(*ast.AssignStmt); ok {
					for i := range a.Lhs {
						if ix := f.element(a.Lhs[i]); ix != nil && !within(lit, a.Pos()) {
							val := f.assignedValue(a, i)
							st = st.write(func(st *mapState) *mapState { return f.set(st, ix, val, true) })
						}
					}
				}
				return true
			})
		}
	}
	outer := f.frames
	f.frames = nil
	f.inLit++
	f.stmt(lit.Body, st)
	f.inLit--
	f.frames = outer
}

func (f *mapFlow) isVar(e ast.Expr) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && f.info.ObjectOf(id) == f.v
}

// element returns e when it is an element of v.
func (f *mapFlow) element(e ast.Expr) *ast.IndexExpr {
	if ix, ok := ast.Unparen(e).(*ast.IndexExpr); ok && f.isVar(ix.X) {
		return ix
	}
	return nil
}

// assignedValue is the value a gives its left side i.
func (f *mapFlow) assignedValue(a *ast.AssignStmt, i int) mapValue {
	if len(a.Lhs) == len(a.Rhs) && a.Tok == token.ASSIGN {
		return f.m.valueOf(a.Rhs[i], f.info, f.until, f.depth)
	}
	val := mapValue{pos: a.Lhs[i].Pos(), typ: f.info.TypeOf(a.Lhs[i])}
	if tu, ok := f.info.TypeOf(a.Rhs[0]).(*types.Tuple); ok && i < tu.Len() {
		val.typ = tu.At(i).Type()
	}
	return val
}

// effects applies the assignments in n to st. Those in a function literal
// may or may not run.
func (f *mapFlow) effects(n ast.Node, st *mapState) *mapState {
	var lit *ast.FuncLit // the last function literal in n not in another one
	ast.Inspect(n, func(n ast.Node) bool {
		if n == nil {
			return true
		}
		maybe := lit != nil && within(lit, n.Pos())
		change := func(to *mapState) {
			if maybe {
				to = mergeStates(st, to)
			}
			st = to
		}
		assign := func(to *mapState) { change(st.rebind(to)) }
		switch n := n.(type) {
		case *ast.FuncLit:
			if !maybe {
				lit = n
			}
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				if ix := f.element(l); ix != nil {
					val := f.assignedValue(n, i)
					st = st.write(func(st *mapState) *mapState { return f.set(st, ix, val, maybe) })
				} else if f.isVar(l) {
					assign(f.assigned(n.Rhs, len(n.Lhs), i))
				}
			}
		case *ast.ValueSpec:
			for i, id := range n.Names {
				if f.info.Defs[id] != types.Object(f.v) {
					continue
				}
				if len(n.Values) == 0 {
					assign(&mapState{null: true})
				} else {
					assign(f.assigned(n.Values, len(n.Names), i))
				}
			}
		case *ast.IncDecStmt:
			if ix := f.element(n.X); ix != nil {
				val := mapValue{pos: n.Pos(), typ: f.info.TypeOf(ix)}
				st = st.write(func(st *mapState) *mapState { return f.set(st, ix, val, maybe) })
			}
		case *ast.UnaryExpr:
			if n.Op == token.AND && f.isVar(n.X) {
				change(st.write(func(st *mapState) *mapState { return f.opened(st, n.Pos()) }))
			}
		case *ast.CallExpr:
			if b, ok := calledObject(n, f.info).(*types.Builtin); ok && b.Name() == "delete" && f.isVar(n.Args[0]) {
				change(st.write(func(st *mapState) *mapState { return f.remove(st, n.Args[1]) }))
			}
		}
		return true
	})
	return st
}

// assigned is the state of v after it is given the value i of n from rhs.
func (f *mapFlow) assigned(rhs []ast.Expr, n, i int) *mapState {
	if len(rhs) != n {
		call, ok := ast.Unparen(rhs[0]).(*ast.CallExpr)
		if !ok {
			return &mapState{}
		}
		lit, fail := f.m.callResult(call, i, f.info, f.depth)
		return &mapState{lit: lit, fail: fail}
	}
	if isNil(rhs[i], f.info) {
		return &mapState{null: true}
	}
	lit, fail := f.m.mapOf(rhs[i], f.info, f.until, f.depth)
	return &mapState{lit: lit, fail: fail}
}

func constantKey(info *types.Info, e ast.Expr) (string, bool) {
	tv := info.Types[e]
	if tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

// opened is st after the address of v is taken at pos: a decoder can add
// keys the code does not name, and can replace the value of a key set before
// or drop it.
func (f *mapFlow) opened(st *mapState, pos token.Pos) *mapState {
	if st.fail != "" {
		return st
	}
	lit := &mapLiteral{}
	if st.lit != nil {
		lit = st.lit.clone()
	}
	lit.open = true
	if mt, ok := f.v.Type().Underlying().(*types.Map); ok {
		lit.rest = mt.Elem()
	}
	for i := range lit.keys {
		lit.vals[i] = mergeValues(lit.vals[i], []mapValue{{pos: pos, typ: lit.rest}})
		lit.optional[i] = true
	}
	return &mapState{lit: lit}
}

// set is st after the element ix of v is given val, or may be when maybe.
func (f *mapFlow) set(st *mapState, ix *ast.IndexExpr, val mapValue, maybe bool) *mapState {
	if st.lit == nil && !st.null {
		return st
	}
	key, ok := constantKey(f.info, ix.Index)
	if !ok && st.lit != nil && st.lit.open {
		return st // one more key the code does not name
	}
	if !ok {
		return &mapState{fail: "an element of " + f.v.Name() + " is set with a key that is not a constant"}
	}
	lit := &mapLiteral{}
	if st.lit != nil {
		lit = st.lit.clone()
	}
	i := slices.Index(lit.keys, key)
	switch {
	case i < 0:
		lit.keys = append(lit.keys, key)
		lit.vals = append(lit.vals, []mapValue{val})
		lit.optional = append(lit.optional, maybe)
	case maybe:
		lit.vals[i] = mergeValues(lit.vals[i], []mapValue{val})
	default:
		lit.vals[i] = []mapValue{val}
		lit.optional[i] = false
	}
	return &mapState{lit: lit}
}

// remove is st after delete(v, key).
func (f *mapFlow) remove(st *mapState, key ast.Expr) *mapState {
	if st.lit == nil {
		return st
	}
	lit := st.lit.clone()
	k, ok := constantKey(f.info, key)
	if !ok {
		for i := range lit.optional {
			lit.optional[i] = true
		}
	} else if i := slices.Index(lit.keys, k); i >= 0 {
		lit.keys = slices.Delete(lit.keys, i, i+1)
		lit.vals = slices.Delete(lit.vals, i, i+1)
		lit.optional = slices.Delete(lit.optional, i, i+1)
	}
	return &mapState{lit: lit}
}

// returned merges the maps the return statements of src return as result i
// of n: a key is optional unless every return of a map sets it on every
// path to it.
func (m *mapSources) returned(src funcSource, i, n, depth int) (*mapLiteral, string) {
	var out *mapLiteral
	for _, ret := range returnsOf(src.decl.Body) {
		var lit *mapLiteral
		var fail string
		switch {
		case len(ret.Results) == n:
			if isNil(ret.Results[i], src.info) {
				continue
			}
			lit, fail = m.mapOf(ret.Results[i], src.info, ret.Results[i], depth)
		case len(ret.Results) == 1: // return f(), of n results
			if call, ok := ast.Unparen(ret.Results[0]).(*ast.CallExpr); ok {
				lit, fail = m.callResult(call, i, src.info, depth)
			}
		default: // a bare return of named results
			v := namedResult(src, i)
			if v == nil {
				return nil, "a return without its value"
			}
			st := m.varAt(v, ret, src.info, ret, depth)
			if st.null {
				continue
			}
			lit, fail = st.lit, st.fail
		}
		if lit == nil {
			if fail == "" {
				fail = "a returned map that is no literal, make or local variable set to one"
			}
			return nil, fail
		}
		if out == nil {
			out = lit.clone()
		} else {
			out = mergeMaps(out, lit)
		}
	}
	if out == nil {
		return nil, "no returned map"
	}
	return out, ""
}

func isNil(e ast.Expr, info *types.Info) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	if !ok {
		return false
	}
	_, ok = info.Uses[id].(*types.Nil)
	return ok
}

// namedResult is the variable of the named result i of src, or nil.
func namedResult(src funcSource, i int) *types.Var {
	if src.decl.Type.Results == nil {
		return nil
	}
	for _, field := range src.decl.Type.Results.List {
		for _, name := range field.Names {
			if i == 0 {
				v, _ := src.info.Defs[name].(*types.Var)
				return v
			}
			i--
		}
	}
	return nil
}

func stringKeyedMap(t types.Type) bool {
	mt, ok := t.Underlying().(*types.Map)
	if !ok {
		return false
	}
	b, ok := mt.Key().Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

// compositeKeys returns the keys of a map composite literal, or nil when
// a key is not a constant string.
func (m *mapSources) compositeKeys(cl *ast.CompositeLit, info *types.Info, until ast.Node, depth int) *mapLiteral {
	lit := &mapLiteral{}
	for _, el := range cl.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			return nil
		}
		key, ok := constantKey(info, kv.Key)
		if !ok {
			return nil
		}
		lit.keys = append(lit.keys, key)
		lit.vals = append(lit.vals, []mapValue{m.valueOf(kv.Value, info, until, depth+1)})
		lit.optional = append(lit.optional, false)
	}
	return lit
}

// valueOf describes the value e as it is at until: the keys of a map mapOf follows, the
// elements of a list of maps or of interfaces, and otherwise its type.
func (m *mapSources) valueOf(e ast.Expr, info *types.Info, until ast.Node, depth int) mapValue {
	val := mapValue{pos: e.Pos(), typ: info.TypeOf(e)}
	if val.typ == nil || depth > 8 {
		return val
	}
	if types.IsInterface(val.typ) {
		if id, ok := ast.Unparen(e).(*ast.Ident); ok {
			if v, ok := info.Uses[id].(*types.Var); ok && !m.reset[v] && len(m.defs[v]) == 1 && !isNil(m.defs[v][0], info) {
				inner := m.valueOf(m.defs[v][0], info, until, depth+1)
				inner.pos = val.pos
				if why := m.inner[v]; why != "" {
					inner.fail = v.Name() + why
				}
				return inner
			}
		}
		return val
	}
	if lit, fail := m.mapOf(e, info, until, depth); lit.named() {
		val.lit = lit
	} else if strings.Contains(fail, alsoWritten) {
		val.fail = fail
	} else if listOfMaps(val.typ) {
		val.elems = m.elemsOf(e, info, until, depth, map[*types.Var]bool{})
	}
	return val
}

// reassigned finds the variables that can hold another value than the one
// they are declared with: those assigned after their declaration, and those
// whose address is taken.
func reassigned(pkgs []*checkedPackage) map[*types.Var]bool {
	out := map[*types.Var]bool{}
	for _, p := range pkgs {
		mark := func(exprs ...ast.Expr) {
			for _, e := range exprs {
				if e == nil {
					continue
				}
				// A declared variable is in Defs, not in Uses.
				if id, ok := ast.Unparen(e).(*ast.Ident); ok {
					if v, ok := p.info.Uses[id].(*types.Var); ok {
						out[v] = true
					}
				}
			}
		}
		for _, f := range p.files {
			ast.Inspect(f, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					mark(n.Lhs...)
				case *ast.RangeStmt:
					mark(n.Key, n.Value)
				case *ast.UnaryExpr:
					if n.Op == token.AND {
						mark(n.X)
					}
				}
				return true
			})
		}
	}
	return out
}

// alsoWritten is in every reason otherWrites gives.
const alsoWritten = " refers to a map that is also written through "

// missed is why the golden would miss a key of a map in lit, or "".
func (lit *mapLiteral) missed() string {
	for _, vals := range lit.vals {
		if fail := missedIn(vals); fail != "" {
			return fail
		}
	}
	return ""
}

func missedIn(vals []mapValue) string {
	for _, v := range vals {
		if v.fail != "" {
			return v.fail
		}
		if v.lit != nil {
			if fail := v.lit.missed(); fail != "" {
				return fail
			}
		}
		if fail := missedIn(v.elems); fail != "" {
			return fail
		}
	}
	return ""
}

// otherWrites finds the variables that refer to a map written through
// something else than a variable mapFlow follows it by: through a path from
// the variable (v["a"]["b"] = x), through a second variable given the map or
// one inside it, or by a function of a scanned package it is passed to.
func otherWrites(pkgs []*checkedPackage, funcs map[string]funcSource) map[*types.Var]string {
	written := map[*types.Var]bool{} // an element of the map it holds is set or deleted
	inner := map[*types.Var]string{}
	type alias struct {
		of, by *types.Var
		how    string
	}
	var aliases []alias
	for _, p := range pkgs {
		info := p.info
		write := func(m ast.Expr) { // an element of m is written
			if t := info.TypeOf(m); t == nil || !stringKeyedMap(t) {
				return
			}
			v := rootVar(m, info)
			if v == nil {
				return
			}
			if _, ok := ast.Unparen(m).(*ast.Ident); ok {
				written[v] = true
			} else {
				inner[v] = alsoWritten + types.ExprString(m)
			}
		}
		give := func(l, r ast.Expr) { // l is given r
			id, ok := ast.Unparen(l).(*ast.Ident)
			if !ok {
				return
			}
			by, _ := info.ObjectOf(id).(*types.Var)
			if of := rootVar(r, info); by != nil && of != nil && of != by {
				aliases = append(aliases, alias{of, by, by.Name()})
			}
		}
		for _, f := range p.files {
			ast.Inspect(f, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					for i, l := range n.Lhs {
						if ix, ok := ast.Unparen(l).(*ast.IndexExpr); ok {
							write(ix.X)
						}
						if len(n.Lhs) == len(n.Rhs) {
							give(l, n.Rhs[i])
						}
					}
					if len(n.Lhs) == 2 && len(n.Rhs) == 1 { // the two results of a type assertion
						give(n.Lhs[0], n.Rhs[0])
					}
				case *ast.ValueSpec:
					for i, id := range n.Names {
						if len(n.Names) == len(n.Values) || i == 0 && len(n.Values) == 1 {
							give(id, n.Values[i])
						}
					}
				case *ast.RangeStmt:
					if n.Value != nil {
						give(n.Value, n.X)
					}
				case *ast.IncDecStmt:
					if ix, ok := ast.Unparen(n.X).(*ast.IndexExpr); ok {
						write(ix.X)
					}
				case *ast.CallExpr:
					switch o := calledObject(n, info).(type) {
					case *types.Builtin:
						if o.Name() == "delete" {
							write(n.Args[0])
						}
					case *types.Func:
						src, ok := funcs[funcKey(o)]
						if !ok {
							return true
						}
						i := 0
						for _, field := range src.decl.Type.Params.List {
							for _, name := range field.Names {
								by, _ := src.info.Defs[name].(*types.Var)
								if i < len(n.Args) && by != nil {
									if of := rootVar(n.Args[i], info); of != nil && of != by {
										aliases = append(aliases, alias{of, by, name.Name + " of " + funcDisplay(o)})
									}
								}
								i++
							}
						}
					}
				}
				return true
			})
		}
	}
	for changed := true; changed; {
		changed = false
		for _, a := range aliases {
			if inner[a.of] == "" && (written[a.by] || inner[a.by] != "") {
				inner[a.of] = alsoWritten + a.how
				changed = true
			}
		}
	}
	return inner
}

// rootVar is the variable whose value, or a value inside it, e is.
func rootVar(e ast.Expr, info *types.Info) *types.Var {
	for {
		switch x := ast.Unparen(e).(type) {
		case *ast.IndexExpr:
			e = x.X
		case *ast.TypeAssertExpr:
			e = x.X
		case *ast.Ident:
			v, _ := info.ObjectOf(x).(*types.Var)
			return v
		default:
			return nil
		}
	}
}

func listOfMaps(t types.Type) bool {
	var elem types.Type
	switch u := t.Underlying().(type) {
	case *types.Slice:
		elem = u.Elem()
	case *types.Array:
		elem = u.Elem()
	default:
		return false
	}
	return stringKeyedMap(elem) || types.IsInterface(elem)
}

// elemsOf returns the elements the list e is built of: those of a
// composite literal, of an append, and of a variable all its assignments
// give it. An element it cannot see counts as one of the element type, so
// the shape keeps "object of any" beside the shapes it can name.
func (m *mapSources) elemsOf(e ast.Expr, info *types.Info, until ast.Node, depth int, seen map[*types.Var]bool) []mapValue {
	t := info.TypeOf(e)
	if depth > 8 || t == nil || isNil(e, info) {
		return nil
	}
	unseen := func() []mapValue {
		switch u := t.Underlying().(type) {
		case *types.Slice:
			return []mapValue{{pos: e.Pos(), typ: u.Elem()}}
		case *types.Array:
			return []mapValue{{pos: e.Pos(), typ: u.Elem()}}
		}
		return nil
	}
	var out []mapValue
	switch x := ast.Unparen(e).(type) {
	case *ast.CompositeLit:
		for _, el := range x.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				el = kv.Value
			}
			out = append(out, m.valueOf(el, info, until, depth+1))
		}
		return out
	case *ast.CallExpr:
		b, ok := calledObject(x, info).(*types.Builtin)
		if !ok {
			return m.returnedElems(x, info, depth, unseen)
		}
		switch b.Name() {
		case "make":
			return nil
		case "append":
			out = m.elemsOf(x.Args[0], info, until, depth, seen)
			for i, a := range x.Args[1:] {
				if x.Ellipsis.IsValid() && i == len(x.Args)-2 {
					out = mergeValues(out, m.elemsOf(a, info, until, depth, seen))
				} else {
					out = mergeValues(out, []mapValue{m.valueOf(a, info, until, depth+1)})
				}
			}
			return out
		}
	case *ast.Ident:
		v, ok := info.Uses[x].(*types.Var)
		if !ok {
			return unseen()
		}
		if seen[v] {
			return nil
		}
		if m.isParam(v) || len(m.defs[v])+len(m.elems[v]) == 0 {
			return unseen()
		}
		seen[v] = true
		if why := m.inner[v]; why != "" {
			out = unseen()
			for i := range out {
				out[i].fail = v.Name() + why
			}
			return out
		}
		for _, d := range m.defs[v] {
			out = mergeValues(out, m.elemsOf(d, info, until, depth, seen))
		}
		for _, a := range m.elems[v] {
			out = mergeValues(out, []mapValue{m.valueOf(a, info, until, depth+1)})
		}
		return out
	}
	return unseen()
}

// returnedElems returns the elements of the list a function of a scanned
// package returns as its only result.
func (m *mapSources) returnedElems(call *ast.CallExpr, info *types.Info, depth int, unseen func() []mapValue) []mapValue {
	fn, ok := calledObject(call, info).(*types.Func)
	if !ok {
		return unseen()
	}
	src, ok := m.funcs[funcKey(fn)]
	if !ok {
		return unseen()
	}
	var out []mapValue
	for _, ret := range returnsOf(src.decl.Body) {
		if len(ret.Results) != 1 {
			return unseen()
		}
		out = mergeValues(out, m.elemsOf(ret.Results[0], src.info, ret.Results[0], depth+1, map[*types.Var]bool{}))
	}
	return out
}

// isParam reports whether v is a parameter or result of a function.
func (m *mapSources) isParam(v *types.Var) bool {
	for _, b := range m.bodies {
		typ, _ := funcParts(b)
		if within(typ, v.Pos()) {
			return true
		}
	}
	return false
}

// calledObject is the function or builtin a call names.
func calledObject(call *ast.CallExpr, info *types.Info) types.Object {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		return info.Uses[fun.Sel]
	case *ast.Ident:
		return info.Uses[fun]
	}
	return nil
}

func relPosition(p token.Position) string {
	if root, err := surfaceRepoRoot(); err == nil {
		if rel, err := filepath.Rel(root, p.Filename); err == nil {
			return fmt.Sprintf("%s:%d", filepath.ToSlash(rel), p.Line)
		}
	}
	return p.String()
}

// jsonGoldenFile names the golden file of the package that prints.
func jsonGoldenFile(pkgPath string) string {
	rel := strings.TrimPrefix(strings.TrimPrefix(pkgPath, surfaceCLIPackage), "/")
	if rel == "" {
		return "commands.golden"
	}
	return strings.ReplaceAll(rel, "/", "-") + ".golden"
}

func surfaceQualifier(p *types.Package) string {
	return strings.TrimPrefix(p.Path(), surfaceModulePath+"/")
}

func surfaceTypeString(t types.Type) string {
	return types.TypeString(t, surfaceQualifier)
}

// jsonShaper describes the JSON encoding/json writes for a Go type: named
// struct types by name, each expanded once in the file's type section.
type jsonShaper struct {
	marshalers map[string]types.Type // see jsonSurface.marshalers
	marshaling map[string]bool       // the marshalers being shaped
	structs    map[string]*types.Struct
	queue      []string
	inline     map[*types.Named]bool
}

func (s *jsonShaper) shape(t types.Type) string {
	t = types.Unalias(t)
	if n := namedOf(t); n != nil {
		name := surfaceTypeString(n)
		if n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "time" && n.Obj().Name() == "Time" {
			return "string(time)"
		}
		if hasMethod(n, "MarshalJSON") {
			if mt, ok := s.marshalers[name]; ok && !s.marshaling[name] {
				s.marshaling[name] = true
				defer delete(s.marshaling, name)
				return s.shape(mt)
			}
			return "json(" + name + ")"
		}
		if hasMethod(n, "MarshalText") {
			return "string(" + name + ")"
		}
	}
	switch u := t.(type) {
	case *types.Pointer:
		return s.shape(u.Elem())
	case *types.Named:
		if st, ok := u.Underlying().(*types.Struct); ok {
			name := surfaceTypeString(u)
			if _, ok := s.structs[name]; !ok {
				s.structs[name] = st
				s.queue = append(s.queue, name)
			}
			return name
		}
		if s.inline[u] {
			return surfaceTypeString(u)
		}
		s.inline[u] = true
		defer delete(s.inline, u)
		return s.shape(u.Underlying())
	case *types.Basic:
		switch {
		case u.Info()&types.IsBoolean != 0:
			return "bool"
		case u.Info()&(types.IsInteger|types.IsFloat) != 0:
			return "number"
		case u.Info()&types.IsString != 0:
			return "string"
		case u.Kind() == types.UntypedNil:
			return "null"
		}
		return u.Name()
	case *types.Slice:
		if b, ok := u.Elem().Underlying().(*types.Basic); ok && b.Kind() == types.Byte && namedOf(u.Elem()) == nil {
			return "string(base64)"
		}
		return "array of " + s.shape(u.Elem())
	case *types.Array:
		return "array of " + s.shape(u.Elem())
	case *types.Map:
		return "object of " + s.shape(u.Elem())
	case *types.Interface, *types.TypeParam:
		return "any"
	case *types.Struct:
		return "{" + strings.Join(s.fields(u, 0), ", ") + "}"
	}
	return "unsupported(" + surfaceTypeString(t) + ")"
}

// literal describes a map by its keys, and with "... type" the values of
// the keys an open one has besides.
func (s *jsonShaper) literal(lit *mapLiteral) string {
	parts := make([]string, len(lit.keys))
	for i, k := range lit.keys {
		parts[i] = k + " " + strings.Join(s.values(lit.vals[i]), " or ")
		if lit.optional[i] {
			parts[i] += " optional"
		}
	}
	if lit.open {
		parts = append(parts, "... "+s.shape(lit.rest))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// values describes the values one key can have: each distinct shape once.
func (s *jsonShaper) values(vals []mapValue) []string {
	var shapes []string
	for _, v := range vals {
		var sh string
		switch {
		case v.lit != nil:
			sh = s.literal(v.lit)
		case len(v.elems) > 0:
			elems := s.values(v.elems)
			sh = "array of " + strings.Join(elems, " or ")
			if len(elems) > 1 {
				sh = "array of (" + strings.Join(elems, " or ") + ")"
			}
		default:
			sh = s.shape(v.typ)
		}
		if !slices.Contains(shapes, sh) {
			shapes = append(shapes, sh)
		}
	}
	return shapes
}

// fields lists the JSON members of a struct in encoding order: exported
// fields by their json tag name, embedded structs without a tag inlined.
// A name seen twice keeps its first, shallowest, occurrence.
func (s *jsonShaper) fields(st *types.Struct, depth int) []string {
	var out []string
	seen := map[string]bool{}
	add := func(name, line string) {
		if !seen[name] {
			seen[name] = true
			out = append(out, line)
		}
	}
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		tag := reflect.StructTag(st.Tag(i)).Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if f.Embedded() && name == "" {
			ft := types.Unalias(f.Type())
			if p, ok := ft.(*types.Pointer); ok {
				ft = types.Unalias(p.Elem())
			}
			if inner, ok := ft.Underlying().(*types.Struct); ok && depth < 8 && !marshals(ft) {
				for _, l := range s.fields(inner, depth+1) {
					n, _, _ := strings.Cut(l, " ")
					add(n, l)
				}
				continue
			}
			if !f.Exported() {
				continue
			}
		}
		if !f.Exported() {
			continue
		}
		if name == "" {
			name = f.Name()
		}
		line := name + " " + s.shape(f.Type())
		for _, o := range strings.Split(opts, ",") {
			switch o {
			case "omitempty", "omitzero", "string":
				line += " " + o
			}
		}
		add(name, line)
	}
	return out
}

func marshals(t types.Type) bool {
	n := namedOf(t)
	return n != nil && (hasMethod(n, "MarshalJSON") || hasMethod(n, "MarshalText"))
}

func namedOf(t types.Type) *types.Named {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	n, _ := t.(*types.Named)
	return n
}

func hasMethod(n *types.Named, name string) bool {
	ms := types.NewMethodSet(types.NewPointer(n))
	for i := 0; i < ms.Len(); i++ {
		if ms.At(i).Obj().Name() == name {
			return true
		}
	}
	return false
}

// render writes the golden file of one printing package: the listed
// results, then the shape of each, then each named struct they reach.
func (a *jsonSurface) render(file string, listed []string, tags []string) string {
	var b strings.Builder
	b.WriteString(goldenHeader("cli-json-golden", "The field names and types of each result platformctl prints with --output json and --output yaml from package "+goldenFilePackage(file)+".", tags))
	b.WriteString("\n")
	for _, name := range listed {
		b.WriteString("print " + name + "\n")
	}
	b.WriteString("\n")
	s := &jsonShaper{marshalers: a.marshalers, marshaling: map[string]bool{}, structs: map[string]*types.Struct{}, inline: map[*types.Named]bool{}}
	printed := a.byFile[file]
	for _, name := range listed {
		r, ok := printed[name]
		if !ok {
			continue
		}
		if r.proto {
			b.WriteString("result " + name + ": proto3 JSON\n")
			continue
		}
		if r.lit != nil {
			b.WriteString("result " + name + ": " + s.literal(r.lit) + "\n")
			continue
		}
		b.WriteString("result " + name + ": " + s.shape(r.typ) + "\n")
	}
	for len(s.queue) > 0 {
		name := s.queue[0]
		s.queue = s.queue[1:]
		s.fields(s.structs[name], 0) // reach the types it names
	}
	for _, name := range sortedKeys(s.structs) {
		b.WriteString("\ntype " + name + "\n")
		for _, l := range s.fields(s.structs[name], 0) {
			b.WriteString("  " + l + "\n")
		}
	}
	return b.String()
}

func goldenFilePackage(file string) string {
	rel := strings.TrimSuffix(file, ".golden")
	if rel == "commands" {
		return "pkg/cli/commands"
	}
	return "pkg/cli/commands/" + strings.ReplaceAll(rel, "-", "/")
}

// shapeSection is a golden file without its header and print list.
func shapeSection(text string) string {
	var keep []string
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "#") || strings.HasPrefix(l, "print ") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.TrimSpace(strings.Join(keep, "\n"))
}

type jsonGolden struct {
	text   string
	prints []string
}

func readJSONGoldens(t *testing.T) map[string]jsonGolden {
	t.Helper()
	entries, err := os.ReadDir(jsonGoldenDir)
	if err != nil {
		t.Fatalf("read %s: %v; %s", jsonGoldenDir, err, surfaceRewriteUsage)
	}
	out := map[string]jsonGolden{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".golden") || testutil.IsReleasedGolden(e.Name()) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(jsonGoldenDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		g := jsonGolden{text: string(data)}
		for _, l := range strings.Split(g.text, "\n") {
			if p, ok := strings.CutPrefix(l, "print "); ok {
				g.prints = append(g.prints, p)
			}
		}
		out[e.Name()] = g
	}
	return out
}

var jsonGoldenWrite sync.Once

// writeJSONGoldens rewrites testdata/output/ from the code: one file per
// printing package, and none for a package that prints nothing.
func writeJSONGoldens(t *testing.T, a *jsonSurface, tags []string) {
	t.Helper()
	var err error
	jsonGoldenWrite.Do(func() {
		if err = os.MkdirAll(jsonGoldenDir, 0o755); err != nil {
			return
		}
		entries, rerr := os.ReadDir(jsonGoldenDir)
		if rerr != nil {
			err = rerr
			return
		}
		for _, e := range entries {
			if _, ok := a.byFile[e.Name()]; !ok && strings.HasSuffix(e.Name(), ".golden") && !testutil.IsReleasedGolden(e.Name()) {
				if err = os.Remove(filepath.Join(jsonGoldenDir, e.Name())); err != nil {
					return
				}
			}
		}
		for file, printed := range a.byFile {
			text := a.render(file, sortedKeys(printed), tags)
			if err = os.WriteFile(filepath.Join(jsonGoldenDir, file), []byte(text), 0o644); err != nil {
				return
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func uniqueStrings(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// fixtureFakes are stand-ins for the standard library and pkg/cli, enough
// for the analyzer to recognise os.Stdout, encoding/json and the printers.
var fixtureFakes = []fixtureSource{
	{"io", `package io
type Writer interface{ Write(p []byte) (int, error) }`},
	{"os", `package os
type File struct{}
func (*File) Write(p []byte) (int, error) { return len(p), nil }
var Stdout, Stderr = &File{}, &File{}`},
	{"encoding/json", `package json
import "io"
type Encoder struct{ w io.Writer }
func NewEncoder(w io.Writer) *Encoder { return &Encoder{w: w} }
func (*Encoder) SetIndent(prefix, indent string) {}
func (*Encoder) Encode(v any) error { return nil }
func Marshal(v any) ([]byte, error) { return nil, nil }`},
	{surfaceModulePath + "/pkg/cli", `package cli
type OutputFormat string
const (
	OutputFormatTable OutputFormat = "table"
	OutputFormatJSON  OutputFormat = "json"
	OutputFormatYAML  OutputFormat = "yaml"
)
type Printer struct{}
func NewPrinter(format OutputFormat, noColor bool) *Printer { return &Printer{} }
func (*Printer) Print(v any) error { return nil }
type BaseCommand struct{ printer *Printer }
func (b *BaseCommand) Output(v any) error { return b.printer.Print(v) }`},
	{"github.com/spf13/cobra", `package cobra
type Command struct {
	Use  string
	RunE func(cmd *Command, args []string) error
}`},
}

type fixtureSource struct {
	path, src string
}

// fixtureSurface type-checks the fake packages, then the command packages
// given (paths below pkg/cli/commands), and runs collectPrints on the
// command packages alone, as analyzeJSONSurface does.
func fixtureSurface(t *testing.T, cmds ...fixtureSource) *jsonSurface {
	t.Helper()
	fset := token.NewFileSet()
	checked := map[string]*types.Package{}
	imp := importerFunc(func(path string) (*types.Package, error) {
		if p, ok := checked[path]; ok {
			return p, nil
		}
		return nil, fmt.Errorf("fixture has no package %s", path)
	})
	var out []*checkedPackage
	check := func(s fixtureSource) *checkedPackage {
		f, err := parser.ParseFile(fset, s.path+"/fixture.go", s.src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		cp := &checkedPackage{path: s.path, files: []*ast.File{f}, info: &types.Info{
			Types: map[ast.Expr]types.TypeAndValue{},
			Defs:  map[*ast.Ident]types.Object{},
			Uses:  map[*ast.Ident]types.Object{},
		}}
		conf := types.Config{Importer: imp}
		p, err := conf.Check(s.path, fset, cp.files, cp.info)
		if err != nil {
			t.Fatalf("type-check fixture %s: %v", s.path, err)
		}
		checked[s.path] = p
		return cp
	}
	for _, s := range fixtureFakes {
		check(s)
	}
	for _, s := range cmds {
		s.path = surfaceCLIPackage + "/" + s.path
		out = append(out, check(s))
	}
	return collectPrints(fset, out)
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

// fixtureRender renders the golden of fixture package pkg with every
// printed result listed, without the header.
func fixtureRender(a *jsonSurface, pkg string) string {
	file := pkg + ".golden"
	return shapeSection(a.render(file, sortedKeys(a.byFile[file]), nil))
}

// TestCollectOutputFacts: a command that never reaches a printer, a function
// that encodes data itself and a branch for one format are each found.
func TestCollectOutputFacts(t *testing.T) {
	facts := fixtureSurface(t, fixtureSource{"fx", `package fx
import (
	"encoding/json"
	"github.com/spf13/cobra"
	"` + surfaceModulePath + `/pkg/cli"
)
type result struct{ Name string }
func show(p *cli.Printer) error { return p.Print(result{}) }
func newShow(p *cli.Printer) *cobra.Command {
	return &cobra.Command{Use: "show <name>", RunE: func(cmd *cobra.Command, args []string) error { return show(p) }}
}
func newPassed(p *cli.Printer) *cobra.Command { return newRunner("passed", func() error { return show(p) }) }
func newRunner(use string, run func() error) *cobra.Command {
	return &cobra.Command{Use: "runner", RunE: func(cmd *cobra.Command, args []string) error { return run() }}
}
func newSilent() *cobra.Command {
	return &cobra.Command{Use: "silent", RunE: func(cmd *cobra.Command, args []string) error { return nil }}
}
func newGroup() *cobra.Command { return &cobra.Command{Use: "group"} }
func encode() { _, _ = json.Marshal(result{}) }
func jsonOnly(f cli.OutputFormat) bool {
	if f == cli.OutputFormatJSON { return true }
	return false
}
func yamlCase(f cli.OutputFormat) bool {
	switch f {
	case cli.OutputFormatYAML: return true
	}
	return false
}
func both(f cli.OutputFormat) bool {
	if f == cli.OutputFormatJSON || f == cli.OutputFormatYAML { return true }
	return false
}
func fixed() error { return cli.NewPrinter(cli.OutputFormatTable, false).Print(result{}) }
func chosen(f cli.OutputFormat) error { return cli.NewPrinter(f, false).Print(result{}) }`}).output

	for _, c := range []struct {
		what string
		got  map[string]string
		want []string
	}{
		{"silent commands", facts.silent, []string{"fx.newSilent silent"}},
		{"own encoders", facts.encoders, []string{"fx.encode"}},
		{"one format", facts.oneFormat, []string{"fx.fixed", "fx.jsonOnly", "fx.yamlCase"}},
	} {
		if got := sortedKeys(c.got); strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s = %q, want %q", c.what, got, c.want)
		}
	}
}

// TestCollectPrints_BaseCommandOutput: a value passed to
// (*cli.BaseCommand).Output is printed.
func TestCollectPrints_BaseCommandOutput(t *testing.T) {
	a := fixtureSurface(t, fixtureSource{"fx", `package fx
import "` + surfaceModulePath + `/pkg/cli"
type result struct {
	Name string ` + "`json:\"name\"`" + `
}
func run(b *cli.BaseCommand) error { return b.Output(result{}) }`})
	if len(a.unresolved) > 0 {
		t.Fatalf("unresolved: %v", a.unresolved)
	}
	got := fixtureRender(a, "fx")
	want := "result pkg/cli/commands/fx.result: pkg/cli/commands/fx.result"
	if !strings.Contains(got, want) || !strings.Contains(got, "name string") {
		t.Fatalf("the value given to BaseCommand.Output is not listed:\n%s", got)
	}
}

// TestCollectPrints_WriterParameter: JSON written to a writer parameter is
// printed where a caller passes os.Stdout, and only there, also when the
// function writes through a local alias of the parameter.
func TestCollectPrints_WriterParameter(t *testing.T) {
	a := fixtureSurface(t, fixtureSource{"fx", `package fx
import (
	"encoding/json"
	"io"
	"os"
)
type shown struct{ A string ` + "`json:\"a\"`" + ` }
type hidden struct{ B string ` + "`json:\"b\"`" + ` }
type deep struct{ C string ` + "`json:\"c\"`" + ` }
type direct struct{ D string ` + "`json:\"d\"`" + ` }
func encodeJSON(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
func writeDirect(w io.Writer) error { return json.NewEncoder(w).Encode(direct{}) }
func through(w io.Writer, v any) error { return encodeJSON(w, v) }
func show() error { return encodeJSON(os.Stdout, shown{}) }
func log() error { return encodeJSON(os.Stderr, hidden{}) }
func showDeep() error {
	out := os.Stdout
	return through(out, deep{})
}
func showDirect() error { return writeDirect(os.Stdout) }
type aliased struct{ E string ` + "`json:\"e\"`" + ` }
type quiet struct{ F string ` + "`json:\"f\"`" + ` }
type defaulted struct{ G string ` + "`json:\"g\"`" + ` }
func encodeAlias(w io.Writer, v any) error {
	var out io.Writer = w
	dst := out
	return json.NewEncoder(dst).Encode(v)
}
func showAlias() error { return encodeAlias(os.Stdout, aliased{}) }
func logAlias() error { return encodeAlias(os.Stderr, quiet{}) }
func encodeDefault(w io.Writer) error {
	out := w
	if out == nil {
		out = os.Stdout
	}
	return json.NewEncoder(out).Encode(defaulted{})
}
func showDefault() error { return encodeDefault(nil) }`})
	if len(a.unresolved) > 0 {
		t.Fatalf("unresolved: %v", a.unresolved)
	}
	got := sortedKeys(a.byFile["fx.golden"])
	want := []string{"pkg/cli/commands/fx.aliased", "pkg/cli/commands/fx.deep", "pkg/cli/commands/fx.defaulted", "pkg/cli/commands/fx.direct", "pkg/cli/commands/fx.shown"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("printed results through a writer parameter:\ngot  %q\nwant %q", got, want)
	}
}

// TestShape_ReturnedMap: a printed map built by a function is followed into
// it; keys set under an if are optional, and a map with a key that is not a
// constant is reported as unresolved.
func TestShape_ReturnedMap(t *testing.T) {
	a := fixtureSurface(t, fixtureSource{"fx", `package fx
import "` + surfaceModulePath + `/pkg/cli"
type detail struct {
	ID   int
	Cert string
	Tags []string
}
func buildOutput(d *detail) map[string]interface{} {
	output := map[string]interface{}{
		"id": d.ID,
	}
	if d.Cert != "" {
		output["cert"] = d.Cert
	}
	output["tags"] = d.Tags
	return output
}
func buildDynamic(d *detail) map[string]interface{} {
	output := map[string]interface{}{"id": d.ID}
	for _, tag := range d.Tags {
		output[tag] = true
	}
	return output
}
func runGet(b *cli.BaseCommand, d *detail) error {
	output := buildOutput(d)
	return b.Output(output)
}
func runDynamic(b *cli.BaseCommand, d *detail) error { return b.Output(buildDynamic(d)) }`})
	got := fixtureRender(a, "fx")
	want := "result map from buildOutput in runGet: {id number, cert string optional, tags array of string}"
	if !strings.Contains(got, want) {
		t.Fatalf("the map buildOutput returns is not followed; want %q in:\n%s", want, got)
	}
	if strings.Contains(got, "runDynamic") {
		t.Fatalf("a map with a dynamic key is listed:\n%s", got)
	}
	if len(a.unresolved) != 1 || !strings.Contains(a.unresolved[0], "buildDynamic") {
		t.Fatalf("unresolved = %q, want the map buildDynamic returns", a.unresolved)
	}
}

// TestShape_ReturnedMapWithError: a printed map that is one result of
// several is followed into the function that returns it, and one filled by a
// decoder keeps its generic type.
func TestShape_ReturnedMapWithError(t *testing.T) {
	a := fixtureSurface(t, fixtureSource{"fx", `package fx
import "` + surfaceModulePath + `/pkg/cli"
func fulfill(id string) (map[string]string, error) {
	if id == "" {
		return nil, error(nil)
	}
	return map[string]string{"session_id": id, "status": "ok"}, nil
}
func poll(id string, done bool) (map[string]interface{}, error) {
	if !done {
		return map[string]interface{}{"session_id": id, "status": "pending"}, nil
	}
	return map[string]interface{}{"session_id": id, "status": "ok", "config": id}, nil
}
func through(id string) (map[string]interface{}, error) { return poll(id, true) }
func named(id string) (n int, out map[string]any, err error) {
	if id == "" {
		return
	}
	out = map[string]any{"id": id}
	return
}
func decode(into *map[string]any) error { return nil }
func decoded() (map[string]any, error) {
	var out map[string]any
	if err := decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}
func runFulfill(b *cli.BaseCommand) error {
	out, err := fulfill("a")
	if err != nil {
		return err
	}
	return b.Output(out)
}
func runPoll(b *cli.BaseCommand) error {
	var out map[string]interface{}
	var err error
	if out, err = poll("a", true); err != nil {
		return err
	}
	return b.Output(out)
}
func runThrough(b *cli.BaseCommand) error {
	out, _ := through("a")
	out["extra"] = 1
	return b.Output(out)
}
func runNamed(b *cli.BaseCommand) error {
	_, out, _ := named("a")
	return b.Output(out)
}
func runDecoded(b *cli.BaseCommand) error {
	out, _ := decoded()
	return b.Output(out)
}`})
	if len(a.unresolved) > 0 {
		t.Fatalf("unresolved: %v", a.unresolved)
	}
	want := strings.Join([]string{
		"result map from fulfill in runFulfill: {session_id string, status string}",
		"result map from named in runNamed: {id string}",
		"result map from poll in runPoll: {session_id string, status string, config string optional}",
		"result map from through in runThrough: {session_id string, status string, config string optional, extra number}",
		"result map[string]any: object of any",
	}, "\n")
	if got := fixtureRender(a, "fx"); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// TestShape_DecodedMap: a key the code sets on a map a decoder also fills is
// named beside the keys only the decoder knows.
func TestShape_DecodedMap(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"set after", `out := map[string]any{}; decode(&out); out["status"] = s`, "map literal in run: {status string, ... any}"},
		{"set before and after", `out := map[string]any{"id": 1}; decode(&out); out["status"] = s`, "map literal in run: {id number or any optional, status string, ... any}"},
		{"set again", `out := map[string]any{"id": 1}; decode(&out); out["id"] = s`, "map literal in run: {id string, ... any}"},
		{"set under a condition", `var out map[string]any; decode(&out); if c { out["status"] = s }`, "map literal in run: {status string optional, ... any}"},
		{"decoded on one path", `out := map[string]any{"id": 1}; if c { decode(&out); out["status"] = s }`, "map literal in run: {id number or any optional, status string optional, ... any}"},
		{"decoded in a loop", `out := map[string]any{}; for c { decode(&out); out["status"] = s }`, "map literal in run: {status string optional, ... any}"},
		{"key set at run time", `var out map[string]any; decode(&out); out[s] = 1; out["status"] = s`, "map literal in run: {status string, ... any}"},
		{"typed values", `var out map[string]string; decodeText(&out); out["status"] = s`, "map literal in run: {status string, ... string}"},
		{"nested", `var n map[string]any; decode(&n); n["status"] = s; out := map[string]any{"n": n}`, "map literal in run: {n {status string, ... any}}"},
		{"returned", `out := decoded(s)`, "map from decoded in run: {status string, ... any}"},
		{"deleted", `out := map[string]any{}; decode(&out); out["status"] = s; delete(out, "status")`, "map[string]any: object of any"},
		{"only decoded", `var out map[string]any; decode(&out)`, "map[string]any: object of any"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := fixtureSurface(t, fixtureSource{"fx", `package fx
import "` + surfaceModulePath + `/pkg/cli"
func decode(into *map[string]any) {}
func decodeText(into *map[string]string) {}
func decoded(s string) map[string]any {
	var out map[string]any
	decode(&out)
	out["status"] = s
	return out
}
func run(b *cli.BaseCommand, c bool, s string) error {
	` + tc.body + `
	return b.Output(out)
}`})
			if len(a.unresolved) > 0 {
				t.Fatalf("unresolved: %v", a.unresolved)
			}
			if got, want := fixtureRender(a, "fx"), "result "+tc.want; got != want {
				t.Fatalf("got  %s\nwant %s", got, want)
			}
		})
	}
}

// TestShape_NestedMap: a map or a list of maps under a key of a printed map
// is described by its own keys, and one whose keys the code does not name by
// its type.
func TestShape_NestedMap(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"literal", `out["n"] = map[string]any{"a": 1, "m": map[string]bool{"b": c}}`, "{n {a number, m {b bool}}}"},
		{"set under a condition", `if c { out["n"] = map[string]any{"a": 1} }`, "{n {a number} optional}"},
		{"variable", `n := map[string]any{"a": 1}; if c { n["b"] = "x" }; out["n"] = n`, "{n {a number, b string optional}}"},
		{"interface variable", `var n any = map[string]any{"a": 1}; out["n"] = n`, "{n {a number}}"},
		{"interface parameter", `if c { v = map[string]any{"a": 1} }; out["n"] = v`, "{n any}"},
		{"interface assigned later", `var n any; if c { n = map[string]any{"a": 1} }; out["n"] = n`, "{n any}"},
		{"interface assigned by a call", `var n any = map[string]any{"a": 1}; if c { n, _ = anyErr("x") }; out["n"] = n`, "{n any}"},
		{"interface assigned by a range", `var n any = map[string]any{"a": 1}; for _, n = range []any{"x"} {}; out["n"] = n`, "{n any}"},
		{"interface filled by a decoder", `var n any = map[string]any{"a": 1}; decode(&n); out["n"] = n`, "{n any}"},
		{"different maps", `if c { out["n"] = map[string]any{"a": 1} } else { out["n"] = map[string]any{"b": 1} }`, "{n {a number} or {b number}}"},
		{"function", `out["n"] = item("x")`, "{n {id string}}"},
		{"function with error", `n, _ := itemErr("x"); out["n"] = n`, "{n {id string}}"},
		{"appended list", `var l []map[string]any; for _, id := range ids { l = append(l, item(id)) }; out["n"] = l`, "{n array of {id string}}"},
		{"indexed list", `l := make([]map[string]any, len(ids)); for i, id := range ids { l[i] = item(id) }; out["n"] = l`, "{n array of {id string}}"},
		{"literal list", `out["n"] = []any{map[string]any{"a": 1}, "x"}`, "{n array of ({a number} or string)}"},
		{"returned list", `out["n"] = items(ids)`, "{n array of {id string}}"},
		{"list of a parameter", `out["n"] = append(given, item("x"))`, "{n array of (object of any or {id string})}"},
		{"keys set at run time", `n := map[string]string{}; for _, id := range ids { n[id] = id }; out["n"] = n`, "{n object of string}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := fixtureSurface(t, fixtureSource{"fx", `package fx
import "` + surfaceModulePath + `/pkg/cli"
func item(id string) map[string]any { return map[string]any{"id": id} }
func itemErr(id string) (map[string]any, error) { return item(id), nil }
func anyErr(id string) (any, error) { return id, nil }
func decode(into *any) {}
func items(ids []string) []map[string]any {
	out := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		out = append(out, item(id))
	}
	return out
}
func run(b *cli.BaseCommand, c bool, ids []string, given []map[string]any, v any) error {
	out := map[string]any{}
	` + tc.body + `
	return b.Output(out)
}`})
			if len(a.unresolved) > 0 {
				t.Fatalf("unresolved: %v", a.unresolved)
			}
			if got, want := fixtureRender(a, "fx"), "result map literal in run: "+tc.want; got != want {
				t.Fatalf("got  %s\nwant %s", got, want)
			}
		})
	}
}

// TestShape_SetAfterAttachment: a map is shared by the variable it was built
// in and the value it is put in, so a key set on it up to the print is
// listed. A write that is not followed is reported as unresolved.
func TestShape_SetAfterAttachment(t *testing.T) {
	const literal = "map literal in run: "
	for _, tc := range []struct{ name, body, want, unresolved string }{
		{"set after", `out["n"] = n; n["s"] = s`, literal + "{n {id number, s string}}", ""},
		{"set under a condition", `out["n"] = n; if c { n["s"] = s }`, literal + "{n {id number, s string optional}}", ""},
		{"attached under a condition", `if c { out["n"] = n }; n["s"] = s`, literal + "{n {id number, s string} optional}", ""},
		{"set after the print", `out["n"] = n; if c { return b.Output(out) }; n["s"] = s; return nil`, literal + "{n {id number}}", ""},
		{"deleted after", `out["n"] = n; n["s"] = s; delete(n, "id")`, literal + "{n {s string}}", ""},
		{"decoded after", `out["n"] = n; decode(&n); n["s"] = s`, literal + "{n {id number or any optional, s string, ... any}}", ""},
		{"other map given after", `out["n"] = n; n["s"] = s; n = map[string]any{}; n["t"] = 1`, literal + "{n {id number, s string}}", ""},
		{"in the literal", `out = map[string]any{"n": n}; n["s"] = s`, literal + "{n {id number, s string}}", ""},
		{"in the printed literal", `n["s"] = s; return b.Output(map[string]any{"n": n})`, literal + "{n {id number, s string}}", ""},
		{"two levels", `m := map[string]any{"n": n}; out["m"] = m; n["s"] = s; m["t"] = 1`, literal + "{m {n {id number, s string}, t number}}", ""},
		{"interface variable", `var v any = n; out["n"] = v; n["s"] = s`, literal + "{n {id number, s string}}", ""},
		{"in a loop", `for range ids { n := map[string]any{"id": 1}; out["n"] = n; n["s"] = s }`, literal + "{n {id number, s string} optional}", ""},
		{"list", `out["l"] = []any{n}; n["s"] = s`, literal + "{l array of {id number, s string}}", ""},
		{"appended in a loop", `var l []any; for range ids { n := map[string]any{"id": 1}; l = append(l, n); if c { break }; n["s"] = s }; out["l"] = l`, literal + "{l array of {id number, s string optional}}", ""},
		{"set in a function literal", `out["n"] = n; func() { n["s"] = s }()`, literal + "{n {id number, s string optional}}", ""},
		{"attached in a function literal", `func() { out["n"] = n }(); n["s"] = s`, literal + "{n {id number, s string} optional}", ""},
		{"built in a function literal", `func() { n := map[string]any{"id": 1}; out["n"] = n; n["s"] = s }()`, literal + "{n {id number, s string} optional}", ""},
		{"printed in a function literal", `show := func() error { return b.Output(out) }; out["n"] = n; n["s"] = s; return show()`, literal + "{n {id number, s string optional} optional}", ""},
		{"set before a return", `out = build(s)`, "map from build in run: {n {id number, s string}}", ""},
		{"set between two returns", `out = early(s, c)`, "map from early in run: {n {id number, s string optional}}", ""},
		{"key set at run time", `out["n"] = n; n[s] = s`, literal + "{n object of any}", ""},

		{"set through a second variable", `out["n"] = n; m := n; m["s"] = s`, "", "also written through m"},
		{"set through the outer map", `out["n"] = n; out["n"].(map[string]any)["s"] = s`, "", `also written through out["n"].(map[string]any)`},
		{"set through a value of the outer map", `out["n"] = n; m, _ := out["n"].(map[string]any); m["s"] = s`, "", "also written through m"},
		{"set through a range over the list", `l := []map[string]any{n}; out["l"] = l; for _, e := range l { e["s"] = s }`, "", "also written through e"},
		{"set by a function", `out["n"] = n; fill(n, s)`, "", "also written through m of fill"},
		{"set by a function of a function", `out["n"] = n; fillAll(n, s)`, "", "also written through m of fillAll"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := fixtureSurface(t, fixtureSource{"fx", `package fx
import "` + surfaceModulePath + `/pkg/cli"
func decode(into *map[string]any) {}
func fill(m map[string]any, s string) { m["s"] = s }
func fillAll(m map[string]any, s string) { fill(m, s) }
func build(s string) map[string]any {
	n := map[string]any{"id": 1}
	out := map[string]any{"n": n}
	n["s"] = s
	return out
}
func early(s string, c bool) map[string]any {
	n := map[string]any{"id": 1}
	out := map[string]any{"n": n}
	if c {
		return out
	}
	n["s"] = s
	return out
}
func run(b *cli.BaseCommand, c bool, s string, ids []string) error {
	out, n := map[string]any{}, map[string]any{"id": 1}
	_, _ = out, n
	` + tc.body + `
	` + map[bool]string{false: "return b.Output(out)"}[strings.Contains(tc.body, "b.Output(")] + `
}`})
			if tc.unresolved != "" {
				if len(a.unresolved) != 1 || !strings.Contains(a.unresolved[0], tc.unresolved) {
					t.Fatalf("unresolved = %q, want one with %q; golden:\n%s", a.unresolved, tc.unresolved, fixtureRender(a, "fx"))
				}
				return
			}
			if len(a.unresolved) > 0 {
				t.Fatalf("unresolved: %v", a.unresolved)
			}
			if got, want := fixtureRender(a, "fx"), "result "+tc.want; got != want {
				t.Fatalf("got  %s\nwant %s", got, want)
			}
		})
	}
}

// TestShape_SetOnEveryPath: a key is required when every path to the print
// sets it, and optional when one does not.
func TestShape_SetOnEveryPath(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"if and else", `if c { out["k"] = "a" } else { out["k"] = "b" }`, "{id number, k string}"},
		{"else if without else", `if c { out["k"] = "a" } else if d { out["k"] = "b" }`, "{id number, k string optional}"},
		{"else removed", `if c { out["k"] = "a" }`, "{id number, k string optional}"},
		{"other branch returns", `if c { out["k"] = "a" } else { return nil }`, "{id number, k string}"},
		{"other branch panics", `if c { out["k"] = "a" } else { panic("no") }`, "{id number, k string}"},
		{"different types", `if c { out["k"] = "a" } else { out["k"] = 1 }`, "{id number, k string or number}"},
		{"nested branches", `if c { if d { out["k"] = "a" } else { out["k"] = "b" } } else { out["k"] = "c" }`, "{id number, k string}"},
		{"switch with default", `switch n { case 1: out["k"] = "a"; case 2: out["k"] = "b"; default: out["k"] = "c" }`, "{id number, k string}"},
		{"switch without default", `switch n { case 1: out["k"] = "a"; case 2: out["k"] = "b" }`, "{id number, k string optional}"},
		{"switch with a break", `switch n { case 1: if c { break }; out["k"] = "a"; default: out["k"] = "c" }`, "{id number, k string optional}"},
		{"switch with fallthrough", `switch n { case 1: fallthrough; default: out["k"] = "c" }`, "{id number, k string}"},
		{"loop body", `for i := 0; i < n; i++ { out["k"] = "a" }`, "{id number, k string optional}"},
		{"loop left by break", `for { if c { out["k"] = "a"; break } }`, "{id number, k string}"},
		{"labeled break", `outer: for { for { if c { break outer }; out["k"] = "a" } }`, "{id number, k string optional}"},
		{"print in the branch that sets it", `if c { out["k"] = "a"; return b.Output(out) }; return nil`, "{id number, k string}"},
		{"set after the print", `if c { return b.Output(out) }; out["k"] = "a"; return nil`, "{id number}"},
		{"variable set in both branches", `if c { out = map[string]any{"k": 1} } else { out = map[string]any{"k": 2, "l": 3} }`, "{k number, l number optional}"},
		{"deleted", `out["k"] = "a"; delete(out, "id")`, "{k string}"},
		{"set in a function literal", `func() { out["k"] = "a" }()`, "{id number, k string optional}"},
		{"printed in a function literal", `out["k"] = "a"; show := func() error { return b.Output(out) }; out["l"] = 1; return show()`, "{id number, k string, l number optional}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := fixtureSurface(t, fixtureSource{"fx", `package fx
import "` + surfaceModulePath + `/pkg/cli"
func run(b *cli.BaseCommand, c, d bool, n int) error {
	out := map[string]any{"id": 1}
	` + tc.body + `
	` + map[bool]string{false: "return b.Output(out)"}[strings.Contains(tc.body, "b.Output(")] + `
}`})
			if len(a.unresolved) > 0 {
				t.Fatalf("unresolved: %v", a.unresolved)
			}
			if got, want := fixtureRender(a, "fx"), "result map literal in run: "+tc.want; got != want {
				t.Fatalf("got  %s\nwant %s", got, want)
			}
		})
	}
}

// TestShape_Marshaler: a MarshalJSON of a scanned package that returns
// json.Marshal(v) is shaped as the static type of v; any other MarshalJSON
// there is reported as unresolved.
func TestShape_Marshaler(t *testing.T) {
	a := fixtureSurface(t, fixtureSource{"fx", `package fx
import (
	"encoding/json"
	"` + surfaceModulePath + `/pkg/cli"
)
type document struct {
	State string ` + "`json:\"state\"`" + `
}
type Result struct{ state string }
func (r *Result) document() document { return document{State: r.state} }
func (r *Result) MarshalJSON() ([]byte, error) { return json.Marshal(r.document()) }
type seconds int64
func (s seconds) text() string { return "" }
func (s seconds) MarshalJSON() ([]byte, error) { return json.Marshal(s.text()) }
type opaque struct{}
func (opaque) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(1)
	return b, err
}
type item struct {
	At    seconds ` + "`json:\"at\"`" + `
	Other opaque  ` + "`json:\"other\"`" + `
}
func runStatus(b *cli.BaseCommand) error { return b.Output(&Result{}) }
func runItem(b *cli.BaseCommand) error { return b.Output(item{}) }`})
	got := fixtureRender(a, "fx")
	for _, want := range []string{
		"result pkg/cli/commands/fx.Result: pkg/cli/commands/fx.document",
		"  state string",
		"  at string",
	} {
		if !strings.Contains(got, want+"\n") {
			t.Fatalf("want %q in:\n%s", want, got)
		}
	}
	if len(a.unresolved) != 1 || !strings.Contains(a.unresolved[0], "MarshalJSON of pkg/cli/commands/fx.opaque") {
		t.Fatalf("unresolved = %q, want the MarshalJSON of opaque", a.unresolved)
	}
}
