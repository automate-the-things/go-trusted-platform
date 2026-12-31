package arch

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// #4517: a job that can run on a self-hosted runner shares its daemon with
// other runs. It builds, pulls and starts the toolchain, integration, tools
// and module cache images under the name `scripts/ci-image-once.sh tag`
// prints for it, never under the one every run computes from the content.

const (
	imageNamesOnce = `scripts/ci-image-once\.sh`
	imageNamesVar  = `(TOOLCHAIN_IMAGE|IT_IMAGE|TOOLS_IMAGE|MODCACHE_IMAGE)`
)

var (
	// x=$(... ci-image-once.sh tag ...): $x is this job's name.
	imageNamesTagged = regexp.MustCompile(`^\s*([A-Za-z_]\w*)=\$\(` + imageNamesOnce + ` tag (.*)\)\s*$`)
	// echo "X=..." >> "$GITHUB_ENV"
	imageNamesExport = regexp.MustCompile(`echo "` + imageNamesVar + `=(.*)" >> "?\$\{?GITHUB_ENV`)
	imageNamesBuild  = regexp.MustCompile(`\bmake\b.*\bdocker-build-(toolchain|it|integration|tools|modcache)\b`)
	imageNamesOnceOf = regexp.MustCompile(`^\s*(?:[A-Z_]+=\S+\s+)*` + imageNamesOnce + ` build (?:--own )?"\$([A-Za-z_]\w*)" -- `)
	imageNamesPull   = regexp.MustCompile(`scripts/ci-image-cache\.sh pull(?: (toolchain|it|tools|modcache)\b)?`)
	imageNamesShared = regexp.MustCompile(`(\S*)\$\((?:\w+=\S+ )?make -s "?(\$\w+|toolchain|it|tools|modcache)-image"?\)`)
	imageNamesHeld   = regexp.MustCompile(`^\s*([A-Za-z_]\w*)=\$\(make -s \w+-image\)\s*$`)
	imageNamesStart  = regexp.MustCompile(`\b(docker (run|create|compose)|make)\b`)
)

// imageNamesLines is the run script without comments, each command that
// continues over several lines joined into one.
func imageNamesLines(run string) []string {
	return strings.Split(strings.ReplaceAll(offlineCommands(run), "\\\n", ""), "\n")
}

// imageNamesProblems lists each place where a job of the workflow that can run
// on a self-hosted runner names one of the images without ci-image-once.sh,
// and counts the builds and pulls it read.
func imageNamesProblems(data []byte) (problems []string, uses int, err error) {
	var wf poolWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return nil, 0, err
	}
	names := make([]string, 0, len(wf.Jobs))
	for name := range wf.Jobs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		job := wf.Jobs[name]
		if len(job.Steps) == 0 || offlineHostedOnly(job.RunsOn) {
			continue
		}
		p, n := imageNamesJobProblems(job)
		if n > 0 && wf.Env["CI_IMAGE_RUN_TAG"] != "1" {
			p = append(p, `the workflow's env has no CI_IMAGE_RUN_TAG: "1"`)
		}
		for _, s := range p {
			problems = append(problems, name+": "+s)
		}
		uses += n
	}
	return problems, uses, nil
}

func imageNamesJobProblems(job poolJob) (problems []string, uses int) {
	own := map[string]string{} // variable -> what ci-image-once.sh named
	pulled := map[string]string{}
	literal := func(where string, env map[string]string) {
		for v := range env {
			if regexp.MustCompile(`^` + imageNamesVar + `$`).MatchString(v) {
				problems = append(problems, where+": env sets "+v+", which is not ci-image-once.sh's name")
			}
		}
	}
	literal("job", job.Env)
	for _, st := range job.Steps {
		literal(st.Name, st.Env)
		bad := func(line, why string) {
			problems = append(problems, st.Name+": "+why+": "+strings.TrimSpace(line))
		}
		toolsPulled := false
		lines := imageNamesLines(st.Run)
		for _, line := range lines {
			if m := imageNamesTagged.FindStringSubmatch(line); m != nil {
				own[m[1]] = m[2]
			}
			if m := imageNamesExport.FindStringSubmatch(line); m != nil {
				v, ref := m[2], strings.TrimPrefix(m[2], "$")
				switch {
				case strings.HasPrefix(v, "$(scripts/ci-image-once.sh tag "):
					own[m[1]] = v
				case ref != v && own[ref] != "":
					own[m[1]] = own[ref]
				default:
					delete(own, m[1])
					bad(line, "exports a name ci-image-once.sh did not print")
				}
			}
			for _, m := range imageNamesPull.FindAllStringSubmatch(line, -1) {
				uses++
				fam := m[1]
				if fam == "" {
					fam = "toolchain"
				}
				pulled[fam] = st.Name
				toolsPulled = toolsPulled || fam == "tools"
			}
			if m := imageNamesBuild.FindStringSubmatch(line); m != nil {
				uses++
				problems = append(problems, imageNamesBuildProblems(st.Name, line, m[1], own, toolsPulled)...)
			}
			if strings.Contains(line, "_IMAGE_SHARED") && imageNamesStart.MatchString(line) {
				bad(line, "uses the image by the shared name")
			}
			if strings.HasPrefix(strings.TrimSpace(line), `echo "::`) {
				continue // a message
			}
			for _, m := range imageNamesShared.FindAllStringSubmatchIndex(line, -1) {
				if strings.HasSuffix(line[:m[0]], "ci-image-once.sh tag ") {
					continue
				}
				h := imageNamesHeld.FindStringSubmatch(line)
				if len(h) < 2 || !strings.Contains(strings.Join(lines, "\n"), `$(scripts/ci-image-once.sh tag "$`+h[1]+`")`) {
					bad(line, "takes the shared name")
				}
			}
		}
	}
	// A pulled image is there under this job's name only: the job must ask
	// for that name. The tools and module cache images are read by the
	// Makefile and in-toolchain-image.sh, which the build rule covers.
	named := ""
	for _, v := range own {
		named += v + "\n"
	}
	for _, fam := range []string{"toolchain", "it"} {
		if at, ok := pulled[fam]; ok && own[strings.ToUpper(fam)+"_IMAGE"] == "" && !strings.Contains(named, "make -s "+fam+"-image)") {
			problems = append(problems, at+": pulls the "+fam+" image, and no step names it with ci-image-once.sh tag")
		}
	}
	return problems, uses
}

// imageNamesBuildProblems checks one `make docker-build-<target>` command: it
// runs through ci-image-once.sh build, and both take the same name of this job.
func imageNamesBuildProblems(step, line, target string, own map[string]string, toolsPulled bool) (problems []string) {
	bad := func(why string) { problems = append(problems, step+": docker-build-"+target+" "+why) }
	variable := strings.ToUpper(target) + "_IMAGE"
	if target == "integration" {
		variable = "IT_IMAGE"
	}
	m := imageNamesOnceOf.FindStringSubmatch(line)
	if m == nil {
		bad("does not run through ci-image-once.sh build")
		return problems
	}
	if own[m[1]] == "" {
		bad("builds $" + m[1] + ", which ci-image-once.sh tag did not name")
	}
	if !strings.Contains(line, ` `+variable+`="$`+m[1]+`"`) {
		bad("is not told the job's name (" + variable + `="$` + m[1] + `")`)
	}
	// The integration stage has no warm build cache: under the suites' name
	// it would be handed to them.
	if cold := strings.Contains(own[m[1]], "IT_WARM_CACHE=0 make -s it-image"); cold != (target == "integration") {
		bad("and its name disagree on the warm build cache (IT_WARM_CACHE=0 names the integration target's image, and no other)")
	}
	if target == "toolchain" && toolsPulled {
		t := regexp.MustCompile(` TOOLS_IMAGE="\$(\w+)"`).FindStringSubmatch(line)
		if len(t) < 2 || !strings.Contains(own[t[1]], "make -s tools-image") {
			bad("does not read the tools image this step pulled (TOOLS_IMAGE)")
		}
	}
	return problems
}

func TestCIWorkflowsNameImagesForTheJob(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join(repoRoot(t), ".github", "workflows", "*.y*ml"))
	require.NoError(t, err)
	uses := map[string]int{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		require.NoError(t, err)
		problems, n, err := imageNamesProblems(data)
		require.NoError(t, err, f)
		require.Empty(t, problems, "%s:\n%s", filepath.Base(f), strings.Join(problems, "\n"))
		uses[filepath.Base(f)] = n
	}
	// The check read the builds and pulls: lint, vet, image and build-go with
	// two pulls and a build each, the integration image, the legs, the soak.
	require.GreaterOrEqual(t, uses["ci.yml"], 20)
	require.Equal(t, 2, uses["scans.yml"])

	// nightly.yml builds none of the images today; a job added there has the
	// variable.
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "nightly.yml"))
	require.NoError(t, err)
	var wf poolWorkflow
	require.NoError(t, yaml.Unmarshal(data, &wf))
	require.Equal(t, "1", wf.Env["CI_IMAGE_RUN_TAG"])
}

// TestCIWorkflowImageNameCheckFindsEachShape: each edit of the real workflows
// that puts a job back on a shared name is found.
func TestCIWorkflowImageNameCheckFindsEachShape(t *testing.T) {
	t.Parallel()
	const tagTC = `$(scripts/ci-image-once.sh tag "$(make -s toolchain-image)")`
	for _, c := range []struct{ name, file, old, new, want string }{
		{"no variable", "ci.yml", `CI_IMAGE_RUN_TAG: "1"`, `CI_IMAGE_RUN_TAG: ""`, "has no CI_IMAGE_RUN_TAG"},
		{"no variable in scans", "scans.yml", `CI_IMAGE_RUN_TAG: "1"`, `OTHER: "1"`, "has no CI_IMAGE_RUN_TAG"},
		{"shared export", "ci.yml", `echo "TOOLCHAIN_IMAGE=` + tagTC, `echo "TOOLCHAIN_IMAGE=$(make -s toolchain-image)`, "exports a name"},
		{"shared build name", "ci.yml", `tc=` + tagTC, `tc=$(make -s toolchain-image)`, "takes the shared name"},
		{"plain build", "scans.yml", `scripts/ci-image-once.sh build --own "$tc" -- `, "", "does not run through ci-image-once.sh build"},
		{"build not told", "ci.yml", ` TOOLCHAIN_IMAGE="$tc"`, "", "is not told the job's name"},
		{"shared tools", "ci.yml", ` TOOLS_IMAGE="$tools"`, "", "does not read the tools image"},
		{"integration build not told", "ci.yml", ` IT_IMAGE="$IT_IMAGE" BUILDX_CLIENT_LOAD=1`, ` BUILDX_CLIENT_LOAD=1`, "is not told the job's name"},
		{"integration export", "ci.yml", `echo "IT_IMAGE=$own"`, `echo "IT_IMAGE=$shared"`, "exports a name"},
		{"distribute export", "ci.yml", `echo "IT_IMAGE=$(scripts/ci-image-once.sh tag "$(make -s it-image)")"`, `echo "IT_IMAGE=$(make -s it-image)"`, "exports a name"},
		{"leg starts the shared name", "ci.yml", `make integration-test-leg`, `docker run "$IT_IMAGE_SHARED"; make integration-test-leg`, "by the shared name"},
		{"scans under the suites' name", "scans.yml", `IT_WARM_CACHE=0 make -s it-image`, `make -s it-image`, "disagree on the warm build cache"},
		{"name in the job's env", "scans.yml", `      GH_TOKEN: ${{ github.token }}`, "      GH_TOKEN: x\n      IT_IMAGE: it:scans", "env sets IT_IMAGE"},
	} {
		data, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", c.file))
		require.NoError(t, err)
		text := strings.ReplaceAll(string(data), c.old, c.new)
		require.NotEqual(t, string(data), text, "%s: %s has no %q", c.name, c.file, c.old)
		problems, _, err := imageNamesProblems([]byte(text))
		require.NoError(t, err, c.name)
		require.Contains(t, strings.Join(problems, "\n"), c.want, c.name)
	}

	const pullOnly = `env: {CI_IMAGE_RUN_TAG: "1"}
jobs:
  leg:
    runs-on: [self-hosted, linux]
    steps:
      - name: Pull
        run: scripts/ci-image-cache.sh pull it
`
	problems, uses, err := imageNamesProblems([]byte(pullOnly))
	require.NoError(t, err)
	require.Equal(t, 1, uses)
	require.Equal(t, []string{"leg: Pull: pulls the it image, and no step names it with ci-image-once.sh tag"}, problems)

	// A hosted job has the daemon to itself.
	problems, uses, err = imageNamesProblems([]byte(strings.Replace(pullOnly, "[self-hosted, linux]", "ubuntu-latest", 1)))
	require.NoError(t, err)
	require.Zero(t, uses)
	require.Empty(t, problems)
}
