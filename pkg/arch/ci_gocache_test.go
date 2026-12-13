package arch

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// #3097: the race, fips and web-e2e jobs each restore and save a Go build
// cache of their own class. A class saves once a UTC day from a push to main;
// a proven push skips those jobs, so preflight's daily producer step
// (gocache_producer) runs them on the first proven push of a day whose
// caches are missing. These tests pin the three together: every saving job
// carries the producer clause, its key is the class, the toolchain and the
// day (no go.sum hash, so a go.sum change saves no second archive that day),
// and the producer checks exactly the classes the jobs save.

type gocacheStep struct {
	ID   string         `yaml:"id"`
	If   string         `yaml:"if"`
	Uses string         `yaml:"uses"`
	Run  string         `yaml:"run"`
	With map[string]any `yaml:"with"`
}

type gocacheJob struct {
	If       string `yaml:"if"`
	Strategy struct {
		Matrix map[string]any `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []gocacheStep `yaml:"steps"`
}

func readGocacheJobs(t *testing.T) map[string]gocacheJob {
	t.Helper()
	var wf struct {
		Jobs map[string]gocacheJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(readCI(t), &wf); err != nil {
		t.Fatal(err)
	}
	return wf.Jobs
}

func (j gocacheJob) step(match func(gocacheStep) bool) (gocacheStep, bool) {
	for _, s := range j.Steps {
		if match(s) {
			return s, true
		}
	}
	return gocacheStep{}, false
}

var gocachePrefixRe = regexp.MustCompile(`prefix=gocache-([^"]+?)-\$RUNNER_OS-\$\(go env GOVERSION\)-"`)

func TestGoBuildCacheClassesHaveADailyProducer(t *testing.T) {
	const (
		dailyKey   = "${{ steps.gocache.outputs.prefix }}${{ steps.gocache.outputs.day }}"
		prefixOnly = "${{ steps.gocache.outputs.prefix }}"
		cachePath  = "${{ steps.gocache.outputs.gocache }}"
	)
	jobs := readGocacheJobs(t)
	var classes []string
	saving := map[string]bool{}
	for id, job := range jobs {
		save, ok := job.step(func(s gocacheStep) bool {
			return strings.HasPrefix(s.Uses, "actions/cache/save@") && s.With["path"] == cachePath
		})
		if !ok {
			continue
		}
		saving[id] = true
		if !gocacheProducerJobs[id] {
			t.Errorf("job %s saves a Go build cache class but is not in gocacheProducerJobs", id)
		}
		if !strings.Contains(job.If, "("+gocacheProducerExpr+")") {
			t.Errorf("job %s: if: %q lacks (%s), so a proven main push never saves its cache", id, job.If, gocacheProducerExpr)
		}
		if !strings.Contains(save.If, "github.event_name == 'push' && github.ref == 'refs/heads/main'") {
			t.Errorf("job %s: the save step's if: %q is not held to a push to main", id, save.If)
		}
		if save.With["key"] != dailyKey {
			t.Errorf("job %s: save key %q, want %q (class, toolchain and day, no go.sum hash)", id, save.With["key"], dailyKey)
		}
		restore, ok := job.step(func(s gocacheStep) bool { return s.ID == "gocache-restore" })
		if !ok {
			t.Errorf("job %s saves a cache class it never restores", id)
		} else {
			if restore.With["key"] != dailyKey {
				t.Errorf("job %s: restore key %q, want %q", id, restore.With["key"], dailyKey)
			}
			if got := strings.TrimSpace(fmt.Sprint(restore.With["restore-keys"])); got != prefixOnly {
				t.Errorf("job %s: restore-keys %q, want %q", id, got, prefixOnly)
			}
		}
		key, ok := job.step(func(s gocacheStep) bool { return s.ID == "gocache" })
		if !ok {
			t.Errorf("job %s has no gocache key step", id)
			continue
		}
		m := gocachePrefixRe.FindStringSubmatch(key.Run)
		if m == nil {
			t.Errorf("job %s: the key step writes no gocache-<class>-$RUNNER_OS-$(go env GOVERSION)- prefix", id)
			continue
		}
		if strings.Contains(m[1], "${{ matrix.shard }}") {
			shards, _ := job.Strategy.Matrix["shard"].([]any)
			if len(shards) == 0 {
				t.Errorf("job %s: the prefix names matrix.shard but the job has no shard matrix", id)
			}
			for _, s := range shards {
				classes = append(classes, strings.ReplaceAll(m[1], "${{ matrix.shard }}", fmt.Sprint(s)))
			}
		} else {
			classes = append(classes, m[1])
		}
	}
	for id := range gocacheProducerJobs {
		if !saving[id] {
			t.Errorf("gocacheProducerJobs names %s, which saves no Go build cache class", id)
		}
	}

	pre, ok := jobs["preflight"].step(func(s gocacheStep) bool { return s.ID == "gocache" })
	if !ok {
		t.Fatal("preflight has no daily Go build cache producer step (id: gocache)")
	}
	for _, want := range []string{"github.event_name == 'push'", "github.ref == 'refs/heads/main'", "steps.guard.outputs.verdict == 'proven'"} {
		if !strings.Contains(pre.If, want) {
			t.Errorf("the producer step's if: %q lacks %q", pre.If, want)
		}
	}
	loop := regexp.MustCompile(`(?m)^\s*for c in ([^;]+); do`).FindStringSubmatch(pre.Run)
	if loop == nil {
		t.Fatal("the producer step has no `for c in <classes>; do` loop")
	}
	got := strings.Fields(loop[1])
	slices.Sort(got)
	slices.Sort(classes)
	if !slices.Equal(got, classes) {
		t.Errorf("the producer checks classes %v; the jobs save %v", got, classes)
	}
}
