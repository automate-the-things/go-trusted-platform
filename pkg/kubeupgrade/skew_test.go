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

//go:build kubernetes

package kubeupgrade

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the rule table in docs/kubernetes-upgrade/engineering.md")

// vs parses a space-separated list of versions.
func vs(t *testing.T, list string) []Version {
	t.Helper()
	var out []Version
	for _, s := range strings.Fields(list) {
		v, err := ParseVersion(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func state(t *testing.T, apiServers, controllerManagers, schedulers, kubelets string) State {
	t.Helper()
	return State{
		APIServers:         vs(t, apiServers),
		ControllerManagers: vs(t, controllerManagers),
		Schedulers:         vs(t, schedulers),
		Kubelets:           vs(t, kubelets),
	}
}

// uniform is a cluster whose every component runs v.
func uniform(t *testing.T, v string) State {
	t.Helper()
	three := strings.Repeat(v+" ", 3)
	return state(t, three, three, three, three)
}

const supportedMinors = "1.35 1.36 1.37 1.38"

// wantRefused checks that err is a *SkewError of the rule for the component
// at the version have.
func wantRefused(t *testing.T, err error, rule Rule, component, have string) {
	t.Helper()
	var skew *SkewError
	if !errors.As(err, &skew) {
		t.Fatalf("error %v; want a *SkewError of rule %s", err, rule.Name)
	}
	if skew.Rule != rule || skew.Component != component || skew.Have != vs(t, have)[0] {
		t.Errorf("refused by %s for %s at %v; want %s for %s at %s",
			skew.Rule.Name, skew.Component, skew.Have, rule.Name, component, have)
	}
}

func TestCheckControlPlane_NextMinorAllowed(t *testing.T) {
	for _, c := range []struct {
		name   string
		state  State
		target string
	}{
		{"next minor", uniform(t, "1.36.4"), "1.37.1"},
		{"patch of the same minor", uniform(t, "1.37.1"), "1.37.2"},
		{"minor given without its patch", uniform(t, "1.37.2"), "1.37"},
		{"API servers done, controllers not", state(t, "1.37 1.37 1.37", "1.36 1.37", "1.36", "1.36"), "1.37"},
		{"kubelets three older than the target", state(t, "1.36", "1.36", "1.36", "1.34 1.36"), "1.37"},
		{"control plane alone", state(t, "1.36", "", "", ""), "1.37"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := CheckControlPlane(c.state, vs(t, c.target)[0], vs(t, supportedMinors)); err != nil {
				t.Errorf("refused: %v", err)
			}
		})
	}
}

func TestCheckControlPlane_SkippedMinorRefused(t *testing.T) {
	err := CheckControlPlane(uniform(t, "1.35"), Version{1, 37, 0}, vs(t, supportedMinors))
	wantRefused(t, err, oneMinorAtATime, target, "1.37")
}

func TestCheckControlPlane_DowngradeRefused(t *testing.T) {
	err := CheckControlPlane(uniform(t, "1.37"), Version{1, 36, 0}, vs(t, supportedMinors))
	wantRefused(t, err, noDowngrade, target, "1.36")
}

func TestCheckControlPlane_UnsupportedMinorRefused(t *testing.T) {
	err := CheckControlPlane(uniform(t, "1.38"), Version{1, 39, 0}, vs(t, supportedMinors))
	wantRefused(t, err, supportedMinor, target, "1.39")
	err = CheckControlPlane(uniform(t, "1.36"), Version{1, 37, 0}, nil)
	wantRefused(t, err, supportedMinor, target, "1.37")
}

func TestCheckControlPlane_KubeletMoreThanThreeOlderRefused(t *testing.T) {
	err := CheckControlPlane(state(t, "1.36", "1.36", "1.36", "1.36 1.33.9"), Version{1, 37, 0}, vs(t, supportedMinors))
	wantRefused(t, err, kubeletSkew, kubelet, "1.33.9")
}

func TestCheckControlPlane_KubeletNewerThanOldestAPIServerRefused(t *testing.T) {
	err := CheckControlPlane(state(t, "1.36 1.37", "1.36", "1.36", "1.36 1.37"), Version{1, 37, 0}, vs(t, supportedMinors))
	wantRefused(t, err, kubeletSkew, kubelet, "1.37")
}

func TestCheckControlPlane_MixedAPIServersResumeOnlyToTheNewer(t *testing.T) {
	mixed := state(t, "1.37 1.36 1.36", "1.36", "1.36", "1.36")
	if err := CheckControlPlane(mixed, Version{1, 37, 0}, vs(t, supportedMinors)); err != nil {
		t.Errorf("resume to the newer minor refused: %v", err)
	}
	err := CheckControlPlane(mixed, Version{1, 36, 0}, vs(t, supportedMinors))
	wantRefused(t, err, noDowngrade, target, "1.36")
	err = CheckControlPlane(mixed, Version{1, 38, 0}, vs(t, supportedMinors))
	wantRefused(t, err, oneMinorAtATime, target, "1.38")
}

func TestCheckControlPlane_APIServersMoreThanOneMinorApartRefused(t *testing.T) {
	err := CheckControlPlane(state(t, "1.35 1.37", "1.35", "1.35", "1.35"), Version{1, 37, 0}, vs(t, supportedMinors))
	wantRefused(t, err, apiServerSkew, apiServer, "1.35")
}

func TestCheckControlPlane_ControllerSkewRefused(t *testing.T) {
	supported := vs(t, supportedMinors)
	// Newer than the oldest API server.
	err := CheckControlPlane(state(t, "1.36 1.37", "1.37", "1.36", ""), Version{1, 37, 0}, supported)
	wantRefused(t, err, controllerSkew, controllerManager, "1.37")
	err = CheckControlPlane(state(t, "1.36 1.37", "1.36", "1.37", ""), Version{1, 37, 0}, supported)
	wantRefused(t, err, controllerSkew, scheduler, "1.37")
	// Left behind by an unfinished upgrade: two older than the next target.
	err = CheckControlPlane(state(t, "1.37", "1.37 1.36", "1.37", ""), Version{1, 38, 0}, supported)
	wantRefused(t, err, controllerSkew, controllerManager, "1.36")
	err = CheckControlPlane(state(t, "1.37", "1.37", "1.36", ""), Version{1, 38, 0}, supported)
	wantRefused(t, err, controllerSkew, scheduler, "1.36")
}

func TestCheckControlPlane_OtherMajorRefused(t *testing.T) {
	err := CheckControlPlane(uniform(t, "1.37"), Version{2, 0, 0}, vs(t, "2.0"))
	wantRefused(t, err, oneMinorAtATime, target, "2.0")
}

func TestCheckNodes_NewerThanOldestAPIServerRefused(t *testing.T) {
	err := CheckNodes(state(t, "1.37 1.36", "1.36", "1.36", "1.36"), Version{1, 37, 0}, vs(t, supportedMinors))
	wantRefused(t, err, kubeletSkew, kubelet, "1.37")
}

func TestCheckNodes_ReplacementMaySkipMinors(t *testing.T) {
	// A replaced node starts new, so its own old minor is no limit, not even
	// one that is already out of the policy.
	err := CheckNodes(state(t, "1.37", "1.37", "1.37", "1.33 1.34 1.37"), Version{1, 37, 0}, vs(t, supportedMinors))
	if err != nil {
		t.Errorf("refused: %v", err)
	}
}

func TestCheckNodes_MoreThanThreeOlderRefused(t *testing.T) {
	supported := vs(t, "1.34 1.35")
	if err := CheckNodes(uniform(t, "1.38"), Version{1, 35, 0}, supported); err != nil {
		t.Errorf("three older refused: %v", err)
	}
	err := CheckNodes(uniform(t, "1.38"), Version{1, 34, 0}, supported)
	wantRefused(t, err, kubeletSkew, kubelet, "1.34")
}

func TestCheckNodes_UnsupportedMinorRefused(t *testing.T) {
	err := CheckNodes(uniform(t, "1.37"), Version{1, 34, 0}, vs(t, supportedMinors))
	wantRefused(t, err, supportedMinor, target, "1.34")
}

// Without a recorded API server no rule can be decided, so nothing is allowed.
func TestCheck_NoAPIServerRefused(t *testing.T) {
	noAPIServer := state(t, "", "1.36", "1.36", "1.36")
	if err := CheckControlPlane(noAPIServer, Version{1, 37, 0}, vs(t, supportedMinors)); !errors.Is(err, errNoAPIServer) {
		t.Errorf("CheckControlPlane = %v; want errNoAPIServer", err)
	}
	if err := CheckNodes(noAPIServer, Version{1, 37, 0}, vs(t, supportedMinors)); !errors.Is(err, errNoAPIServer) {
		t.Errorf("CheckNodes = %v; want errNoAPIServer", err)
	}
}

func TestSkewError_NamesRuleComponentAndVersions(t *testing.T) {
	supported := vs(t, supportedMinors)
	for _, c := range []struct {
		err  error
		want string
	}{
		{
			CheckControlPlane(uniform(t, "1.35"), Version{1, 37, 1}, supported),
			"kubeupgrade: version skew refused by rule one-minor-at-a-time: upgrade target is 1.37.1, want 1.36 or older",
		},
		{
			CheckControlPlane(state(t, "1.36", "1.36", "1.36", "1.33.9"), Version{1, 37, 0}, supported),
			"kubeupgrade: version skew refused by rule kubelet-skew: kubelet is 1.33.9, want 1.34 or newer",
		},
		{
			CheckNodes(uniform(t, "1.37"), Version{1, 34, 0}, supported),
			"kubeupgrade: version skew refused by rule supported-minor: upgrade target is 1.34.0, want one of 1.35, 1.36, 1.37, 1.38",
		},
		{
			CheckNodes(uniform(t, "1.37"), Version{1, 37, 0}, nil),
			"kubeupgrade: version skew refused by rule supported-minor: upgrade target is 1.37.0, want a supported minor (there is none)",
		},
	} {
		if !errors.Is(c.err, ErrSkew) {
			t.Errorf("%v is not ErrSkew", c.err)
		}
		if got := fmt.Sprint(c.err); got != c.want {
			t.Errorf("error text\n got %s\nwant %s", got, c.want)
		}
	}
}

const (
	engineeringDoc = "../../docs/kubernetes-upgrade/engineering.md"
	tableBegin     = "<!-- generated by pkg/kubeupgrade TestDocsRuleTableMatchesRules -update: begin -->\n"
	tableEnd       = "<!-- generated: end -->\n"
)

// docsRuleTable renders Rules as the table of the engineering document.
func docsRuleTable() string {
	bound := func(n int) string {
		if n == Unlimited {
			return "no limit"
		}
		return fmt.Sprint(n)
	}
	var b strings.Builder
	b.WriteString("| Rule | Component | Compared with | Minors newer, at most | Minors older, at most |\n|---|---|---|---|---|\n")
	for _, r := range Rules {
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n", r.Name, r.Component, r.Reference, bound(r.Newer), bound(r.Older))
	}
	return b.String()
}

func TestDocsRuleTableMatchesRules(t *testing.T) {
	b, err := os.ReadFile(engineeringDoc)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	i, j := strings.Index(text, tableBegin), strings.Index(text, tableEnd)
	if i < 0 || j < i {
		t.Fatalf("%s: no generated table markers", engineeringDoc)
	}
	want := docsRuleTable()
	if text[i+len(tableBegin):j] == want {
		return
	}
	if *update {
		if err := os.WriteFile(engineeringDoc, []byte(text[:i+len(tableBegin)]+want+text[j:]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Errorf("%s is not the table Rules gives; run go test -tags kubernetes ./pkg/kubeupgrade -run TestDocsRuleTableMatchesRules -update", engineeringDoc)
}
