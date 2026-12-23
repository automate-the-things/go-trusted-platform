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

package kube

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/kubemap"
)

// failOnFlag is the assess flag that makes the exit code non-zero.
const failOnFlag = "fail-on"

// FailOnError is returned by `assess --fail-on <class>` when a listed object
// is of that class or worse. The report has been printed when it is returned.
type FailOnError struct {
	Class   kubemap.Class
	Objects int
}

func (e *FailOnError) Error() string {
	return fmt.Sprintf("platformctl kube assess: %d object(s) are %s or worse (--%s %s)",
		e.Objects, e.Class, failOnFlag, e.Class)
}

// registerAssessFlags adds the flags only assess has, and checks --fail-on
// before any input is read.
func registerAssessFlags(cmd *cobra.Command) {
	cmd.Flags().String(failOnFlag, "",
		"exit non-zero when an object is of this class or worse: native, api-front, full-kubernetes or unsupported")
	cmd.PreRunE = func(cmd *cobra.Command, _ []string) error {
		_, _, err := failOn(cmd)
		return err
	}
}

// failOn reads --fail-on; set is false when it was not given. A given
// value, an empty one included, is parsed: an empty threshold is refused,
// never taken for no threshold.
func failOn(cmd *cobra.Command) (c kubemap.Class, set bool, err error) {
	f := cmd.Flags().Lookup(failOnFlag)
	if f == nil || !f.Changed {
		return 0, false, nil
	}
	c, err = kubemap.ParseClass(f.Value.String())
	if err != nil {
		return 0, false, fmt.Errorf("--%s: %w", failOnFlag, err)
	}
	return c, true, nil
}

// assess is the assess engine: it classifies every object, folds the objects
// another object creates under it, prints the report in the output format of
// the root's --output flag, and applies --fail-on.
func assess(cmd *cobra.Command, objs []Object) error {
	threshold, set, err := failOn(cmd)
	if err != nil {
		return err
	}
	printer, format, err := printerFor(cmd)
	if err != nil {
		return err
	}
	rep := buildReport(objs)
	if err := printReport(printer, cmd.OutOrStdout(), format, rep); err != nil {
		return fmt.Errorf("platformctl kube assess: print the report: %w", err)
	}
	if !set {
		return nil
	}
	n := 0
	for _, o := range rep.Objects {
		if o.class >= threshold {
			n++
		}
	}
	if n > 0 {
		return &FailOnError{Class: threshold, Objects: n}
	}
	return nil
}

// printerFor builds the printer from the root's --output and --no-color
// flags; a command not under the root prints a table.
func printerFor(cmd *cobra.Command) (*cli.Printer, cli.OutputFormat, error) {
	format := cli.OutputFormatTable
	if f := cmd.Flag("output"); f != nil {
		format = cli.OutputFormat(f.Value.String())
	}
	if !format.IsValid() {
		return nil, "", cli.ErrInvalidOutputFormat{Format: string(format)}
	}
	noColor := false
	if f := cmd.Flag("no-color"); f != nil {
		noColor, _ = strconv.ParseBool(f.Value.String())
	}
	return cli.NewPrinterWithWriter(format, noColor, cmd.OutOrStdout()), format, nil
}

// buildReport classifies every object and lists each one import would
// create, with the objects it owns under it.
func buildReport(objs []Object) Report {
	results := make([]ObjectResult, len(objs))
	for i, o := range objs {
		results[i] = classify(o)
	}
	top := controllerRoots(objs)
	rep := Report{Version: reportVersion, Objects: []ObjectResult{}}
	at := make(map[int]int, len(objs))
	for i := range objs {
		if top[i] < 0 {
			at[i] = len(rep.Objects)
			rep.Objects = append(rep.Objects, results[i])
			rep.Summary.add(results[i].class)
		}
	}
	for i := range objs {
		if top[i] >= 0 {
			o := &rep.Objects[at[top[i]]]
			o.Owned = append(o.Owned, results[i])
		}
	}
	return rep
}

func classify(o Object) ObjectResult {
	class, fs := kubemap.Classify(o.Fields)
	r := ObjectResult{
		Source: o.Source, Doc: o.Doc, APIVersion: o.APIVersion, Kind: o.Kind,
		Namespace: o.Namespace, Name: o.Name,
		Class: class.String(), class: class,
		Findings: make([]Finding, 0, len(fs)),
	}
	for _, f := range fs {
		r.Findings = append(r.Findings, Finding{
			Path: f.Path, Class: f.Class.String(), Rule: f.Row, Reason: f.Reason, Note: f.Note,
		})
	}
	return r
}

// controllerRoots returns, for each object, the index of the object at the
// top of its chain of controller owners within objs, or -1 when the object is
// listed itself: it has no controller owner in the set, its owner's uid is
// ambiguous, or the chain loops. An owner is matched by uid, kind and
// namespace, so an object is folded only under an owner that is surely the
// one that made it.
func controllerRoots(objs []Object) []int {
	byUID := make(map[string]int, len(objs))
	for i, o := range objs {
		uid := metaString(o.Fields, "uid")
		if uid == "" {
			continue
		}
		if _, dup := byUID[uid]; dup {
			byUID[uid] = -1
			continue
		}
		byUID[uid] = i
	}
	parent := make([]int, len(objs))
	for i, o := range objs {
		parent[i] = controllerOf(objs, byUID, i, o)
	}
	top := make([]int, len(objs))
	for i := range objs {
		top[i] = -1
		cur := i
		for steps := 0; parent[cur] >= 0 && steps <= len(objs); steps++ {
			cur = parent[cur]
		}
		if cur != i && parent[cur] < 0 {
			top[i] = cur
		}
	}
	return top
}

// controllerOf is the index of the object's controller owner, or -1.
func controllerOf(objs []Object, byUID map[string]int, i int, o Object) int {
	meta, _ := o.Fields["metadata"].(map[string]any)
	refs, _ := meta["ownerReferences"].([]any)
	for _, r := range refs {
		ref, _ := r.(map[string]any)
		if controller, _ := ref["controller"].(bool); !controller {
			continue
		}
		uid, _ := ref["uid"].(string)
		kind, _ := ref["kind"].(string)
		j, ok := byUID[uid]
		if uid == "" || !ok || j < 0 {
			return -1
		}
		// A reference to the object itself is returned as is: it is a loop,
		// and the chain walk leaves every object on or under a loop listed.
		owner := objs[j]
		if owner.Kind != kind || !sameScope(owner, o) {
			return -1
		}
		return j
	}
	return -1
}

// sameScope is true when owner can be o's owner by scope: both have the
// same namespace, or owner is of a kind kubemap knows is cluster-scoped and
// has no namespace. An omitted namespace is not proof of cluster scope: a
// namespaced owner without one may be in any namespace.
func sameScope(owner, o Object) bool {
	if owner.Namespace == o.Namespace {
		return true
	}
	return owner.Namespace == "" && kubemap.ClusterScoped(owner.APIVersion, owner.Kind)
}

func metaString(fields map[string]any, key string) string {
	meta, _ := fields["metadata"].(map[string]any)
	s, _ := meta[key].(string)
	return s
}
