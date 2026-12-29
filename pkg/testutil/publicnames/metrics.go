// Copyright (c) 2026 Automate The Things, LLC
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

package publicnames

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

// descName reads the metric name out of a description, which offers it in
// its text only.
var descName = regexp.MustCompile(`fqName: "([^"]+)"`)

// Metrics lists every metric of a registry with its type and labels. A
// registry returns a metric only when it has a value, so the caller gives
// each one a value first; a metric the registry describes and does not
// return is an error that names it.
func Metrics(registry *prometheus.Registry) ([]Entry, error) {
	families, err := registry.Gather()
	if err != nil {
		return nil, err
	}
	var out []Entry
	returned := map[string]bool{}
	for _, f := range families {
		labels := map[string]bool{}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = true
			}
		}
		names := make([]string, 0, len(labels))
		for l := range labels {
			names = append(names, l)
		}
		sort.Strings(names)
		returned[f.GetName()] = true
		out = append(out, Entry{
			Name: f.GetName(),
			Type: strings.ToLower(f.GetType().String()) + " {" + strings.Join(names, ",") + "}",
		})
	}

	descs := make(chan *prometheus.Desc)
	go func() {
		registry.Describe(descs)
		close(descs)
	}()
	var missing []string
	for d := range descs {
		m := descName.FindStringSubmatch(d.String())
		if m == nil {
			missing = append(missing, d.String())
		} else if !returned[m[1]] {
			missing = append(missing, m[1])
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("the registry describes these metrics and the test gave them no value: %s", strings.Join(missing, ", "))
	}
	return out, nil
}
