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

package provider

import "errors"

// Status is the result of one check on one transport.
type Status string

const (
	// StatusPassed says that the check ran and held.
	StatusPassed Status = "passed"

	// StatusFailed says that the check did not hold or could not be asked.
	StatusFailed Status = "failed"

	// StatusSkipped says that the check does not apply to this node.
	StatusSkipped Status = "skipped"
)

// Result is the result of one check on one transport.
type Result struct {
	Check       string `json:"check" yaml:"check"`
	Description string `json:"description" yaml:"description"`
	Transport   string `json:"transport" yaml:"transport"`
	Status      Status `json:"status" yaml:"status"`

	// Reason says why the check failed or was skipped. For a check that passed
	// it says what the node answered, when that needs a word, and may be empty.
	Reason string `json:"reason" yaml:"reason"`
}

// Report is the result of a run. Its JSON and YAML field names are part of
// the public contract.
type Report struct {
	// Passed is true when at least one check passed and none failed.
	Passed bool `json:"passed" yaml:"passed"`

	PassedChecks int `json:"passed_checks" yaml:"passed_checks"`
	Failed       int `json:"failed_checks" yaml:"failed_checks"`
	Skipped      int `json:"skipped_checks" yaml:"skipped_checks"`

	// Results has one entry for each check on each transport, in the order in
	// which they ran.
	Results []Result `json:"results" yaml:"results"`
}

// newReport returns a report without results. Results is not nil, so that its
// JSON is a list in every report.
func newReport() *Report {
	return &Report{Results: []Result{}}
}

// add records what a check returned on a transport.
func (r *Report) add(c Check, transport, note string, err error) {
	result := Result{Check: c.Name, Description: c.Description, Transport: transport}
	var skip *skipError
	switch {
	case err == nil:
		result.Status, result.Reason = StatusPassed, note
		r.PassedChecks++
	case errors.As(err, &skip):
		result.Status, result.Reason = StatusSkipped, err.Error()
		r.Skipped++
	default:
		result.Status, result.Reason = StatusFailed, err.Error()
		r.Failed++
	}
	r.Results = append(r.Results, result)
	r.Passed = r.Failed == 0 && r.PassedChecks > 0
}
