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
	Check       string `json:"check"`
	Description string `json:"description"`
	Transport   string `json:"transport"`
	Status      Status `json:"status"`

	// Reason says why the check failed or was skipped. It is empty for a
	// check that passed.
	Reason string `json:"reason"`
}

// Report is the result of a run. Its JSON field names are part of the public
// contract.
type Report struct {
	// Passed is true when at least one check passed and none failed.
	Passed bool `json:"passed"`

	PassedChecks int `json:"passed_checks"`
	Failed       int `json:"failed_checks"`
	Skipped      int `json:"skipped_checks"`

	// Results has one entry for each check on each transport, in the order in
	// which they ran.
	Results []Result `json:"results"`
}

// newReport returns a report without results. Results is not nil, so that its
// JSON is a list in every report.
func newReport() *Report {
	return &Report{Results: []Result{}}
}

// add records what a check returned on a transport.
func (r *Report) add(c Check, transport string, err error) {
	result := Result{Check: c.Name, Description: c.Description, Transport: transport}
	var skip *skipError
	switch {
	case err == nil:
		result.Status = StatusPassed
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
