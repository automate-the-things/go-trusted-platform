package daemon

import (
	"errors"
	"fmt"
	"strings"
)

// StoredPolicyRef names one stored IAM policy.
type StoredPolicyRef struct {
	TenantID string
	Name     string
}

// ErrStoredPoliciesNameGroups reports the stored IAM policies that name a
// group. IAM groups are not supported, so the daemon does not start on them.
type ErrStoredPoliciesNameGroups struct {
	// Policies is sorted by tenant, then by name.
	Policies []StoredPolicyRef
}

// Error implements the error interface.
func (e ErrStoredPoliciesNameGroups) Error() string {
	refs := make([]string, 0, len(e.Policies))
	for _, p := range e.Policies {
		refs = append(refs, fmt.Sprintf("tenant %q policy %q", p.TenantID, p.Name))
	}
	return "stored IAM policies name a group, and IAM groups are not supported: " + strings.Join(refs, ", ") +
		"; remove or rewrite these policies with the release that ran before, then update"
}

func (ErrStoredPoliciesNameGroups) storedPolicyRefusal() {}

// ErrStoredPoliciesUnreadable reports a part of the stored IAM policies that
// the check at start could not read.
type ErrStoredPoliciesUnreadable struct {
	// Part is what could not be read, e.g. "tenant list".
	Part string
	// TenantID is set when Part belongs to one tenant.
	TenantID string
	// Policy is set when Part is one policy.
	Policy string
	Cause  error
}

// Error implements the error interface.
func (e ErrStoredPoliciesUnreadable) Error() string {
	msg := "stored IAM policies cannot be checked: cannot read the " + e.Part
	if e.TenantID != "" {
		msg += fmt.Sprintf(" of tenant %q", e.TenantID)
	}
	if e.Policy != "" {
		msg += fmt.Sprintf(", policy %q", e.Policy)
	}
	if e.Cause != nil {
		msg += ": " + e.Cause.Error()
	}
	return msg
}

// Unwrap returns the read failure.
func (e ErrStoredPoliciesUnreadable) Unwrap() error { return e.Cause }

func (ErrStoredPoliciesUnreadable) storedPolicyRefusal() {}

// isStoredPolicyRefusal reports whether err is one of the two errors of the
// stored policy check, which stop the daemon's start.
func isStoredPolicyRefusal(err error) bool {
	var refusal interface {
		error
		storedPolicyRefusal()
	}
	return errors.As(err, &refusal)
}

// Causes of ErrStoredPoliciesUnreadable that no backend call returns.
var (
	errStoredPolicyServiceMissing  = errors.New("the IAM service does not provide it")
	errStoredPolicyDocumentMissing = errors.New("the IAM service returned the policy without its document")
	errStoredPolicyCursor          = errors.New("the IAM service reported more entries without a new cursor")
)
