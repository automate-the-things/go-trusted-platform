package iam

import (
	"regexp"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
)

// subjectGroupsRef finds a condition that reads the subject's groups.
var subjectGroupsRef = regexp.MustCompile(`(^|[^\w.])subject\.groups($|\W)`)

// policyYAMLNamesGroup reports whether a policy document selects its subjects
// by group or reads subject.groups in a condition or a variable. No subject
// carries groups, so such a policy never applies: its deny would be skipped
// silently. A document that does not parse names none: IAM refuses it for
// what it is.
func policyYAMLNamesGroup(specYAML []byte) bool {
	policy, err := qbiam.ParsePolicyYAML(specYAML, qbiam.PolicyMetadata{})
	if err != nil {
		return false
	}
	if len(policy.Spec.Subjects.Groups) > 0 {
		return true
	}
	for _, expression := range policy.Spec.Variables {
		if subjectGroupsRef.MatchString(expression) {
			return true
		}
	}
	for i := range policy.Spec.Rules {
		rule := &policy.Spec.Rules[i]
		if conditionsNameGroup(rule.When) || conditionsNameGroup(rule.Unless) {
			return true
		}
	}
	return false
}

// conditionsNameGroup reports whether a condition, at any depth, reads
// subject.groups.
func conditionsNameGroup(conditions []qbiam.Condition) bool {
	for i := range conditions {
		c := &conditions[i]
		if subjectGroupsRef.MatchString(c.Expression) || conditionsNameGroup(c.And) || conditionsNameGroup(c.Or) {
			return true
		}
		if c.Not != nil && conditionsNameGroup([]qbiam.Condition{*c.Not}) {
			return true
		}
	}
	return false
}
