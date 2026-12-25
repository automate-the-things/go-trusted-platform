package daemon

import (
	"regexp"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
)

// subjectGroupsRef finds a condition that reads the subject's groups.
var subjectGroupsRef = regexp.MustCompile(`(^|[^\w.])subject\.groups($|\W)`)

// policySpecNamesGroup reports whether spec selects its subjects by group or
// reads subject.groups in a condition or a variable. No subject carries
// groups, so such a policy never applies: its deny would be skipped silently.
func policySpecNamesGroup(spec *qbiam.PolicySpec) bool {
	if len(spec.Subjects.Groups) > 0 {
		return true
	}
	for _, expression := range spec.Variables {
		if subjectGroupsRef.MatchString(expression) {
			return true
		}
	}
	for i := range spec.Rules {
		if conditionsNameGroup(spec.Rules[i].When) || conditionsNameGroup(spec.Rules[i].Unless) {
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

// policyYAMLNamesGroup is policySpecNamesGroup for a policy document. A
// document that does not parse names none: IAM refuses it for what it is.
func policyYAMLNamesGroup(specYAML []byte) bool {
	policy, err := qbiam.ParsePolicyYAML(specYAML, qbiam.PolicyMetadata{})
	return err == nil && policySpecNamesGroup(&policy.Spec)
}
