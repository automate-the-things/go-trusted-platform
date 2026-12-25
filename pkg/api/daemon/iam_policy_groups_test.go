package daemon

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const policyRuleYAML = "rules:\n- {name: r, effect: deny, actions: ['*'], resources: ['*']"

// groupPolicyDocuments are policy documents that name a group, by where.
var groupPolicyDocuments = map[string]string{
	"subjects": "subjects: {groups: [ops]}\n" + policyRuleYAML + "}\n",
	"full document": "apiVersion: iam.quicbaas.io/v1\nkind: Policy\nmetadata: {name: p}\nspec:\n" +
		"  subjects: {groups: [ops]}\n  rules:\n  - {name: r, effect: deny, actions: ['*'], resources: ['*']}\n",
	"when":      "subjects: {any: true}\n" + policyRuleYAML + ", when: [{expression: \"subject.groups contains 'ops'\"}]}\n",
	"unless":    "subjects: {any: true}\n" + policyRuleYAML + ", unless: [{expression: \"'ops' in subject.groups\"}]}\n",
	"nested":    "subjects: {any: true}\n" + policyRuleYAML + ", when: [{or: [{not: {expression: \"subject.groups contains 'ops'\"}}]}]}\n",
	"variables": "subjects: {any: true}\nvariables: {g: subject.groups}\n" + policyRuleYAML + "}\n",
}

// policyClientIAM answers Policy() with a client that records what reaches it.
type policyClientIAM struct {
	*memIAM
	reached *bool
}

func (p policyClientIAM) Policy() sdkiam.PolicyClient {
	*p.reached = true
	return nil
}

// TestIAMPolicyNamingGroupRefused: a policy that names a group is refused on
// create and update before IAM is asked. IAM would store it, and its rules
// would never apply.
func TestIAMPolicyNamingGroupRefused(t *testing.T) {
	for name, spec := range groupPolicyDocuments {
		for op, call := range map[string]func(*IAMGRPCService) error{
			"CreatePolicy": func(svc *IAMGRPCService) error {
				_, err := svc.CreatePolicy(operatorContext(), &platformv1.CreateIAMPolicyRequest{TenantId: "acme", Name: "p", SpecYaml: []byte(spec)})
				return err
			},
			"UpdatePolicy": func(svc *IAMGRPCService) error {
				_, err := svc.UpdatePolicy(operatorContext(), &platformv1.UpdateIAMPolicyRequest{TenantId: "acme", PolicyName: "p", SpecYaml: []byte(spec)})
				return err
			},
		} {
			t.Run(op+"/"+name, func(t *testing.T) {
				reached := false
				svc := wiredIAMGRPCService(newMemIAM())
				svc.iamClient = policyClientIAM{memIAM: newMemIAM(), reached: &reached}
				err := func() (err error) {
					defer func() {
						if recover() != nil {
							t.Error("the refused policy reached IAM")
						}
					}()
					return call(svc)
				}()
				require.False(t, reached, "the refused policy reached IAM")
				require.Equal(t, codes.Unimplemented, status.Code(err), "%v", err)
				require.Contains(t, status.Convert(err).Message(), restiam.ErrGroupsNotSupported.Error())
			})
		}
	}
}

// TestPolicyYAMLNamesGroupAcceptsOthers: a policy that only looks like it
// names a group is not refused.
func TestPolicyYAMLNamesGroupAcceptsOthers(t *testing.T) {
	for name, spec := range map[string]string{
		"roles":           "subjects: {roles: [ops]}\n" + policyRuleYAML + "}\n",
		"empty groups":    "subjects: {any: true, groups: []}\n" + policyRuleYAML + "}\n",
		"other field":     "subjects: {any: true}\n" + policyRuleYAML + ", when: [{expression: \"resource.subject.groups == 'x'\"}]}\n",
		"longer name":     "subjects: {any: true}\n" + policyRuleYAML + ", when: [{expression: \"subject.groups_total == 1\"}]}\n",
		"not a policy":    "subjects: [",
		"unknown element": "subjects: {groups: [ops]}\nbogus: 1\n",
	} {
		require.False(t, policyYAMLNamesGroup([]byte(spec)), name)
	}
}
