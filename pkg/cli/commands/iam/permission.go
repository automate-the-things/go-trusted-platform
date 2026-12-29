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

package iam

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	iamsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/iam"
)

// permissionDecision is the printed answer of a permission check.
type permissionDecision struct {
	Allowed          bool   `json:"allowed" yaml:"allowed"`
	MatchedPolicy    string `json:"matched_policy,omitempty" yaml:"matched_policy,omitempty"`
	MatchedRule      string `json:"matched_rule,omitempty" yaml:"matched_rule,omitempty"`
	Reason           string `json:"reason,omitempty" yaml:"reason,omitempty"`
	EvaluationTimeNs int64  `json:"evaluation_time_ns" yaml:"evaluation_time_ns"`
}

// permissionCheckFlags are the flags of the permission check subcommand.
type permissionCheckFlags struct {
	tenantID   string
	subjectID  string
	action     string
	resource   string
	roles      string
	groups     string
	context    string
	attributes string
}

// validate returns the typed error of the first required flag that is empty.
func (f *permissionCheckFlags) validate() error {
	switch {
	case f.tenantID == "":
		return ErrMissingTenantID{}
	case f.subjectID == "":
		return ErrMissingSubjectID{}
	case f.action == "":
		return ErrMissingAction{}
	case f.resource == "":
		return ErrMissingResource{}
	}
	if err := validatePairs("--request-context", f.context); err != nil {
		return err
	}
	return validatePairs("--attributes", f.attributes)
}

// validatePairs refuses a list that parseAttributes would shorten: an
// attribute left out of the question can change the decision.
func validatePairs(flag, list string) error {
	for _, pair := range parseStringSlice(list) {
		if key, _, ok := strings.Cut(pair, "="); !ok || strings.TrimSpace(key) == "" {
			return ErrInvalidKeyValue{Flag: flag, Value: pair}
		}
	}
	return nil
}

// NewPermissionCommand creates the permission command group
func NewPermissionCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "permission",
		Short: "Ask for authorization decisions",
		Long: `Ask the policy decision point whether a subject may do something.

Supported operations:
  - check: Check whether a subject may perform an action on a resource`,
	}

	cmd.AddCommand(newPermissionCheckCommand(getFlags))

	return cmd
}

// newPermissionCheckCommand creates the permission check subcommand
func newPermissionCheckCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	f := &permissionCheckFlags{}

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check whether a subject may perform an action on a resource",
		Long: `Check whether a subject may perform an action on a resource, and print the
decision with the policy and the rule that matched.

Exit status: 0 when the server gave a decision, allowed or denied. A denied
answer is a decision, not a failure of the command: a script reads "allowed"
of the JSON output. The status is not 0 when there is no decision, for example
when the server cannot reach its policy decision point; nothing is printed as a
decision then.

Example:
  platformctl iam permission check --tenant acme --subject user-123 --action read --resource documents/plan.pdf
  platformctl iam permission check --tenant acme --subject user-123 --roles auditor --action read --resource documents/plan.pdf --output json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := f.validate(); err != nil {
				return err
			}
			return runPermissionCheck(getFlags(), f)
		},
	}

	cmd.Flags().StringVar(&f.tenantID, "tenant", "", "tenant ID (required)")
	cmd.Flags().StringVar(&f.subjectID, "subject", "", "subject/user ID to check (required)")
	cmd.Flags().StringVar(&f.action, "action", "", "action to check (required)")
	cmd.Flags().StringVar(&f.resource, "resource", "", "resource to check (required)")
	cmd.Flags().StringVar(&f.roles, "roles", "", "comma-separated roles of the subject")
	cmd.Flags().StringVar(&f.groups, "groups", "", "comma-separated groups of the subject")
	// Not --context: that is the global flag that selects the server.
	cmd.Flags().StringVar(&f.context, "request-context", "", "comma-separated key=value attributes of the request")
	cmd.Flags().StringVar(&f.attributes, "attributes", "", "comma-separated key=value attributes of the subject")

	return cmd
}

func runPermissionCheck(flags *cli.CommonFlags, f *permissionCheckFlags) error {
	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	sdkClient := iamsvc.NewClientFromGRPC(base.Client().IAM())
	resp, err := sdkClient.CheckPermission(base.Context(), &platformv1.CheckIAMPermissionRequest{
		TenantId:   f.tenantID,
		SubjectId:  f.subjectID,
		Roles:      parseStringSlice(f.roles),
		Groups:     parseStringSlice(f.groups),
		Action:     f.action,
		Resource:   f.resource,
		Context:    parseAttributes(f.context),
		Attributes: parseAttributes(f.attributes),
	})
	if err != nil {
		return &WrappedError{Msg: "no decision", Err: err}
	}

	decision := permissionDecision{
		Allowed:          resp.GetAllowed(),
		MatchedPolicy:    resp.GetMatchedPolicy(),
		MatchedRule:      resp.GetMatchedRule(),
		Reason:           resp.GetReason(),
		EvaluationTimeNs: resp.GetEvaluationTimeNs(),
	}
	printer := base.Printer()

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return printer.Print(decision)

	case cli.OutputFormatTable:
		fmt.Println()
		if decision.Allowed {
			printer.PrintSuccess("Access ALLOWED")
		} else {
			printer.PrintError("Access DENIED")
		}
		fmt.Println()
		printer.PrintKeyValue("Tenant", f.tenantID)
		printer.PrintKeyValue("Subject", f.subjectID)
		printer.PrintKeyValue("Action", f.action)
		printer.PrintKeyValue("Resource", f.resource)
		printer.PrintKeyValue("Matched Policy", orNone(decision.MatchedPolicy))
		printer.PrintKeyValue("Matched Rule", orNone(decision.MatchedRule))
		if decision.Reason != "" {
			printer.PrintKeyValue("Reason", decision.Reason)
		}
		printer.PrintKeyValue("Evaluation Time", time.Duration(decision.EvaluationTimeNs).String())
		return nil

	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}

// orNone returns "none" for a name the server left empty.
func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
