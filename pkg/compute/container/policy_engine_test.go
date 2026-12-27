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

package container

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/policy/opa"
)

// TestNewContainerPolicyEvaluator_EngineNotInitialized_Refused: no engine, or
// one not initialized, gives no evaluator. A build without the opa tag cannot
// initialize the engine, so it never evaluates container policy.
func TestNewContainerPolicyEvaluator_EngineNotInitialized_Refused(t *testing.T) {
	if _, err := NewContainerPolicyEvaluator(PolicyConfig{}, nil); !errors.Is(err, ErrPolicyEngineNotInitialized) {
		t.Errorf("nil engine: got %v, want ErrPolicyEngineNotInitialized", err)
	}

	engine := opa.NewOPAEngine()
	defer func() { _ = engine.Close() }()
	if _, err := NewContainerPolicyEvaluator(PolicyConfig{}, engine); !errors.Is(err, ErrPolicyEngineNotInitialized) {
		t.Errorf("uninitialized engine: got %v, want ErrPolicyEngineNotInitialized", err)
	}

	initErr := engine.Initialize(context.Background(), &config.PolicyConfig{Engine: config.PolicyEngineOPA})
	var notBuilt opa.ErrOPANotBuilt
	if errors.As(initErr, &notBuilt) {
		if _, err := NewContainerPolicyEvaluator(PolicyConfig{}, engine); !errors.Is(err, ErrPolicyEngineNotInitialized) {
			t.Errorf("!opa build: got %v, want ErrPolicyEngineNotInitialized", err)
		}
		return
	}
	if initErr != nil {
		t.Fatalf("Initialize: %v", initErr)
	}
	evaluator, err := NewContainerPolicyEvaluator(PolicyConfig{}, engine)
	if err != nil {
		t.Fatalf("initialized engine: %v", err)
	}
	_ = evaluator.Close()
}

// TestEngineError_MapsOPANotBuilt: the engine's not-built error is the
// package's ErrOPANotBuilt; any other error passes through.
func TestEngineError_MapsOPANotBuilt(t *testing.T) {
	if err := engineError(fmt.Errorf("load: %w", opa.ErrOPANotBuilt{})); !errors.Is(err, ErrOPANotBuilt) {
		t.Errorf("got %v, want ErrOPANotBuilt", err)
	}
	other := errors.New("other")
	if err := engineError(other); err != other {
		t.Errorf("got %v, want the error unchanged", err)
	}
	if got := containerModuleName("custom/team.a/ns"); got != "container_custom_team_a_ns" {
		t.Errorf("containerModuleName: got %q", got)
	}
	if err := opa.ValidatePolicyName(containerModuleName("bundle/remote v2")); err != nil {
		t.Errorf("containerModuleName gave a name LoadPolicy refuses: %v", err)
	}
}
