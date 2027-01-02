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

package initrd

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
	"github.com/stretchr/testify/mock"
)

func TestReadUserChoiceValid(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected int
	}{
		{"zero", "0\n", 0},
		{"one", "1\n", 1},
		{"six", "6\n", 6},
		{"large_number", "42\n", 42},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Redirect stdin
			oldStdin := os.Stdin
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatalf("failed to create pipe: %v", err)
			}
			os.Stdin = r

			go func() {
				io.WriteString(w, tt.input)
				w.Close()
			}()

			result, err := readUserChoice()
			os.Stdin = oldStdin

			if err != nil {
				t.Errorf("expected no error, got %v", err)
			}

			if result != tt.expected {
				t.Errorf("expected %d, got %d", tt.expected, result)
			}
		})
	}
}

func TestReadUserChoiceInvalid(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"empty_input", "\n"},
		{"not_a_number", "abc\n"},
		{"special_chars", "@#$\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldStdin := os.Stdin
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatalf("failed to create pipe: %v", err)
			}
			os.Stdin = r

			go func() {
				io.WriteString(w, tt.input)
				w.Close()
			}()

			_, err = readUserChoice()
			os.Stdin = oldStdin

			if err == nil {
				t.Error("expected error for invalid input")
			}
		})
	}
}

func TestReadUserChoiceEOF(t *testing.T) {
	oldStdin := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("failed to create pipe: %v", err)
	}
	os.Stdin = r

	// Close writer immediately to simulate EOF
	w.Close()

	_, err = readUserChoice()
	os.Stdin = oldStdin

	if err == nil {
		t.Error("expected error for EOF")
	}
}

func TestConfirmActionYes(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{"yes_full", "yes\n", true},
		{"y_short", "y\n", true},
		{"YES_upper", "YES\n", true},
		{"Y_upper", "Y\n", true},
		{"no_full", "no\n", false},
		{"n_short", "n\n", false},
		{"empty", "\n", false},
		{"other", "maybe\n", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldStdin := os.Stdin
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatalf("failed to create pipe: %v", err)
			}
			os.Stdin = r

			go func() {
				io.WriteString(w, tt.input)
				w.Close()
			}()

			result, err := confirmAction("test action")
			os.Stdin = oldStdin

			if err != nil {
				t.Errorf("expected no error, got %v", err)
			}

			if result != tt.expected {
				t.Errorf("expected %v, got %v", tt.expected, result)
			}
		})
	}
}

func TestConfirmActionEOF(t *testing.T) {
	oldStdin := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("failed to create pipe: %v", err)
	}
	os.Stdin = r

	w.Close()

	_, err = confirmAction("test action")
	os.Stdin = oldStdin

	if err == nil {
		t.Error("expected error for EOF")
	}
}

func TestConfirmActionCaseSensitivity(t *testing.T) {
	// Verify that "Yes", "yEs", etc. all work
	inputs := []string{"Yes", "yEs", "yeS", "YeS", "yES"}

	for _, input := range inputs {
		t.Run(input, func(t *testing.T) {
			oldStdin := os.Stdin
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatalf("failed to create pipe: %v", err)
			}
			os.Stdin = r

			go func() {
				io.WriteString(w, input+"\n")
				w.Close()
			}()

			result, err := confirmAction("test")
			os.Stdin = oldStdin

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			lower := strings.ToLower(input)
			expected := lower == "yes" || lower == "y"
			if result != expected {
				t.Errorf("for input %q: expected %v, got %v", input, expected, result)
			}
		})
	}
}

func TestCov964bRecovery(t *testing.T) {
	t.Run("platform not initialized", func(t *testing.T) {
		m := cov964bManager(t, &cov964bTPM{})
		m.platform.LUKS = nil
		err := m.Recovery(context.Background())
		cov964bWrapped(t, err, "failed to initialize platform", nil)
	})

	t.Run("unlocks", func(t *testing.T) {
		m := cov964bManager(t, &cov964bTPM{})
		ok := &mockSuccessStrategy{mockStrategy: mockStrategy{name: "cov964b-ok", priority: 1}}
		m.chain.Add(ok)
		var err error
		out := captureStdout(t, func() { err = m.Recovery(context.Background()) })
		if err != nil {
			t.Fatalf("Recovery: %v", err)
		}
		if !ok.unlockCalled || !strings.Contains(out, "1. cov964b-ok") {
			t.Errorf("unlockCalled %v; menu %q should list the strategy", ok.unlockCalled, out)
		}
	})

	t.Run("every strategy fails", func(t *testing.T) {
		m := cov964bManager(t, &cov964bTPM{})
		m.chain.Add(&mockFailStrategy{mockStrategy: mockStrategy{name: "cov964b-fail", priority: 1}})
		var err error
		captureStdout(t, func() { err = m.Recovery(context.Background()) })
		if !errors.Is(err, ErrRecoveryFailed) || !errors.Is(err, ErrUnlockFailed) {
			t.Fatalf("err = %v, want ErrRecoveryFailed caused by ErrUnlockFailed", err)
		}
	})
}

// A failed TPM must not keep the operator from the unlock methods that do
// not use it.
func TestRecoveryWithoutTPM(t *testing.T) {
	newManager := func(t *testing.T) *initrdManager {
		t.Helper()
		m := cov964bManager(t, &cov964bTPM{})
		m.platform.TPM = nil
		return m
	}

	t.Run("recovery unlocks", func(t *testing.T) {
		m := newManager(t)
		ok := &mockSuccessStrategy{mockStrategy: mockStrategy{name: "no-tpm-ok", priority: 1}}
		m.chain.Add(ok)
		var err error
		captureStdout(t, func() { err = m.Recovery(context.Background()) })
		if err != nil || !ok.unlockCalled {
			t.Fatalf("Recovery = %v, unlockCalled %v; want an unlock", err, ok.unlockCalled)
		}
	})

	t.Run("the interactive menu is reached", func(t *testing.T) {
		m := newManager(t)
		var err error
		withStdin(t, "0\n", func() {
			captureStdout(t, func() { err = m.InteractiveRecovery(context.Background()) })
		})
		if err != nil {
			t.Fatalf("InteractiveRecovery: %v", err)
		}
	})

	for name, call := range map[string]func(*initrdManager) error{
		"TPM diagnostics": func(m *initrdManager) error { return m.showTPMDiagnostics(context.Background()) },
		"PCR comparison":  func(m *initrdManager) error { return m.showPCRComparison(context.Background()) },
		"reseal":          func(m *initrdManager) error { return m.ResealKeys(context.Background()) },
	} {
		t.Run(name+" is a typed error", func(t *testing.T) {
			var unavailable *TPMUnavailableError
			if err := call(newManager(t)); !errors.As(err, &unavailable) || unavailable.Operation != name {
				t.Fatalf("err = %v, want TPMUnavailableError for %s", err, name)
			}
		})
	}
}

func TestCov964bShowTPMDiagnostics(t *testing.T) {
	t.Run("info fails", func(t *testing.T) {
		m := cov964bManager(t, &cov964bTPM{infoErr: cov964bErrInfo})
		var err error
		captureStdout(t, func() { err = m.showTPMDiagnostics(context.Background()) })
		cov964bWrapped(t, err, "failed to get TPM info", cov964bErrInfo)
	})

	t.Run("prints every section", func(t *testing.T) {
		m := cov964bManager(t, &cov964bTPM{})
		var err error
		out := captureStdout(t, func() { err = m.showTPMDiagnostics(context.Background()) })
		if err != nil {
			t.Fatalf("showTPMDiagnostics: %v", err)
		}
		for _, want := range []string{
			"cov964b TPM info", "Manufacturer: cov964b-mfr", "Model: cov964b-model",
			"Firmware Version: 1.2", "CN: cov964b-ek", "CN: cov964b-ssrk",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
	})

	t.Run("optional sections unavailable", func(t *testing.T) {
		m := cov964bManager(t, &cov964bTPM{propsErr: cov964bErrProps, ekErr: cov964bErrEK, ssrkErr: cov964bErrSSRK})
		var err error
		out := captureStdout(t, func() { err = m.showTPMDiagnostics(context.Background()) })
		if err != nil {
			t.Fatalf("showTPMDiagnostics: %v", err)
		}
		if !strings.Contains(out, "SRK not available: "+string(cov964bErrSSRK)) {
			t.Errorf("output lacks the SRK error:\n%s", out)
		}
		for _, absent := range []string{"Manufacturer:", "Endorsement Key Information", "Storage Root Key Information"} {
			if strings.Contains(out, absent) {
				t.Errorf("output prints %q for an unavailable section", absent)
			}
		}
	})
}

func TestCov964bShowPCRComparison(t *testing.T) {
	banks := []xkmssdk.PCRBank{
		{Algorithm: "SHA256", PCRs: []xkmssdk.PCR{{ID: 7, Value: []byte{0xab, 0xcd}}}},
		{Algorithm: "SHA1", PCRs: []xkmssdk.PCR{{ID: 0, Value: []byte{0x01}}}},
	}

	t.Run("read fails", func(t *testing.T) {
		m := cov964bManager(t, &cov964bTPM{readPCRsErrs: []error{cov964bErrReadPCRs}})
		var err error
		captureStdout(t, func() { err = m.showPCRComparison(context.Background()) })
		cov964bWrapped(t, err, "failed to read PCR values", cov964bErrReadPCRs)
	})

	tests := []struct {
		name        string
		upgrade     []uint
		errs        []error
		wantCalls   int
		wantUpgrade bool
	}{
		{"boot selection only", nil, nil, 1, false},
		{"upgrade selection", []uint{7}, nil, 2, true},
		{"upgrade selection unreadable", []uint{7}, []error{nil, cov964bErrReadPCRs}, 2, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tpm := &cov964bTPM{banks: banks, readPCRsErrs: tt.errs}
			m := cov964bManager(t, tpm)
			m.platform.Config.UpgradePCRSelection = tt.upgrade
			var err error
			out := captureStdout(t, func() { err = m.showPCRComparison(context.Background()) })
			if err != nil {
				t.Fatalf("showPCRComparison: %v", err)
			}
			for _, want := range []string{"Bank: SHA256", "PCR[07]: abcd", "Bank: SHA1", "PCR[00]: 01"} {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			if len(tpm.readPCRsCalls) != tt.wantCalls ||
				!reflect.DeepEqual(tpm.readPCRsCalls[0], m.platform.Config.PCRSelection) {
				t.Fatalf("ReadPCRs calls = %v, want %d starting with %v", tpm.readPCRsCalls, tt.wantCalls, m.platform.Config.PCRSelection)
			}
			if tt.wantCalls == 2 && !reflect.DeepEqual(tpm.readPCRsCalls[1], tt.upgrade) {
				t.Errorf("upgrade ReadPCRs = %v, want %v", tpm.readPCRsCalls[1], tt.upgrade)
			}
			if got := strings.Contains(out, "Upgrade PCR Values (relaxed set):"); got != tt.wantUpgrade {
				t.Errorf("upgrade section printed = %v, want %v", got, tt.wantUpgrade)
			}
		})
	}
}

func TestCov964bResealKeysInteractive(t *testing.T) {
	t.Run("confirmed reseal fails", func(t *testing.T) {
		tpm := &cov964bTPM{readPCRsErrs: []error{cov964bErrReadPCRs}}
		m := cov964bManager(t, tpm)
		var err error
		withStdin(t, "y\n", func() {
			captureStdout(t, func() { err = m.resealKeysInteractive(context.Background()) })
		})
		cov964bWrapped(t, err, "reseal failed", cov964bErrReadPCRs)
		if len(tpm.readPCRsCalls) != 1 {
			t.Errorf("ReadPCRs calls = %d, want 1", len(tpm.readPCRsCalls))
		}
	})

	t.Run("no confirmation", func(t *testing.T) {
		tpm := &cov964bTPM{}
		m := cov964bManager(t, tpm)
		var err error
		withStdin(t, "", func() {
			captureStdout(t, func() { err = m.resealKeysInteractive(context.Background()) })
		})
		cov964bWrapped(t, err, "failed to read confirmation", io.EOF)
		if len(tpm.readPCRsCalls) != 0 {
			t.Error("reseal ran without a confirmation")
		}
	})
}

func TestCov964bInteractiveRecovery(t *testing.T) {
	t.Run("platform not initialized", func(t *testing.T) {
		m := cov964bManager(t, &cov964bTPM{})
		m.platform.Backend = nil
		err := m.InteractiveRecovery(context.Background())
		cov964bWrapped(t, err, "failed to initialize platform", nil)
		cov964bMessage(t, errors.Unwrap(err), "neither xkms nor backend initialized")
	})

	t.Run("exit choice", func(t *testing.T) {
		m := cov964bManager(t, &cov964bTPM{})
		var err error
		var out string
		// Exactly one line: each prompt builds its own bufio.Reader on stdin.
		withStdin(t, "0\n", func() {
			out = captureStdout(t, func() { err = m.InteractiveRecovery(context.Background()) })
		})
		if err != nil {
			t.Fatalf("InteractiveRecovery: %v", err)
		}
		if !strings.Contains(out, "INTERACTIVE RECOVERY MODE") || !strings.Contains(out, "Exiting recovery mode") {
			t.Errorf("output lacks the menu or the exit:\n%s", out)
		}
	})
}

// The menu's password unlock reads one passphrase and that entry is the one
// LUKS gets: the reader holds a single line, so a second read would fail.
func TestInteractiveRecoveryPasswordEntry(t *testing.T) {
	newManager := func(t *testing.T, input string) (*initrdManager, *bufio.Reader) {
		t.Helper()
		m := cov964bManager(t, &cov964bTPM{})
		m.platform.TPM = nil
		m.platform.Config.FallbackMethods = []luks.UnlockMethod{luks.UnlockPassword}
		strategy := NewPasswordStrategy(m.platform, m.logger)
		reader := bufio.NewReader(strings.NewReader(input))
		strategy.SetReader(reader)
		m.chain.Add(strategy)
		return m, reader
	}

	t.Run("one entry reaches LUKS", func(t *testing.T) {
		m, _ := newManager(t, "correct horse\n")
		handler := cov964bLUKS(t, m.platform)
		handler.On("Open", mock.Anything, m.platform.Config.RootDevice, "cryptroot", []byte("correct horse"), mock.Anything).Return(nil).Once()

		var err error
		withStdin(t, "", func() {
			captureStdout(t, func() { err = m.passwordUnlockInteractive(context.Background()) })
		})
		if err != nil {
			t.Fatalf("passwordUnlockInteractive: %v", err)
		}
		handler.AssertExpectations(t)
	})
	if t.Failed() {
		// The menu asks again after a failed unlock, without end once its
		// input is used up.
		return
	}

	t.Run("the menu unlocks with one entry", func(t *testing.T) {
		m, _ := newManager(t, "correct horse\n")
		handler := cov964bLUKS(t, m.platform)
		handler.On("Open", mock.Anything, m.platform.Config.RootDevice, "cryptroot", []byte("correct horse"), mock.Anything).Return(nil).Once()

		var err error
		withStdin(t, "1\n", func() {
			captureStdout(t, func() { err = m.InteractiveRecovery(context.Background()) })
		})
		if err != nil {
			t.Fatalf("InteractiveRecovery: %v", err)
		}
		handler.AssertExpectations(t)
	})

	t.Run("a rejected entry is not asked for again", func(t *testing.T) {
		m, reader := newManager(t, "wrong\nnext\n")
		handler := cov964bLUKS(t, m.platform)
		handler.On("Open", mock.Anything, mock.Anything, mock.Anything, []byte("wrong"), mock.Anything).Return(cov964bErrOpen)

		var err error
		withStdin(t, "", func() {
			captureStdout(t, func() { err = m.passwordUnlockInteractive(context.Background()) })
		})
		cov964bWrapped(t, err, "unlock failed", nil)
		if rest, _ := reader.ReadString('\n'); rest != "next\n" {
			t.Errorf("unread input = %q, want the second line", rest)
		}
	})

	t.Run("an empty entry does not reach LUKS", func(t *testing.T) {
		m, _ := newManager(t, "\n")
		var err error
		withStdin(t, "", func() {
			captureStdout(t, func() { err = m.passwordUnlockInteractive(context.Background()) })
		})
		cov964bMessage(t, err, "password cannot be empty")
	})
}
