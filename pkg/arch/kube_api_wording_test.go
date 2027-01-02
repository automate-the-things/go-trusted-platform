// Copyright (c) 2026 Jeremy Hahn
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

package arch_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// kubernetesConformanceRow is the SPEC row that runs the upstream suite; a
// sentence that names it speaks of that run, not of the API front.
const kubernetesConformanceRow = "kubernetes-conformance"

// kubeAPIGap matches what parts two words of one phrase: space, Markdown
// emphasis and quotes, no other punctuation.
const kubeAPIGap = "[\\s\"'`*_]+"

var (
	// kubeAPIRowName matches the row's name, not a longer one holding it.
	kubeAPIRowName = regexp.MustCompile(`\bkubernetes-api\b`)

	// kubeAPIClaimWord matches the words the API front is never described with.
	kubeAPIClaimWord = regexp.MustCompile(`(?i)conformant|conformance|certified`)

	// kubeAPIDenial matches the text before a claim word that denies it: a
	// negation joined to the word by nothing but the words listed here, or by
	// another claim word it denies too ("not conformant or certified"). Any
	// other word between them may carry the negation away, as in "not merely
	// compatible and is conformant", so the sentence is a finding.
	kubeAPIDenial = regexp.MustCompile("(?i)\\b(?:never|not|no|nor|neither)" + kubeAPIGap +
		"(?:yet" + kubeAPIGap + ")?" +
		"(?:(?:be|described|called|as|an?|the)" + kubeAPIGap + ")*" +
		"(?:(?:conformant|conformance|certified)" + kubeAPIGap + "or" + kubeAPIGap +
		"(?:(?:as|an?|the)" + kubeAPIGap + ")*)*$")

	// kubeAPISentenceEnd ends a sentence. A colon and a semicolon end one
	// too: a denial or a row named after it does not excuse what is before.
	kubeAPISentenceEnd = regexp.MustCompile("[.!?:;][\"'`*_)\\]]*\\s+")

	// kubeAPIBlockStart starts a Markdown block that continues no sentence.
	kubeAPIBlockStart = regexp.MustCompile(`^\s*(?:#|\||[-*+]\s|\d+\.\s)`)
)

// kubeAPISentences splits Markdown text into sentences, one line each. A
// sentence may wrap over lines; a blank line or a new block ends it.
func kubeAPISentences(text string) []string {
	var blocks []string
	open := false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			open = false
		case open && !kubeAPIBlockStart.MatchString(line):
			blocks[len(blocks)-1] += " " + trimmed
		default:
			blocks = append(blocks, trimmed)
			// A heading is one line.
			open = !strings.HasPrefix(trimmed, "#")
		}
	}
	var sentences []string
	for _, block := range blocks {
		sentences = append(sentences, kubeAPISentenceEnd.Split(block, -1)...)
	}
	return sentences
}

// kubeAPIWordingFindings returns the sentences of text that call the API
// front conformant or certified: those with one of the words that neither
// deny it nor name row kubernetes-conformance.
func kubeAPIWordingFindings(text string) []string {
	var findings []string
	for _, sentence := range kubeAPISentences(text) {
		if strings.Contains(sentence, kubernetesConformanceRow) {
			continue
		}
		for _, at := range kubeAPIClaimWord.FindAllStringIndex(sentence, -1) {
			if !kubeAPIDenial.MatchString(sentence[:at[0]]) {
				findings = append(findings, sentence)
				break
			}
		}
	}
	return findings
}

// kubeAPIRowLines returns the lines of the file that name row kubernetes-api.
func kubeAPIRowLines(t *testing.T, root, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		if kubeAPIRowName.MatchString(line) {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		t.Fatalf("%s has no line on row kubernetes-api", rel)
	}
	return strings.Join(lines, "\n")
}

// TestKubernetesAPIDocsSayCompatibleNeverConformant holds the documents of
// row kubernetes-api to its tier: compatible, never conformant or certified.
func TestKubernetesAPIDocsSayCompatibleNeverConformant(t *testing.T) {
	root := moduleRoot(t)
	texts := map[string]string{}
	for _, rel := range []string{"docs/SPEC.md", "ROADMAP.md"} {
		texts[rel] = kubeAPIRowLines(t, root, rel)
	}
	err := filepath.WalkDir(filepath.Join(root, "docs", "kubernetes-api"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".md" {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		texts[filepath.ToSlash(rel)] = string(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	for rel, text := range texts {
		for _, sentence := range kubeAPIWordingFindings(text) {
			t.Errorf("%s calls the API front conformant or certified; it is compatible, and only row %s names a conformance run: %q",
				rel, kubernetesConformanceRow, sentence)
		}
	}
	for _, rel := range []string{"docs/SPEC.md", "docs/kubernetes-api/architecture.md"} {
		if !strings.Contains(texts[rel], "described as compatible") {
			t.Errorf("%s does not say that the API front is described as compatible", rel)
		}
	}
}

// TestKubernetesAPIWordingFindingsRejectAClaim proves the guard on sentences
// that claim, deny and name the row.
func TestKubernetesAPIWordingFindingsRejectAClaim(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       []string
	}{
		{"claim", "The front is a conformant Kubernetes API.", []string{"The front is a conformant Kubernetes API."}},
		{"certified", "It is Certified Kubernetes.", []string{"It is Certified Kubernetes."}},
		{"claim over two lines", "The front passes\nthe conformance suite. It is fast.", []string{"The front passes the conformance suite"}},
		{"claim in a heading", "# A conformant front\nIt is never slow.", []string{"# A conformant front"}},
		{"claim in a list item", "- It is not slow\n- It is conformant", []string{"- It is conformant"}},
		{"denial of something else", "It is not slow, and it is conformant.", []string{"It is not slow, and it is conformant."}},
		{"denial after the word", "The conformant front is never slow.", []string{"The conformant front is never slow."}},
		{"denial turned round", "It is not only compatible but conformant.", []string{"It is not only compatible but conformant."}},
		{"one denial and one claim", "It is not conformant, yet certified.", []string{"It is not conformant, yet certified."}},
		{"denial of another word", "The API front is not merely compatible and is conformant.", []string{"The API front is not merely compatible and is conformant."}},
		{"denial of one word, claim of the other", "The API front is not yet certified but is conformant.", []string{"The API front is not yet certified but is conformant."}},
		{"denial and claim joined by and", "It is not certified and is conformant.", []string{"It is not certified and is conformant."}},
		{"denial and claim joined by yet", "It is not certified yet conformant.", []string{"It is not certified yet conformant."}},
		{"denial of a noun", "There is no doubt it is conformant.", []string{"There is no doubt it is conformant."}},
		{"row named after a colon", "It is conformant: see `kubernetes-conformance`.", []string{"It is conformant"}},
		{"denied", "It is described as compatible, never as conformant.", nil},
		{"both words denied", "It is not conformant or certified.", nil},
		{"neither word", "It is neither certified nor conformant.", nil},
		{"denied for now", "It is not yet certified.", nil},
		{"denied with emphasis", "It is **never** called \"conformant\" or a *certified* API.", nil},
		{"row named", "A conformance run applies to full Kubernetes (`kubernetes-conformance`).", nil},
		{"none of the words", "The front is compatible.", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := kubeAPIWordingFindings(tc.text); !slices.Equal(got, tc.want) {
				t.Errorf("findings of %q = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}
