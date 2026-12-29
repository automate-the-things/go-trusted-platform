package arch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The pinned standards (docs/SPEC.md row reference-standards,
// docs/plans/4104.md): docs/reference/README.md indexes every copy, SHA256SUMS
// holds the digest of each, and no text outside the plans cites a document the
// index lists as replaced.
const (
	referenceDir     = "docs/reference"
	referenceIndex   = referenceDir + "/README.md"
	referenceSums    = referenceDir + "/SHA256SUMS"
	replacedHeading  = "## Replaced documents"
	referencePlanDir = "docs/plans/"

	// referenceRoadmap is a protected file that the coordinator edits. Its
	// standards-watch lines still name the drafts by their earlier revisions;
	// drop this exemption with the edit that moves them (docs/plans/4104.md).
	referenceRoadmap = "ROADMAP.md"
)

var (
	markdownLink  = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	markdownCode  = regexp.MustCompile("`([^`]+)`")
	publishedYear = regexp.MustCompile(`\b(?:19|20)\d\d\b`)
)

// referenceProjectPages are the files of docs/reference/ the project writes
// itself. Every other file there is a publisher's copy.
func isReferenceProjectPage(name string) bool {
	return path.Base(name) == "README.md" || name == referenceSums ||
		name == referenceDir+"/kernel-cmdline.md" ||
		name == referenceDir+"/kubernetes/client-credential-plugins.md"
}

// linkTargets returns the repository-relative targets of the relative links in
// the Markdown page name.
func linkTargets(name, text string) []string {
	var targets []string
	for _, m := range markdownLink.FindAllStringSubmatch(text, -1) {
		target, _, _ := strings.Cut(m[1], "#")
		if target == "" || strings.Contains(target, "://") {
			continue
		}
		targets = append(targets, path.Join(path.Dir(name), target))
	}
	return targets
}

// unindexedCopies returns the files of tracked that the index page does not
// have a table row for, and the rows that give no publication year.
func unindexedCopies(index string, tracked []string) []string {
	rows := map[string]string{}
	for _, line := range strings.Split(index, "\n") {
		if !strings.HasPrefix(line, "| [") {
			continue
		}
		if targets := linkTargets(referenceIndex, line); len(targets) > 0 {
			rows[targets[0]] = line
		}
	}
	var findings []string
	for _, name := range tracked {
		if isReferenceProjectPage(name) {
			continue
		}
		row, ok := rows[name]
		if !ok {
			findings = append(findings, name+": no row in "+referenceIndex)
			continue
		}
		// The title and revision cells state the date; the last cell is prose.
		cells := strings.Split(row, "|")
		if !publishedYear.MatchString(strings.Join(cells[2:len(cells)-2], "|")) &&
			!strings.Contains(row, "not a standard") {
			findings = append(findings, name+": its row gives no date")
		}
	}
	return findings
}

// sumFindings compares SHA256SUMS with the digests of the copies.
func sumFindings(sums string, digests map[string]string) []string {
	var findings []string
	listed := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(sums), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok {
			findings = append(findings, fmt.Sprintf("%s: malformed line %q", referenceSums, line))
			continue
		}
		name = path.Join(referenceDir, name)
		listed[name] = true
		switch got, exists := digests[name]; {
		case !exists:
			findings = append(findings, name+": listed, but not a copy in the folder")
		case got != sum:
			findings = append(findings, name+": its digest is not the listed one")
		}
	}
	for name := range digests {
		if !listed[name] {
			findings = append(findings, name+": not listed in "+referenceSums)
		}
	}
	slices.Sort(findings)
	return findings
}

// replacedCitations returns the names of replaced documents: the code spans in
// the first cell of each row of the index's section "Replaced documents".
func replacedCitations(index string) []string {
	_, section, _ := strings.Cut(index, replacedHeading)
	section, _, _ = strings.Cut(section, "\n## ")
	var names []string
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		cell := strings.SplitN(line, "|", 3)[1]
		for _, m := range markdownCode.FindAllStringSubmatch(cell, -1) {
			names = append(names, m[1])
		}
	}
	return names
}

// citationPattern matches one of names, whatever its case, that no further
// letter or digit continues: "x-1" is not in "x-12".
func citationPattern(names []string) *regexp.Regexp {
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = regexp.QuoteMeta(name)
	}
	return regexp.MustCompile(`(?i)(?:` + strings.Join(quoted, "|") + `)(?:[^0-9a-z]|$)`)
}

// citationSearch finds the replaced documents that a file cites. The
// expression has no fixed prefix and walks every byte, which takes minutes over
// the whole repository with the race detector, so it runs only on a file that
// holds one of the names as plain text.
type citationSearch struct {
	plain   [][]byte // the names in lower case
	pattern *regexp.Regexp
}

// newCitationSearch builds the plain-text check and the expression from the
// same names, which are ASCII.
func newCitationSearch(names []string) citationSearch {
	search := citationSearch{pattern: citationPattern(names)}
	for _, name := range names {
		search.plain = append(search.plain, bytes.ToLower([]byte(name)))
	}
	return search
}

// mayCite reports whether data holds one of the names, whatever its case and
// whatever follows it. The expression also takes the long s (U+017F) for an s,
// and ToLower keeps that letter, so a file that has one is left to the
// expression. ToLower turns the Kelvin sign (U+212A) into a k.
func (c citationSearch) mayCite(data []byte) bool {
	lower := bytes.ToLower(data)
	return bytes.Contains(lower, []byte("\u017f")) ||
		slices.ContainsFunc(c.plain, func(name []byte) bool { return bytes.Contains(lower, name) })
}

// citationFindings returns one "name:line" finding per line of data that
// cites a replaced document.
func citationFindings(name, data string, replaced *regexp.Regexp) []string {
	var findings []string
	for i, line := range strings.Split(data, "\n") {
		if replaced.MatchString(line) {
			findings = append(findings, fmt.Sprintf("%s:%d: %s", name, i+1, strings.TrimSpace(line)))
		}
	}
	return findings
}

func readRepoFile(t *testing.T, root, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, name))
	require.NoError(t, err)
	return string(data)
}

// TestReferenceIndex_ListsEveryCopy requires a dated index row for each copy.
func TestReferenceIndex_ListsEveryCopy(t *testing.T) {
	root := repoRoot(t)
	tracked := trackedFiles(t, root, referenceDir)
	require.NotEmpty(t, tracked)
	require.Empty(t, unindexedCopies(readRepoFile(t, root, referenceIndex), tracked))
}

// TestReferenceIndex_EveryLinkResolves requires every relative link of the
// folder's index pages to name a file or a directory that exists.
func TestReferenceIndex_EveryLinkResolves(t *testing.T) {
	root := repoRoot(t)
	checked := 0
	for _, name := range trackedFiles(t, root, referenceDir) {
		if path.Base(name) != "README.md" {
			continue
		}
		for _, target := range linkTargets(name, readRepoFile(t, root, name)) {
			checked++
			_, err := os.Stat(filepath.Join(root, target))
			require.NoError(t, err, "%s links to %s", name, target)
		}
	}
	require.NotZero(t, checked)
}

// TestReferenceIndex_SumsMatchEveryCopy finds a copy that was edited, added
// without its digest, or removed with its digest left behind.
func TestReferenceIndex_SumsMatchEveryCopy(t *testing.T) {
	root := repoRoot(t)
	digests := map[string]string{}
	for _, name := range trackedFiles(t, root, referenceDir) {
		if isReferenceProjectPage(name) {
			continue
		}
		sum := sha256.Sum256([]byte(readRepoFile(t, root, name)))
		digests[name] = hex.EncodeToString(sum[:])
	}
	require.Empty(t, sumFindings(readRepoFile(t, root, referenceSums), digests))
}

// TestReferenceIndex_NoTextCitesAReplacedDocument reads every tracked text
// file. The plans record what was decided at their time, the copies quote
// their own history, and the index names what it replaced; they are left out,
// as is referenceRoadmap.
func TestReferenceIndex_NoTextCitesAReplacedDocument(t *testing.T) {
	root := repoRoot(t)
	names := replacedCitations(readRepoFile(t, root, referenceIndex))
	require.NotEmpty(t, names, "%s has no rows under %q", referenceIndex, replacedHeading)
	search := newCitationSearch(names)

	var findings []string
	for _, name := range trackedFiles(t, root) {
		if strings.HasPrefix(name, referencePlanDir) || name == referenceIndex || name == referenceRoadmap ||
			strings.HasPrefix(name, referenceDir+"/") && !isReferenceProjectPage(name) {
			continue
		}
		info, err := os.Lstat(filepath.Join(root, name))
		require.NoError(t, err)
		if !info.Mode().IsRegular() {
			continue // a symbolic link's target is read under its own name
		}
		data, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err)
		if bytes.IndexByte(data, 0) >= 0 || !search.mayCite(data) {
			continue
		}
		findings = append(findings, citationFindings(name, string(data), search.pattern)...)
	}
	require.Empty(t, findings, "cite the current document; %s names it", referenceIndex)
}

// TestReferenceIndex_Detects pins the gate itself: each defect is a finding.
func TestReferenceIndex_Detects(t *testing.T) {
	const (
		copyA = referenceDir + "/a/std-2.txt"
		index = "| File | Title | Revision | Implemented in |\n|---|---|---|---|\n" +
			"| [a/std-2.txt](a/std-2.txt) | Std | revision 2, May 2025 | `pkg/x` |\n\n" +
			replacedHeading + "\n\n| Document | Replaced by |\n|---|---|\n" +
			"| `std-1`, `Std Rev. 1` | `std-2` |\n\n## Next\n\n| `other-1` | x |\n"
	)
	t.Run("a copy with no row", func(t *testing.T) {
		require.Empty(t, unindexedCopies(index, []string{copyA, referenceIndex, referenceSums}))
		require.Len(t, unindexedCopies(index, []string{copyA, referenceDir + "/a/new.txt"}), 1)
	})
	t.Run("a row with no date", func(t *testing.T) {
		undated := strings.ReplaceAll(index, ", May 2025", "")
		require.Equal(t, []string{copyA + ": its row gives no date"}, unindexedCopies(undated, []string{copyA}))
	})
	t.Run("a digest that is wrong, missing or left behind", func(t *testing.T) {
		require.Empty(t, sumFindings("aa  a/std-2.txt\n", map[string]string{copyA: "aa"}))
		require.Len(t, sumFindings("aa  a/std-2.txt\n", map[string]string{copyA: "bb"}), 1)
		require.Len(t, sumFindings("aa  a/std-2.txt\n", map[string]string{copyA: "aa", referenceDir + "/b": "cc"}), 1)
		require.Len(t, sumFindings("aa  a/std-2.txt\nbb  a/std-1.txt\n", map[string]string{copyA: "aa"}), 1)
		require.Len(t, sumFindings("aa a/std-2.txt\n", map[string]string{}), 1)
	})
	t.Run("a citation of a replaced document", func(t *testing.T) {
		names := replacedCitations(index)
		require.Equal(t, []string{"std-1", "Std Rev. 1"}, names)
		replaced := citationPattern(names)
		require.Equal(t, []string{"x.go:2: // see STD-1."}, citationFindings("x.go", "\n// see STD-1.\n", replaced))
		require.Len(t, citationFindings("x.md", "per std rev. 1", replaced), 1)
		require.Empty(t, citationFindings("x.md", "std-2, std-12 and std-1a", replaced))
	})
	t.Run("the plain-text check before the expression", func(t *testing.T) {
		search := newCitationSearch(replacedCitations(index))
		for _, cites := range []string{"// see STD-1.", "per std rev. 1", "\u017ftd-1", "caf\u00c9 \xff StD-1"} {
			require.True(t, search.mayCite([]byte(cites)), cites)
			require.Len(t, citationFindings("x.md", cites, search.pattern), 1, cites)
		}
		require.False(t, search.mayCite([]byte("std-2, Std Rev. 2 and other-1")))
		require.True(t, newCitationSearch([]string{"key-1"}).mayCite([]byte("\u212aEY-1")))
	})
	t.Run("a link", func(t *testing.T) {
		require.Equal(t, []string{referenceDir + "/a/std-2.txt", "ROADMAP.md"},
			linkTargets(referenceIndex, "[a](a/std-2.txt#x) [b](../../ROADMAP.md) [c](https://example.com/x) [d](#here)"))
	})
}
