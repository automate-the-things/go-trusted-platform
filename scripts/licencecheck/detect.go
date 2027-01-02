package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// licenceUnknown is the licence of a dependency with no licence file, or
// whose file matches no marker. It is never allowed.
const licenceUnknown = "unknown"

// marker is a licence and the normalised sentences that identify it: every
// sentence must appear.
type marker struct {
	id        string
	sentences []string
}

// The permissive markers are sentences from each licence's own text,
// normalised as normalise does.
var (
	markerMIT = marker{id: "MIT", sentences: []string{
		"permission is hereby granted free of charge to any person obtaining a copy",
		"the above copyright notice and this permission notice shall be included",
	}}
	markerISC = marker{id: "ISC", sentences: []string{
		// The OpenBSD wording drops "and/or": match from "distribute".
		"distribute this software for any purpose with or without fee is hereby granted",
	}}
	// apacheTextForm is the head of the Apache-2.0 text up to the end of its last
	// clause, where the file has it.
	apacheTextForm = regexp.MustCompile(`apache license version 2 0 january 2004( https? www apache org licenses)? terms and conditions for use reproduction and distribution\b(.*?accepting any such warranty or additional liability\b)?`)
	// apacheNoticeForm is the notice the Apache-2.0 appendix says to attach, up to
	// its last words, where the file has them.
	apacheNoticeForm = regexp.MustCompile(`licensed under the apache license version 2 0( the license)? you may not use [a-z ]{1,40}except in compliance with the license\b(.{0,600}?limitations under the license\b)?`)
	// restrictions are words of terms that take a permission away. Beside the
	// Apache-2.0 they say the file has other terms than that licence.
	restrictions = regexp.MustCompile(`\b(may not|must not|not permitted|not allowed|prohibited|proprietary|confidential|without permission|prior written|non ?commercial|commercial use)\b`)
	markerMPL2   = marker{id: "MPL-2.0", sentences: []string{
		"mozilla public license version 2 0",
	}}
	// restrictiveMarkers are the names of licences that restrict use. Their
	// texts name or wrap a permissive licence (a change licence, the licence
	// a condition is added to), so each name adds an id of its own, which is
	// not on the allowlist.
	restrictiveMarkers = []marker{
		{id: "BUSL-1.1", sentences: []string{"business source license"}},
		{id: "Commons-Clause", sentences: []string{"commons clause"}},
		{id: "SSPL-1.0", sentences: []string{"server side public license"}},
		{id: "Elastic-2.0", sentences: []string{"elastic license"}},
	}
	// bsdBody is the part BSD-2-Clause and BSD-3-Clause share.
	bsdBody = []string{
		"redistribution and use in source and binary forms",
		"are permitted provided that the following conditions are met",
		"redistributions of source code must retain",
	}
	// bsdThirdClause is the non-endorsement clause only BSD-3-Clause has.
	bsdThirdClause = "to endorse or promote products derived from this software"
	// bsdAdvertising is the advertising clause of the four-clause BSD.
	bsdAdvertising = "all advertising materials mentioning features or use of this software"

	// gnuFamilies are the GNU licence titles and their SPDX families.
	gnuFamilies = []struct{ title, family string }{
		{"gnu affero general public license", "AGPL"},
		{"gnu lesser general public license", "LGPL"},
		{"gnu library general public license", "LGPL"},
		{"gnu general public license", "GPL"},
	}
	// gnuTitleDate is what follows the title at the head of a GNU licence's
	// own text: its version and date, as in "version 3 29 june 2007". A
	// reference to a GNU licence has no date.
	gnuTitleDate = regexp.MustCompile(`^ version \d( \d)?( \d{1,2})? (january|february|march|april|may|june|july|august|september|october|november|december) \d{4}\b`)
)

// normalise lower-cases text, drops copyright lines, and turns every run of
// characters that are not letters or digits into one space, so markers match
// across line wrapping, punctuation and comment prefixes.
func normalise(text string) string {
	var kept []string
	for line := range strings.SplitSeq(text, "\n") {
		lower := strings.ToLower(line)
		if isCopyrightLine(lower) {
			continue
		}
		kept = append(kept, lower)
	}
	var b strings.Builder
	space := true
	for _, r := range strings.Join(kept, "\n") {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

func (m marker) in(text string) bool {
	for _, s := range m.sentences {
		if !strings.Contains(text, s) {
			return false
		}
	}
	return true
}

// isCopyrightLine reports whether a lower-cased line is a copyright notice:
// "copyright (c) ...", "copyright © ..." or "copyright 2020 ..." anywhere a
// holder is named. A wrapped sentence that merely starts with "copyright
// notice" or "copyright holders" is licence text and is kept.
func isCopyrightLine(lower string) bool {
	if strings.Contains(lower, "copyright (c)") || strings.Contains(lower, "copyright ©") {
		return true
	}
	t := strings.TrimLeft(lower, " \t#/*-")
	rest, ok := strings.CutPrefix(t, "copyright")
	if !ok {
		return false
	}
	rest = strings.TrimLeft(rest, " :")
	return rest != "" && rest[0] >= '0' && rest[0] <= '9'
}

// detect returns every licence the text of one licence file names, sorted,
// or [licenceUnknown] when it matches none.
func detect(text string) []string {
	n := normalise(text)
	var found []string
	for _, m := range append([]marker{markerMIT, markerISC, markerMPL2}, restrictiveMarkers...) {
		if m.in(n) {
			found = append(found, m.id)
		}
	}
	if (marker{sentences: bsdBody}).in(n) {
		switch {
		case strings.Contains(n, bsdAdvertising):
			found = append(found, "BSD-4-Clause")
		case strings.Contains(n, bsdThirdClause):
			found = append(found, "BSD-3-Clause")
		default:
			found = append(found, "BSD-2-Clause")
		}
	}
	found = append(found, detectGNU(n, found)...)
	if apache, otherTerms := detectApache2(n); apache && (len(found) > 0 || !otherTerms) {
		found = append(found, "Apache-2.0")
	}
	if len(found) == 0 {
		return []string{licenceUnknown}
	}
	sort.Strings(found)
	return found
}

// detectApache2 reports whether n holds the Apache-2.0 text or its standard
// notice, and whether what is left without them has terms that restrict use.
// A text that only names the licence has neither. Restricting words are the
// file's own terms only when no other licence is found in it: the BSD
// licences have such words too.
func detectApache2(n string) (found, otherTerms bool) {
	rest := apacheNoticeForm.ReplaceAllString(apacheTextForm.ReplaceAllString(n, " "), " ")
	return rest != n, restrictions.MatchString(rest)
}

// detectGNU finds the GNU licences. The MPL-2.0 text names the GPL, LGPL and
// AGPL as its secondary licences, and the LGPL and AGPL texts name the GPL,
// so a family named only inside one of those is not reported. In a file with
// the MPL-2.0 only a GNU licence's own text counts.
func detectGNU(n string, found []string) []string {
	if slices.Contains(found, markerMPL2.id) {
		return gnuTexts(n)
	}
	// A GNU licence text or header names itself first; the titles it names
	// later (the GPL-2.0 points at the Library GPL, the LGPL at the GPL) are
	// references, not its licence.
	first, family := -1, ""
	for _, g := range gnuFamilies {
		if i := strings.Index(n, g.title); i >= 0 && (first < 0 || i < first) {
			first, family = i, g.family
		}
	}
	if first < 0 {
		return nil
	}
	return []string{gnuVersion(family, n[first:])}
}

// gnuTexts returns, without repeats, the GNU licences whose own text is in
// n: those with a title block, the title followed by a version and date.
func gnuTexts(n string) []string {
	var ids []string
	for _, g := range gnuFamilies {
		for i := 0; ; {
			at := strings.Index(n[i:], g.title)
			if at < 0 {
				break
			}
			start := i + at
			i = start + len(g.title)
			if !gnuTitleDate.MatchString(n[i:]) {
				continue
			}
			if id := gnuVersion(g.family, n[start:]); !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// gnuVersion appends to a GNU family the version named right after its
// title; n starts at the title.
func gnuVersion(family, n string) string {
	// The version follows the title: in the title block of a licence text,
	// or as "... as published by the free software foundation either
	// version 2" in a header. Look no further, or a later reference to
	// another version would decide.
	window := " " + n[:min(len(n), 120)] + " "
	best, version := -1, ""
	for _, v := range []struct{ text, id string }{
		{" version 2 1 ", "-2.1"}, {" version 3 ", "-3.0"}, {" version 2 ", "-2.0"},
		{" v2 1 ", "-2.1"}, {" v3 ", "-3.0"}, {" v2 ", "-2.0"},
	} {
		if i := strings.Index(window, v.text); i >= 0 && (best < 0 || i < best) {
			best, version = i, v.id
		}
	}
	return family + version
}

// isLicenceFile reports whether a file name is a licence file: LICENSE,
// LICENCE or COPYING, in any case, alone or with a suffix such as .md, .txt
// or -MIT.
func isLicenceFile(name string) bool {
	upper := strings.ToUpper(name)
	switch strings.ToLower(filepath.Ext(name)) {
	case ".go", ".js", ".ts", ".py", ".c", ".h", ".rs", ".sh", ".json", ".yaml", ".yml", ".tmpl":
		// license.go, licence_test.go: source code, not a licence.
		return false
	}
	for _, base := range []string{"LICENSE", "LICENCE", "COPYING"} {
		if upper == base || strings.HasPrefix(upper, base+".") || strings.HasPrefix(upper, base+"-") || strings.HasPrefix(upper, base+"_") {
			return true
		}
	}
	return false
}

// moduleLicence reads the licence files at the top of a module directory and
// returns the licences they name, sorted and without repeats, and the files
// read. A directory with no licence file gives [licenceUnknown].
func moduleLicence(dir string) ([]string, []string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, &LicenceFileError{Path: dir, Err: err}
	}
	seen := make(map[string]bool)
	var files []string
	for _, e := range entries {
		if e.IsDir() || !isLicenceFile(e.Name()) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(path) //#nosec G304 -- a licence file in a module directory the go command names
		if err != nil {
			return nil, nil, &LicenceFileError{Path: path, Err: err}
		}
		files = append(files, path)
		for _, id := range detect(string(data)) {
			seen[id] = true
		}
	}
	if len(seen) == 0 {
		return []string{licenceUnknown}, files, nil
	}
	// A known licence in one file and no match in another (a NOTICE-like
	// COPYING, say) is still a file nobody identified: keep the unknown.
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, files, nil
}
