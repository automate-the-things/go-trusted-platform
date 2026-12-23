package main

import (
	"os"
	"path/filepath"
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
		"permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted",
	}}
	markerApache2 = marker{id: "Apache-2.0", sentences: []string{
		"apache license version 2 0",
	}}
	markerMPL2 = marker{id: "MPL-2.0", sentences: []string{
		"mozilla public license version 2 0",
	}}
	// bsdBody is the part BSD-2-Clause and BSD-3-Clause share.
	bsdBody = []string{
		"redistribution and use in source and binary forms with or without modification are permitted provided that the following conditions are met",
		"redistributions of source code must retain the above copyright notice",
	}
	// bsdThirdClause is the non-endorsement clause only BSD-3-Clause has.
	bsdThirdClause = "to endorse or promote products derived from this software"
	// bsdAdvertising is the advertising clause of the four-clause BSD.
	bsdAdvertising = "all advertising materials mentioning features or use of this software"

	gnuAffero = "gnu affero general public license"
	gnuLesser = []string{"gnu lesser general public license", "gnu library general public license"}
	gnuGPL    = "gnu general public license"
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

// detect returns every licence the text of one licence file names, sorted,
// or [licenceUnknown] when it matches none.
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

func detect(text string) []string {
	n := normalise(text)
	var found []string
	for _, m := range []marker{markerMIT, markerISC, markerApache2, markerMPL2} {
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
	if len(found) == 0 {
		return []string{licenceUnknown}
	}
	sort.Strings(found)
	return found
}

// detectGNU finds the GNU licences. The MPL-2.0 text names the GPL, LGPL and
// AGPL as its secondary licences, and the LGPL and AGPL texts name the GPL,
// so a family named only inside one of those is not reported.
func detectGNU(n string, found []string) []string {
	for _, id := range found {
		if id == markerMPL2.id {
			return nil
		}
	}
	if strings.Contains(n, gnuAffero) {
		return []string{gnuVersion("AGPL", n)}
	}
	for _, s := range gnuLesser {
		if strings.Contains(n, s) {
			return []string{gnuVersion("LGPL", n)}
		}
	}
	if strings.Contains(n, gnuGPL) {
		return []string{gnuVersion("GPL", n)}
	}
	return nil
}

// gnuVersion appends the version the text names to a GNU family.
func gnuVersion(family, n string) string {
	switch {
	case strings.Contains(n, "version 3"):
		return family + "-3.0"
	case strings.Contains(n, "version 2 1"):
		return family + "-2.1"
	case strings.Contains(n, "version 2"):
		return family + "-2.0"
	}
	return family
}

// isLicenceFile reports whether a file name is a licence file: LICENSE,
// LICENCE or COPYING, in any case, alone or with a suffix such as .md, .txt
// or -MIT.
func isLicenceFile(name string) bool {
	upper := strings.ToUpper(name)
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
