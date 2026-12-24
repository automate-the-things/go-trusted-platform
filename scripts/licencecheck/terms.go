package main

import (
	"embed"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// texts holds the texts of the allowed licences, with the wordings in use of
// each, and notes.txt: sentences seen beside them that add no terms.
//
//go:embed texts/*.txt
var texts embed.FS

// phraseWords is how many words in a row must be those of a known text for
// the words to count as known.
const phraseWords = 4

// maxUnknownWords is the longest run of unknown words that can be a name or a
// title. A longer one is text nobody identified, whatever it says.
const maxUnknownWords = 12

// termStems begin the words that licence terms are written with, and
// termWords are the ones too short to be told from the start of a name. An
// unknown run with one of them may restrict or grant something.
var (
	termStems = []string{
		"agree", "allow", "approv", "authoriz", "authoris", "commerc", "condition",
		"confidential", "consent", "evaluat", "except", "expir", "forbid",
		"grant", "internal", "licen", "noncommerc", "permi", "prohibit", "proprietary",
		"purchas", "restrict", "royalt", "subject", "unless", "without",
	}
	termWords = []string{
		"cannot", "fee", "fees", "may", "must", "no", "not", "only", "paid", "pay",
		"right", "rights", "shall", "term", "terms", "use", "used", "using",
	}
)

// words lower-cases text and splits it at every character that is not a
// letter or a digit.
func words(text string) []string {
	return strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

// knownText is what the embedded texts hold: every run of phraseWords words,
// and every whole line, for the titles too short to be a run.
type knownText struct {
	phrases map[string]bool
	lines   map[string]bool
}

var loadKnownText = sync.OnceValues(func() (knownText, error) {
	known := knownText{phrases: make(map[string]bool), lines: make(map[string]bool)}
	files, err := fs.Glob(texts, "texts/*.txt")
	if err != nil {
		return known, err
	}
	for _, file := range files {
		data, err := texts.ReadFile(file)
		if err != nil {
			return known, err
		}
		w := words(string(data))
		for i := 0; i+phraseWords <= len(w); i++ {
			known.phrases[strings.Join(w[i:i+phraseWords], " ")] = true
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			known.lines[strings.Join(words(line), " ")] = true
		}
	}
	return known, nil
})

// unidentifiedTerms returns the runs of words of a licence file that are in
// none of the known texts and may be terms: those with a word terms are
// written with, and those too long to be a name. The holder a copyright line
// names is a run of its own.
func unidentifiedTerms(text string) ([]string, error) {
	known, err := loadKnownText()
	if err != nil {
		return nil, err
	}
	var runs, block []string
	var blockKnown []bool
	flush := func() {
		runs = append(runs, known.unknownRuns(block, blockKnown)...)
		block, blockKnown = nil, nil
	}
	for line := range strings.SplitSeq(text, "\n") {
		w := words(line)
		isKnown := known.lines[strings.Join(w, " ")]
		if !isKnown && isCopyrightLine(strings.ToLower(line)) {
			flush()
			holder := strings.Fields(strings.Replace(strings.Join(w, " "), "all rights reserved", "", 1))
			if mayBeTerms(holder) {
				runs = append(runs, strings.Join(holder, " "))
			}
			continue
		}
		for _, word := range w {
			block = append(block, word)
			blockKnown = append(blockKnown, isKnown)
		}
	}
	flush()
	return runs, nil
}

// unknownRuns returns the runs of w that may be terms; isKnown marks the
// words already known by their line.
func (k knownText) unknownRuns(w []string, isKnown []bool) []string {
	for i := 0; i+phraseWords <= len(w); i++ {
		if k.phrases[strings.Join(w[i:i+phraseWords], " ")] {
			for j := i; j < i+phraseWords; j++ {
				isKnown[j] = true
			}
		}
	}
	var runs []string
	for i := 0; i < len(w); {
		end := i
		for end < len(w) && !isKnown[end] {
			end++
		}
		if end == i {
			i++
			continue
		}
		if run := w[i:end]; mayBeTerms(run) {
			runs = append(runs, strings.Join(run, " "))
		}
		i = end
	}
	return runs
}

// mayBeTerms reports whether a run of unknown words has a word that terms are
// written with, or is too long to be a name.
func mayBeTerms(run []string) bool {
	return len(run) > maxUnknownWords || slices.ContainsFunc(run, func(w string) bool {
		return slices.Contains(termWords, w) || slices.ContainsFunc(termStems, func(stem string) bool {
			return strings.HasPrefix(w, stem)
		})
	})
}
