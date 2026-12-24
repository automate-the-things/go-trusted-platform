package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// allowlist is docs/licence-allowlist.json: the SPDX identifiers every
// dependency's licence must be built from, and the exceptions a person
// decided, one per dependency and licence.
type allowlist struct {
	Allowed    []string    `json:"allowed"`
	Exceptions []exception `json:"exceptions"`
}

// exception lets one dependency through with one licence the allowed list
// does not hold. Every field is required.
type exception struct {
	Dependency string `json:"dependency"`
	Licence    string `json:"licence"`
	// Linked says where the dependency is linked: the binary, image or
	// package that carries it.
	Linked string `json:"linked"`
	Reason string `json:"reason"`
}

// loadAllowlist reads and validates the allowlist file: unknown fields,
// trailing data, an empty allowed list and an exception with an empty field
// are errors.
func loadAllowlist(file string) (allowlist, error) {
	data, err := os.ReadFile(file) //#nosec G304 -- the allowlist the Makefile names
	if err != nil {
		return allowlist{}, &AllowlistError{File: file, Reason: err.Error()}
	}
	return parseAllowlist(file, data)
}

func parseAllowlist(file string, data []byte) (allowlist, error) {
	var list allowlist
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil {
		return allowlist{}, &AllowlistError{File: file, Reason: err.Error()}
	}
	if dec.More() {
		return allowlist{}, &AllowlistError{File: file, Reason: "data after the top-level object"}
	}
	if len(list.Allowed) == 0 {
		return allowlist{}, &AllowlistError{File: file, Reason: "allowed is empty"}
	}
	for i, id := range list.Allowed {
		if strings.TrimSpace(id) == "" {
			return allowlist{}, &AllowlistError{File: file, Reason: fmt.Sprintf("allowed[%d] is empty", i)}
		}
	}
	for i, e := range list.Exceptions {
		for _, f := range []struct{ name, value string }{
			{"dependency", e.Dependency}, {"licence", e.Licence}, {"linked", e.Linked}, {"reason", e.Reason},
		} {
			if strings.TrimSpace(f.value) == "" {
				return allowlist{}, &AllowlistError{File: file, Reason: fmt.Sprintf("exceptions[%d] (%s): %s is empty or missing; every exception needs dependency, licence, linked and reason", i, e.Dependency, f.name)}
			}
		}
	}
	return list, nil
}

// allows reports whether one SPDX identifier is on the allowed list.
func (a allowlist) allows(id string) bool {
	for _, ok := range a.Allowed {
		if strings.EqualFold(ok, id) {
			return true
		}
	}
	return false
}

var errSPDXSyntax = errors.New("not a valid SPDX expression")

// spdxAllowed evaluates an SPDX licence expression: OR passes when one side
// passes, AND when both do, AND binds tighter than OR, and "id WITH
// exception" passes when id does (an exception only adds permissions).
func spdxAllowed(expr string, allows func(string) bool) (bool, error) {
	p := &spdxParser{toks: spdxTokens(expr), allows: allows}
	if len(p.toks) == 0 {
		return false, errSPDXSyntax
	}
	ok, err := p.or()
	if err != nil {
		return false, err
	}
	if p.pos != len(p.toks) {
		return false, errSPDXSyntax
	}
	return ok, nil
}

func spdxTokens(expr string) []string {
	expr = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(expr)
	return strings.Fields(expr)
}

type spdxParser struct {
	toks   []string
	pos    int
	allows func(string) bool
}

func (p *spdxParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *spdxParser) or() (bool, error) {
	ok, err := p.and()
	if err != nil {
		return false, err
	}
	for strings.EqualFold(p.peek(), "OR") {
		p.pos++
		right, err := p.and()
		if err != nil {
			return false, err
		}
		ok = ok || right
	}
	return ok, nil
}

func (p *spdxParser) and() (bool, error) {
	ok, err := p.term()
	if err != nil {
		return false, err
	}
	for strings.EqualFold(p.peek(), "AND") {
		p.pos++
		right, err := p.term()
		if err != nil {
			return false, err
		}
		ok = ok && right
	}
	return ok, nil
}

func (p *spdxParser) term() (bool, error) {
	tok := p.peek()
	switch {
	case tok == "":
		return false, errSPDXSyntax
	case tok == "(":
		p.pos++
		ok, err := p.or()
		if err != nil {
			return false, err
		}
		if p.peek() != ")" {
			return false, errSPDXSyntax
		}
		p.pos++
		return ok, nil
	case tok == ")" || isSPDXOperator(tok):
		return false, errSPDXSyntax
	}
	p.pos++
	if strings.EqualFold(p.peek(), "WITH") {
		p.pos++
		exc := p.peek()
		if exc == "" || exc == "(" || exc == ")" || isSPDXOperator(exc) {
			return false, errSPDXSyntax
		}
		p.pos++
	}
	return p.allows(tok), nil
}

func isSPDXOperator(tok string) bool {
	return strings.EqualFold(tok, "AND") || strings.EqualFold(tok, "OR") || strings.EqualFold(tok, "WITH")
}

// dependency is one third-party or first-party dependency and its licence.
type dependency struct {
	Name    string
	Version string
	// Licence is an SPDX expression; licenceUnknown when none was found.
	Licence string
	// Source is the file the licence was read from.
	Source     string
	Use        use
	FirstParty bool
	// Terms are the texts in its licence files that may be terms nobody
	// identified.
	Terms []string
}

// maxTermsShown is how many characters of each unidentified text a report
// line quotes.
const maxTermsShown = 100

// unidentified is the end of a report line that quotes the unidentified terms,
// empty when there are none.
func (d dependency) unidentified() string {
	if len(d.Terms) == 0 {
		return ""
	}
	quoted := make([]string, 0, len(d.Terms))
	for _, t := range d.Terms {
		if r := []rune(t); len(r) > maxTermsShown {
			t = string(r[:maxTermsShown]) + "..."
		}
		quoted = append(quoted, strconv.Quote(t))
	}
	return ", unidentified terms: " + strings.Join(quoted, ", ")
}

// use is what a dependency is used for, the strongest use first.
type use int

const (
	// useShipped goes into what the project ships.
	useShipped use = iota
	// useBuildOnly only builds the project.
	useBuildOnly
	// useNotBuilt is resolved in a build list, but no package is built from it.
	useNotBuilt
)

func (u use) String() string {
	switch u {
	case useShipped:
		return "shipped"
	case useBuildOnly:
		return "build only"
	default:
		return "resolved but not built"
	}
}

// verdict is the decision on one dependency.
type verdict int

const (
	verdictAllowed verdict = iota
	verdictExcepted
	verdictUnknown
	verdictNotAllowed
)

// decide returns the verdict on a third-party dependency and, for an
// excepted one, the index of the exception that let it through.
func decide(d dependency, list allowlist) (verdict, int) {
	if d.Licence == "" || d.Licence == licenceUnknown {
		return exceptionOr(d, list, verdictUnknown)
	}
	ok, err := spdxAllowed(d.Licence, list.allows)
	if err == nil && ok {
		return verdictAllowed, -1
	}
	return exceptionOr(d, list, verdictNotAllowed)
}

func exceptionOr(d dependency, list allowlist, v verdict) (verdict, int) {
	for i, e := range list.Exceptions {
		if e.Dependency == d.Name && e.Licence == d.Licence {
			return verdictExcepted, i
		}
	}
	return v, -1
}
